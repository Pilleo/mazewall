package aggregate

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"io.mazewall/enricher-core/allowlist"
	"io.mazewall/enricher-core/discovery"
	"io.mazewall/enricher-core/schema"
)

func TestNormalizePathAndProtectedPrefixes(t *testing.T) {
	// Protected prefixes never collapse or alter segments
	for _, p := range []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/proc/self/fd/3",
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/usr/lib/jvm/temurin-25/lib/server/libjvm.so",
	} {
		if got := NormalizePath(p, -100); got != p {
			t.Fatalf("protected path mutated: %q -> %q", p, got)
		}
		if collapsed, ok := CollapseDeepestDynamicSegment(p); ok || collapsed != p {
			t.Fatalf("protected path collapsed: %q -> %q", p, collapsed)
		}
	}

	// Dynamic tokens collapsed outside protected prefixes while preserving version/lib tokens
	gotUUID := NormalizePath("/tmp/work/550e8400-e29b-41d4-a716-446655440000/123456/blob", -100)
	if gotUUID != "/tmp/work/<uuid>/<num>/blob" {
		t.Fatalf("unexpected uuid/num normalization: %q", gotUUID)
	}

	// Relative non-AT_FDCWD paths stay relative:
	if gotRel := NormalizePath("config/app.yml", 7); gotRel != "relative:config/app.yml" {
		t.Fatalf("unexpected relative normalization: %q", gotRel)
	}
}

func TestNormalizeFramesCollapsesProxyAndLambda(t *testing.T) {
	scope := schema.JVMScope{Label: "temurin-25", JVMBuildID: "b", JVMSHA256: "s"}
	f1 := []schema.StackFrame{
		{FrameType: "hotspot", FunctionName: "jdk.proxy3.$Proxy42.invoke"},
		{FrameType: "hotspot", FunctionName: "com.example.App$$Lambda$17/0x00007f001234abcd.run"},
	}
	f2 := []schema.StackFrame{
		{FrameType: "hotspot", FunctionName: "jdk.proxy9.$Proxy99.invoke"},
		{FrameType: "hotspot", FunctionName: "com.example.App$$Lambda/0x00007f00deadbeef.run"},
	}
	id1, err1 := NormalizedStackID(scope, f1)
	id2, err2 := NormalizedStackID(scope, f2)
	if err1 != nil || err2 != nil || id1 != id2 {
		t.Fatalf("proxy/lambda frames failed to converge: %q vs %q (%v, %v)", id1, id2, err1, err2)
	}
}

func TestAggregatorQuotasIsolationCollapseAndRetentionGC(t *testing.T) {
	agg := NewAggregator(Options{
		Node:          "node-a",
		MaxOpen:       2,
		MaxExec:       2,
		MaxNet:        2,
		WindowStartNS: 100,
	})
	meta := discovery.LocalContainerMeta{PodUID: "pod-1", ContainerID: "cid-1", CgroupID: 42}
	target := allowlist.AdmittedTarget{
		PID:        100,
		CgroupID:   42,
		Label:      allowlist.Temurin25Label,
		JVMBuildID: allowlist.Temurin25BuildID,
		JVMSHA256:  allowlist.Temurin25JVMSHA256,
	}
	frames := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "App.work"}}
	cid, _ := schema.CanonicalStackID(schema.JVMScope{Label: target.Label, JVMBuildID: target.JVMBuildID, JVMSHA256: target.JVMSHA256}, frames)

	recordOpen := func(p string) {
		agg.Record(schema.ObservedEvent{
			Status:           schema.StatusResolved,
			Frames:           frames,
			CanonicalStackID: cid,
			EventKind:        schema.EventOpenat,
			DirFD:            -100,
			Path:             p,
			CaptureBootNS:    200,
		}, target, meta)
	}

	// Fill open quota (2)
	recordOpen("/tmp/cache/shard-1/*")
	recordOpen("/etc/hosts")
	// 3rd open collapses /tmp/cache/shard-1/a -> /tmp/cache/shard-1/* matching existing slot 1!
	recordOpen("/tmp/cache/shard-1/a")
	// 4th open /var/log/app/x collapses to /var/log/app/* which does NOT exist -> saturates open!
	recordOpen("/var/log/app/x")

	// Events with FlagArgReadErr are counted as ErrorStack and NOT recorded as fake O_RDONLY opens.
	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventOpenat,
		FlagsBits:        schema.FlagArgReadErr,
		DirFD:            -100,
		CaptureBootNS:    205,
	}, target, meta)

	// Exec and Net MUST still record cleanly despite open saturation!
	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventExec,
		Path:             "/bin/echo",
		FlagsBits:        schema.FlagSpawnCorrelated,
		CaptureBootNS:    210,
	}, target, meta)
	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventBind,
		NetProto:         "tcp",
		NetAddr:          "127.0.0.1",
		NetHasPort:       true,
		NetPort:          0,
		CaptureBootNS:    220,
	}, target, meta)

	outDir := t.TempDir()
	path1, doc1, err := agg.FlushToDir(outDir, 300, nil, 2, 1024*1024)
	if err != nil {
		t.Fatalf("FlushToDir 1 failed: %v", err)
	}
	if doc1.PolicyEligibility || doc1.CoverageComplete || len(doc1.Containers) != 1 {
		t.Fatalf("unexpected doc1 invariants: %+v", doc1)
	}
	c := doc1.Containers[0]
	if c.QualityCounts.ErrorStack != 1 {
		t.Fatalf("expected FlagArgReadErr to increment ErrorStack=1, got %+v", c.QualityCounts)
	}
	if len(c.TruncatedCategories) != 1 || c.TruncatedCategories[0] != "open" {
		t.Fatalf("expected only open truncated, got %v", c.TruncatedCategories)
	}
	if c.QualityCounts.Dropped != 1 || len(c.Observations) != 4 {
		t.Fatalf("expected 4 kept obs (2 open + 1 exec + 1 net) & 1 drop, got obs=%d dropped=%d", len(c.Observations), c.QualityCounts.Dropped)
	}
	var execSyscall string
	for _, o := range c.Observations {
		if o.Class == "exec" {
			execSyscall = o.Syscall
		}
	}
	if execSyscall != "execve" {
		t.Fatalf("expected exec observation syscall='execve', got %q", execSyscall)
	}

	// Non-overwriting consecutive non-empty flushes trigger retention GC when > maxFiles (2)
	recOpen := func(p string, ts uint64) {
		agg.Record(schema.ObservedEvent{
			Status:           schema.StatusResolved,
			Frames:           frames,
			CanonicalStackID: cid,
			EventKind:        schema.EventOpenat,
			DirFD:            -100,
			Path:             p,
			CaptureBootNS:    ts,
		}, target, meta)
	}
	recOpen("/etc/passwd", 350)
	path2, _, err := agg.FlushToDir(outDir, 400, nil, 2, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	recOpen("/etc/group", 450)
	path3, _, err := agg.FlushToDir(outDir, 500, nil, 2, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	if path1 == path2 || path2 == path3 {
		t.Fatalf("flushes overwrote each other: %q %q %q", path1, path2, path3)
	}
	if _, err := os.Stat(path1); !os.IsNotExist(err) {
		t.Fatalf("expected oldest delta %s to be GC evicted under maxFiles=2", path1)
	}
	if filepath.Base(path3) != "delta-node-a-00000000000000000500-000003.v1.json" {
		t.Fatalf("unexpected seq/timestamp naming on %q", path3)
	}

	// Idle flush emits zero empty zombie containers and resets partitions map; recording afterward recreates cleanly.
	docIdle := agg.FlushWindow(600, nil)
	if len(docIdle.Containers) != 0 {
		t.Fatalf("expected idle flush to emit 0 containers after partition eviction, got %d", len(docIdle.Containers))
	}
	recordOpen("/etc/hosts")
	docRecreated := agg.FlushWindow(700, nil)
	if len(docRecreated.Containers) != 1 || len(docRecreated.Containers[0].Observations) != 1 {
		t.Fatalf("expected recreated partition after idle eviction, got %+v", docRecreated.Containers)
	}
}

func TestAggregatorMultiArgvSameCallSiteAndOpenFlagsParity(t *testing.T) {
	agg := NewAggregator(Options{Node: "node-argv", WindowStartNS: 100})
	meta := discovery.LocalContainerMeta{PodUID: "pod-argv", ContainerID: "cid-argv", CgroupID: 77}
	target := allowlist.AdmittedTarget{
		PID:        200,
		CgroupID:   77,
		Label:      allowlist.Temurin25Label,
		JVMBuildID: allowlist.Temurin25BuildID,
		JVMSHA256:  allowlist.Temurin25JVMSHA256,
	}
	frames := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "App.exec"}}
	cid, _ := schema.CanonicalStackID(schema.JVMScope{Label: target.Label, JVMBuildID: target.JVMBuildID, JVMSHA256: target.JVMSHA256}, frames)

	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventExec,
		SyscallNR:        59,
		Path:             "/usr/bin/git",
		ExecArgs:         []string{"/usr/bin/git", "status"},
		CaptureBootNS:    110,
	}, target, meta)
	agg.Record(schema.ObservedEvent{
		Status:            schema.StatusResolved,
		Frames:            frames,
		CanonicalStackID:  cid,
		EventKind:         schema.EventExec,
		SyscallNR:         59,
		Path:              "/usr/bin/git",
		ExecArgs:          []string{"/usr/bin/git", "fetch"},
		ExecArgsTruncated: true,
		CaptureBootNS:     120,
	}, target, meta)
	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventExec,
		SyscallNR:        59,
		Path:             "/bin/echo",
		CaptureBootNS:    130,
	}, target, meta)

	doc := agg.FlushWindow(200, nil)
	if len(doc.Containers) != 1 || len(doc.Containers[0].Observations) != 3 {
		t.Fatalf("expected 3 distinct exec observations preserved, got %+v", doc.Containers)
	}
	byKey := make(map[string]schema.DeltaObservation)
	for _, o := range doc.Containers[0].Observations {
		byKey[o.BehaviorKey] = o
	}
	if _, ok := byKey["exec:/bin/echo"]; !ok {
		t.Fatalf("expected legacy path-only behavior_key 'exec:/bin/echo', got keys in %+v", byKey)
	}
	truncCount := 0
	for k, o := range byKey {
		if o.Path == "/usr/bin/git" {
			if !strings.HasPrefix(k, "exec:/usr/bin/git:argv=") {
				t.Fatalf("expected argv-fingerprinted behavior_key for git, got %q", k)
			}
			if o.ExecArgsTruncated {
				truncCount++
			}
		}
	}
	if truncCount != 1 {
		t.Fatalf("expected 1 truncated git observation, got %d", truncCount)
	}

	// OpenFlags parity with OpenFlagsDecoder.kt (x86_64)
	if got := DecodeOpenFlags(0x101000); !slices.Equal(got, []string{"O_RDONLY", "O_SYNC"}) {
		t.Fatalf("O_SYNC decode = %v, want [O_RDONLY O_SYNC]", got)
	}
	if got := DecodeOpenFlags(0x410000 | 0x2); !slices.Equal(got, []string{"O_RDWR", "O_TMPFILE"}) {
		t.Fatalf("O_TMPFILE decode = %v, want [O_RDWR O_TMPFILE]", got)
	}
	if got := DecodeOpenFlags(0x100 | 0x2000 | 0x8000 | 0x40000); !slices.Equal(got, []string{"O_ASYNC", "O_LARGEFILE", "O_NOATIME", "O_NOCTTY", "O_RDONLY"}) {
		t.Fatalf("extra OpenFlags decode = %v", got)
	}
}

func TestNormalizeProcPIDAndFlushNodeRejections(t *testing.T) {
	if got := NormalizePath("/proc/57/stat", -100); got != "/proc/<num>/stat" {
		t.Fatalf("expected /proc/<num>/stat, got %q", got)
	}
	if got := NormalizePath("/proc/57/task/62/stat", -100); got != "/proc/<num>/task/<num>/stat" {
		t.Fatalf("expected /proc/<num>/task/<num>/stat, got %q", got)
	}
	if got := NormalizePath("/proc/self/fd/3", -100); got != "/proc/self/fd/3" {
		t.Fatalf("expected protected /proc/self/fd/3 literal, got %q", got)
	}
	if got := NormalizePath("/etc/rc3.d/S01boot", -100); got != "/etc/rc3.d/S01boot" {
		t.Fatalf("expected protected /etc path literal, got %q", got)
	}

	rej := []schema.UnpinnedRejection{{
		PID:    999,
		Reason: "unpinned_jvm",
		Error:  "not pinned",
	}}
	agg := NewAggregator(Options{Node: "node-rej", WindowStartNS: 100})

	// Idle flush with rejections must emit them at document level without synthesizing a cg-0 container.
	idleDoc := agg.FlushWindow(200, rej)
	if len(idleDoc.Containers) != 0 {
		t.Fatalf("expected 0 containers on idle flush with rejections, got %d", len(idleDoc.Containers))
	}
	if !slices.Equal(idleDoc.UnpinnedRejections, rej) {
		t.Fatalf("expected document-level UnpinnedRejections %v, got %v", rej, idleDoc.UnpinnedRejections)
	}

	// Active container flush must NOT pollute doc.Containers[0].UnpinnedRejections with node rejections.
	target := allowlist.AdmittedTarget{
		PID:        100,
		CgroupID:   42,
		Label:      allowlist.Temurin25Label,
		JVMBuildID: allowlist.Temurin25BuildID,
		JVMSHA256:  allowlist.Temurin25JVMSHA256,
	}
	frames := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "App.main"}}
	cid, _ := schema.CanonicalStackID(schema.JVMScope{Label: target.Label, JVMBuildID: target.JVMBuildID, JVMSHA256: target.JVMSHA256}, frames)
	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventOpenat,
		DirFD:            -100,
		Path:             "/etc/hosts",
		CaptureBootNS:    250,
	}, target, discovery.LocalContainerMeta{PodUID: "pod-1", ContainerID: "cid-1", CgroupID: 42})

	activeDoc := agg.FlushWindow(300, rej)
	if len(activeDoc.Containers) != 1 {
		t.Fatalf("expected 1 active container, got %d", len(activeDoc.Containers))
	}
	if len(activeDoc.Containers[0].UnpinnedRejections) != 0 {
		t.Fatalf("expected zero container-scoped rejections when host rejections fired, got %+v", activeDoc.Containers[0].UnpinnedRejections)
	}
	if !slices.Equal(activeDoc.UnpinnedRejections, rej) {
		t.Fatalf("expected document-level UnpinnedRejections %v, got %v", rej, activeDoc.UnpinnedRejections)
	}
}

func TestAggregatorRecordsFilesystemMutationEvents(t *testing.T) {
	agg := NewAggregator(Options{Node: "node-fs", WindowStartNS: 100})
	meta := discovery.LocalContainerMeta{PodUID: "pod-fs", ContainerID: "cid-fs", CgroupID: 7}
	target := allowlist.AdmittedTarget{
		PID:        200,
		CgroupID:   7,
		Label:      allowlist.Temurin25Label,
		JVMBuildID: allowlist.Temurin25BuildID,
		JVMSHA256:  allowlist.Temurin25JVMSHA256,
	}
	frames := []schema.StackFrame{{FrameType: "jvm", FunctionName: "com.acme.Fs.mutate()"}}
	cid, _ := schema.CanonicalStackID(schema.JVMScope{Label: target.Label, JVMBuildID: target.JVMBuildID, JVMSHA256: target.JVMSHA256}, frames)

	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventMkdir,
		SyscallNR:        83,
		DirFD:            -100,
		Path:             "/tmp/work/dir",
		CaptureBootNS:    110,
	}, target, meta)
	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventRename,
		SyscallNR:        82,
		DirFD:            -100,
		NewDirFD:         -100,
		Path:             "/tmp/work/a.tmp",
		NewPath:          "/tmp/work/b.tmp",
		CaptureBootNS:    120,
	}, target, meta)
	agg.Record(schema.ObservedEvent{
		Status:           schema.StatusResolved,
		Frames:           frames,
		CanonicalStackID: cid,
		EventKind:        schema.EventUnlink,
		SyscallNR:        87,
		DirFD:            -100,
		Path:             "/tmp/work/b.tmp",
		CaptureBootNS:    130,
	}, target, meta)

	doc := agg.FlushWindow(200, nil)
	if len(doc.Containers) != 1 || len(doc.Containers[0].Observations) != 3 {
		t.Fatalf("expected 3 fs observations, got %+v", doc.Containers)
	}
	var sawRename bool
	for _, o := range doc.Containers[0].Observations {
		if o.Class != "fs" {
			t.Fatalf("expected class=fs, got %+v", o)
		}
		if o.Syscall == "rename" && o.Path == "/tmp/work/a.tmp" && o.NewPath == "/tmp/work/b.tmp" {
			sawRename = true
		}
	}
	if !sawRename {
		t.Fatalf("expected rename observation with NewPath, got %+v", doc.Containers[0].Observations)
	}
}
