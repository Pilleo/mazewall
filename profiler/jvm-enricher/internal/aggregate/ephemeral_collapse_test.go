package aggregate

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/discovery"
	"io.mazewall/jvm-enricher/internal/otelwire"
	"io.mazewall/jvm-enricher/internal/schema"
)

func TestRelativeNormalizationAndDecodeOpenFlagsOPath(t *testing.T) {
	if got := NormalizePath("../../etc/hosts", -100); got != "relative:../../etc/hosts" {
		t.Fatalf("AT_FDCWD relative normalization = %q, want %q", got, "relative:../../etc/hosts")
	}
	if got := NormalizePath("foo/../bar/123456", -100); got != "relative:bar/<num>" {
		t.Fatalf("AT_FDCWD relative clean/norm = %q, want %q", got, "relative:bar/<num>")
	}

	// O_PATH (0x200000) suppresses low-2-bit O_RDONLY (0x0).
	opathFlags := DecodeOpenFlags(0x200000 | 0x80000) // O_PATH | O_CLOEXEC
	if slices.Contains(opathFlags, "O_RDONLY") {
		t.Fatalf("O_PATH incorrectly emitted O_RDONLY: %v", opathFlags)
	}
	if !slices.Equal(opathFlags, []string{"O_CLOEXEC", "O_PATH"}) {
		t.Fatalf("O_PATH decoded flags = %v, want [O_CLOEXEC O_PATH]", opathFlags)
	}

	// Access mode 3 (O_ACCMODE == 3) emits O_ACCMODE_3 rather than O_RDONLY.
	acc3Flags := DecodeOpenFlags(0x3)
	if !slices.Equal(acc3Flags, []string{"O_ACCMODE_3"}) {
		t.Fatalf("0x3 decoded flags = %v, want [O_ACCMODE_3]", acc3Flags)
	}
}

func TestLayer1AdaptiveEphemeralPortCollapse(t *testing.T) {
	agg := NewAggregator(Options{Node: "node-eph", WindowStartNS: 100})
	target := allowlist.AdmittedTarget{
		PID:        200,
		CgroupID:   200,
		Label:      allowlist.Temurin25Label,
		JVMBuildID: allowlist.Temurin25BuildID,
		JVMSHA256:  allowlist.Temurin25JVMSHA256,
	}
	meta := discovery.LocalContainerMeta{PodUID: "pod-eph", ContainerID: "cid-eph", CgroupID: 200}
	frames := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "Client.connect"}}
	cid, _ := schema.CanonicalStackID(schema.JVMScope{Label: target.Label, JVMBuildID: target.JVMBuildID, JVMSHA256: target.JVMSHA256}, frames)

	recConnect := func(addr string, port uint16, ts uint64) {
		agg.Record(otelwire.EnrichedEvent{
			Target:           target,
			Status:           otelwire.StatusResolved,
			Frames:           frames,
			CanonicalStackID: cid,
			Event: otelwire.Event{
				Kind:          otelwire.EventConnect,
				NetFamily:     2,
				NetSockType:   1,
				NetProtocol:   6,
				NetProto:      "tcp",
				NetAddr:       addr,
				NetPort:       port,
				NetHasPort:    true,
				CaptureBootNS: ts,
			},
		}, meta)
	}

	// Fixed ports below ephemeral floor (32768) stay untouched.
	recConnect("127.0.0.1", 8080, 110)
	recConnect("10.96.0.10", 4317, 120)

	// 4 distinct loopback ephemeral ports (<= DefaultLoopbackEphemeralThreshold=4) stay uncollapsed.
	for i := 0; i < DefaultLoopbackEphemeralThreshold; i++ {
		recConnect("127.0.0.1", DefaultEphemeralPortMin+uint16(i), uint64(200+i))
	}
	// Remote peer up to 16 distinct ephemeral ports stays uncollapsed.
	for i := 0; i < DefaultRemoteEphemeralThreshold; i++ {
		recConnect("10.96.0.10", DefaultEphemeralPortMin+uint16(i), uint64(300+i))
	}

	doc1 := agg.FlushWindow(1000, nil)
	if len(doc1.Containers) != 1 {
		t.Fatalf("expected 1 container in doc1, got %d", len(doc1.Containers))
	}
	for _, o := range doc1.Containers[0].Observations {
		if o.NetPort == nil {
			t.Fatalf("did not expect collapse before threshold exceeded, got collapsed %+v", o)
		}
	}

	// Now exceed loopback threshold (>4) and remote threshold (>16) inside one window.
	for i := 0; i <= DefaultLoopbackEphemeralThreshold; i++ {
		recConnect("127.0.0.1", DefaultEphemeralPortMin+uint16(i), uint64(1100+i))
	}
	recConnect("127.0.0.1", 8080, 1200)

	for i := 0; i <= DefaultRemoteEphemeralThreshold; i++ {
		recConnect("10.96.0.10", DefaultEphemeralPortMin+uint16(i), uint64(1300+i))
	}
	recConnect("10.96.0.10", 4317, 1400)

	doc2 := agg.FlushWindow(2000, nil)
	if len(doc2.Containers) != 1 {
		t.Fatalf("expected 1 container in doc2, got %d", len(doc2.Containers))
	}

	var collapsedLoopback, collapsedRemote *schema.DeltaObservation
	var fixedLoopback8080, fixedRemote4317 bool
	for i := range doc2.Containers[0].Observations {
		o := &doc2.Containers[0].Observations[i]
		switch {
		case o.NetAddr == "127.0.0.1" && o.NetPort == nil:
			collapsedLoopback = o
		case o.NetAddr == "10.96.0.10" && o.NetPort == nil:
			collapsedRemote = o
		case o.NetAddr == "127.0.0.1" && o.NetPort != nil && *o.NetPort == 8080:
			fixedLoopback8080 = true
		case o.NetAddr == "10.96.0.10" && o.NetPort != nil && *o.NetPort == 4317:
			fixedRemote4317 = true
		case o.NetPort != nil && *o.NetPort >= DefaultEphemeralPortMin:
			t.Fatalf("unexpected uncollapsed >= 32768 observation remained: %+v", *o)
		}
	}
	if !fixedLoopback8080 || !fixedRemote4317 {
		t.Fatalf("expected fixed ports 8080 and 4317 to stay intact (8080=%v 4317=%v)", fixedLoopback8080, fixedRemote4317)
	}
	if collapsedLoopback == nil || collapsedLoopback.BehaviorKey != "net:egress:tcp:127.0.0.1:<ephemeral>" || collapsedLoopback.Count != uint64(DefaultLoopbackEphemeralThreshold+1) {
		t.Fatalf("unexpected collapsed loopback observation: %+v", collapsedLoopback)
	}
	if collapsedRemote == nil || collapsedRemote.BehaviorKey != "net:egress:tcp:10.96.0.10:<ephemeral>" || collapsedRemote.Count != uint64(DefaultRemoteEphemeralThreshold+1) {
		t.Fatalf("unexpected collapsed remote observation: %+v", collapsedRemote)
	}
}

func TestIdleEmptyFlushSkipAndChronologicalRetentionGC(t *testing.T) {
	outDir := t.TempDir()
	// Pre-existing older artifact from a prior collector run with high seq=240 but older timestamp=200.
	oldPath := filepath.Join(outDir, fmt.Sprintf("delta-node-a-%020d-%06d.v1.json", 200, 240))
	if err := os.WriteFile(oldPath, []byte(`{"schema_version":1,"node":"node-a","seq":240}`), 0644); err != nil {
		t.Fatal(err)
	}

	agg := NewAggregator(Options{Node: "node-a", WindowStartNS: 8000})

	// Initial empty flush writes baseline delta file.
	p1, _, err := agg.FlushToDir(outDir, 9000, nil, 2, 1024*1024)
	if err != nil {
		t.Fatalf("initial FlushToDir failed: %v", err)
	}
	if p1 == "" {
		t.Fatalf("expected initial empty flush to write baseline file")
	}

	// Second empty idle flush with unchanged rejections is skipped without consuming delta slots.
	pSkip, _, err := agg.FlushToDir(outDir, 9500, nil, 2, 1024*1024)
	if err != nil {
		t.Fatalf("idle FlushToDir failed: %v", err)
	}
	if pSkip != "" {
		t.Fatalf("expected unchanged idle FlushToDir to return empty path, got %q", pSkip)
	}

	// Rejection change triggers a new flush and chronologically evicts oldPath (ts=200) rather than p1 (ts=9000).
	rej := []schema.UnpinnedRejection{{PID: 55, Reason: "unpinned_jvm", Error: "bad"}}
	p3, _, err := agg.FlushToDir(outDir, 10000, rej, 2, 1024*1024)
	if err != nil {
		t.Fatalf("rejection FlushToDir failed: %v", err)
	}
	if p3 == "" {
		t.Fatalf("expected rejection change to write delta file")
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("expected older delta %s (ts=200) to be evicted under maxFiles=2", oldPath)
	}
	if _, err := os.Stat(p1); err != nil {
		t.Fatalf("expected newer baseline %s (ts=9000, seq=1) to survive eviction: %v", p1, err)
	}
}
