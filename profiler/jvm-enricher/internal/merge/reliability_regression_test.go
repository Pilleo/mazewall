package merge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/schema"
)

func writeTestDelta(t *testing.T, dir string, seq uint64, ts uint64, c ContainerDeltaAlias) string {
	t.Helper()
	doc := schema.DeltaDocument{
		SchemaVersion: 1,
		Node:          "node-reg",
		Seq:           seq,
		WindowStartNS: ts - 10,
		WindowEndNS:   ts,
		Containers:    []schema.ContainerDelta{c},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, fmt.Sprintf("delta-node-reg-%020d-%06d.v1.json", ts, seq))
	if err := os.WriteFile(p, raw, 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

type ContainerDeltaAlias = schema.ContainerDelta

func TestMergerStateReloadTruncationNoPanic(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()

	frame := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "App.open"}}
	writeTestDelta(t, deltasDir, 1, 1000, schema.ContainerDelta{
		PodUID:      "pod-nilmap",
		ContainerID: "cid-nilmap",
		CgroupID:    11,
		JVMLabel:    allowlist.Temurin25Label,
		JVMBuildID:  allowlist.Temurin25BuildID,
		JVMSHA256:   allowlist.Temurin25JVMSHA256,
		Observations: []schema.DeltaObservation{{
			Class:             "open",
			Syscall:           "openat",
			BehaviorKey:       "open:/etc/hosts:O_RDONLY",
			Path:              "/etc/hosts",
			OpenFlags:         []string{"O_RDONLY"},
			CanonicalStackID:  "s1",
			NormalizedStackID: "ns1",
			Frames:            frame,
			Count:             1,
		}},
	})

	cfg := Config{
		DeltasDir:                   deltasDir,
		OutputDir:                   outDir,
		MaxObservationsPerPartition: 1,
	}
	if _, err := RunOnce(context.Background(), cfg); err != nil {
		t.Fatalf("first RunOnce failed: %v", err)
	}

	// Verify state reloaded with nil TruncatedCategories / empty map does not panic when a subsequent delta triggers drop.
	writeTestDelta(t, deltasDir, 2, 2000, schema.ContainerDelta{
		PodUID:      "pod-nilmap",
		ContainerID: "cid-nilmap",
		CgroupID:    11,
		JVMLabel:    allowlist.Temurin25Label,
		JVMBuildID:  allowlist.Temurin25BuildID,
		JVMSHA256:   allowlist.Temurin25JVMSHA256,
		Observations: []schema.DeltaObservation{{
			Class:             "exec",
			Syscall:           "execve",
			BehaviorKey:       "exec:/bin/true:",
			Path:              "/bin/true",
			CanonicalStackID:  "s2",
			NormalizedStackID: "ns2",
			Frames:            frame,
			Count:             1,
		}},
	})

	doc2, err := RunOnce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("second RunOnce after reload failed: %v", err)
	}
	if len(doc2.Workloads) != 1 || doc2.Workloads[0].QualityCounts.Dropped == 0 {
		t.Fatalf("expected dropped observation on reloaded partition, got %+v", doc2.Workloads)
	}
}

func TestMergerPerClassQuotasGlobalCapAndLayer2EphemeralCollapse(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	frame := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "Worker.run"}}

	// Seed an already-collapsed wildcard open entry plus 2 specific entries to fill MaxOpenPerPartition=3,
	// then emit a 4th open under session-a/ so CollapseDeepestDynamicSegment coalesces into session-a/*.
	obs := make([]schema.DeltaObservation, 0, 8)
	openPaths := []string{
		"/var/lib/app/tenants/session-a/*",
		"/var/lib/app/tenants/session-b/file-1",
		"/var/lib/app/tenants/session-b/file-2",
		"/var/lib/app/tenants/session-a/file-99",
	}
	for i, p := range openPaths {
		obs = append(obs, schema.DeltaObservation{
			Class:             "open",
			Syscall:           "openat",
			BehaviorKey:       fmt.Sprintf("open:%s:O_RDONLY", p),
			Path:              p,
			OpenFlags:         []string{"O_RDONLY"},
			CanonicalStackID:  fmt.Sprintf("s-open-%d", i),
			NormalizedStackID: "ns-same-open",
			Frames:            frame,
			Count:             1,
		})
	}
	obs = append(obs, schema.DeltaObservation{
		Class:             "exec",
		Syscall:           "execve",
		BehaviorKey:       "exec:/usr/bin/java:",
		Path:              "/usr/bin/java",
		CanonicalStackID:  "s-exec",
		NormalizedStackID: "ns-exec",
		Frames:            frame,
		Count:             1,
	})
	// Loopback ephemeral ports across deltas: first 3 in delta 1, next 2 in delta 2 (> threshold 4).
	for i := 0; i < 3; i++ {
		p := schema.DefaultEphemeralPortMin + uint16(i)
		obs = append(obs, schema.DeltaObservation{
			Class:             "net",
			Syscall:           "connect",
			BehaviorKey:       fmt.Sprintf("net:egress:tcp:127.0.0.1:%d", p),
			NetProto:          "tcp",
			NetAddr:           "127.0.0.1",
			NetPort:           &p,
			CanonicalStackID:  fmt.Sprintf("s-net-%d", i),
			NormalizedStackID: "ns-net",
			Frames:            frame,
			Count:             1,
		})
	}

	writeTestDelta(t, deltasDir, 1, 1000, schema.ContainerDelta{
		PodUID:       "pod-q1",
		ContainerID:  "cid-q1",
		CgroupID:     21,
		JVMLabel:     allowlist.Temurin25Label,
		JVMBuildID:   allowlist.Temurin25BuildID,
		JVMSHA256:    allowlist.Temurin25JVMSHA256,
		Observations: obs,
	})

	cfg := Config{
		DeltasDir:                   deltasDir,
		OutputDir:                   outDir,
		MaxObservationsPerPartition: 64,
		MaxOpenPerPartition:         3,
		MaxExecPerPartition:         4,
		MaxNetPerPartition:          16,
		MaxTotalObservations:        12,
	}
	if _, err := RunOnce(context.Background(), cfg); err != nil {
		t.Fatalf("delta 1 RunOnce failed: %v", err)
	}

	// Delta 2 adds 2 more loopback ephemeral ports -> triggers Layer 2 retroactive collapse of all 5!
	p3 := schema.DefaultEphemeralPortMin + 3
	p4 := schema.DefaultEphemeralPortMin + 4
	writeTestDelta(t, deltasDir, 2, 2000, schema.ContainerDelta{
		PodUID:      "pod-q1",
		ContainerID: "cid-q1",
		CgroupID:    21,
		JVMLabel:    allowlist.Temurin25Label,
		JVMBuildID:  allowlist.Temurin25BuildID,
		JVMSHA256:   allowlist.Temurin25JVMSHA256,
		Observations: []schema.DeltaObservation{
			{
				Class:             "net",
				Syscall:           "connect",
				BehaviorKey:       fmt.Sprintf("net:egress:tcp:127.0.0.1:%d", p3),
				NetProto:          "tcp",
				NetAddr:           "127.0.0.1",
				NetPort:           &p3,
				CanonicalStackID:  "s-net-3",
				NormalizedStackID: "ns-net",
				Frames:            frame,
				Count:             1,
			},
			{
				Class:             "net",
				Syscall:           "connect",
				BehaviorKey:       fmt.Sprintf("net:egress:tcp:127.0.0.1:%d", p4),
				NetProto:          "tcp",
				NetAddr:           "127.0.0.1",
				NetPort:           &p4,
				CanonicalStackID:  "s-net-4",
				NormalizedStackID: "ns-net",
				Frames:            frame,
				Count:             1,
			},
		},
	})

	doc2, err := RunOnce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("delta 2 RunOnce failed: %v", err)
	}
	w := doc2.Workloads[0]
	var sawExec, sawCollapsedOpen, sawCollapsedNet bool
	for _, o := range w.UnmatchedObservations {
		if o.Class == "exec" && o.Path == "/usr/bin/java" {
			sawExec = true
		}
		if o.Class == "open" && o.Path == "/var/lib/app/tenants/session-a/*" && o.Count == 2 {
			sawCollapsedOpen = true
		}
		if o.Class == "net" && o.NetPort == nil && o.BehaviorKey == "net:egress:tcp:127.0.0.1:<ephemeral>" && o.Count == 5 {
			sawCollapsedNet = true
		}
		if o.Class == "net" && o.NetPort != nil && *o.NetPort >= schema.DefaultEphemeralPortMin {
			t.Fatalf("expected all loopback ephemeral ports collapsed, got %+v", o)
		}
	}
	if !sawExec {
		t.Fatalf("open flood starved exec observation")
	}
	if !sawCollapsedOpen {
		t.Fatalf("expected CollapseDeepestDynamicSegment fallback on open cap, got %+v", w.UnmatchedObservations)
	}
	if !sawCollapsedNet {
		t.Fatalf("expected Layer 2 collapsed loopback ephemeral net with count=5, got %+v", w.UnmatchedObservations)
	}

	// Verify state reload cleans up mixed collapsed + stray >= 32768 persisted state without double-counting.
	statePath := filepath.Join(outDir, mergerStateFileName)
	st, err := loadMergerState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	pk := w.PartitionKey
	if st.Partitions[pk] == nil {
		t.Fatalf("expected partition %q in saved merger state, got keys %v", pk, len(st.Partitions))
	}
	strayPort := schema.DefaultEphemeralPortMin + 99
	st.Partitions[pk].Observations[fmt.Sprintf("net:egress:tcp:127.0.0.1:%d|ns-net", strayPort)] = schema.DeltaObservation{
		Class:             "net",
		Syscall:           "connect",
		BehaviorKey:       fmt.Sprintf("net:egress:tcp:127.0.0.1:%d", strayPort),
		NetProto:          "tcp",
		NetAddr:           "127.0.0.1",
		NetPort:           &strayPort,
		CanonicalStackID:  "s-stray",
		NormalizedStackID: "ns-net",
		Frames:            frame,
		Count:             2,
	}
	if err := atomicWriteJSON(statePath, st, false); err != nil {
		t.Fatal(err)
	}
	reloaded, err := loadMergerState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	collapsedEntry := reloaded.Partitions[pk].Observations["net:egress:tcp:127.0.0.1:<ephemeral>|ns-net"]
	if collapsedEntry.Count != 7 {
		t.Fatalf("expected reloaded mixed state coalesce count=7 (5+2), got %d", collapsedEntry.Count)
	}
	for k := range reloaded.Partitions[pk].Observations {
		if strings.Contains(k, fmt.Sprintf(":%d|", strayPort)) {
			t.Fatalf("expected stray >=32768 entry %q removed on load", k)
		}
	}

	// Verify global MaxTotalObservations cap blocks excessive growth on a second partition.
	cfgTinyGlobal := cfg
	cfgTinyGlobal.MaxTotalObservations = 2
	writeTestDelta(t, deltasDir, 3, 3000, schema.ContainerDelta{
		PodUID:      "pod-q2",
		ContainerID: "cid-q2",
		CgroupID:    22,
		JVMLabel:    allowlist.Temurin25Label,
		JVMBuildID:  allowlist.Temurin25BuildID,
		JVMSHA256:   allowlist.Temurin25JVMSHA256,
		Observations: []schema.DeltaObservation{{
			Class:             "exec",
			Syscall:           "execve",
			BehaviorKey:       "exec:/bin/ls:",
			Path:              "/bin/ls",
			CanonicalStackID:  "s-q2",
			NormalizedStackID: "ns-q2",
			Frames:            frame,
			Count:             1,
		}},
	})
	doc3, err := RunOnce(context.Background(), cfgTinyGlobal)
	if err != nil {
		t.Fatalf("global cap RunOnce failed: %v", err)
	}
	var droppedQ2 uint64
	for _, w2 := range doc3.Workloads {
		if w2.PodUID == "pod-q2" {
			droppedQ2 = w2.QualityCounts.Dropped
		}
	}
	if droppedQ2 == 0 {
		t.Fatalf("expected MaxTotalObservations=2 to drop overflow on pod-q2")
	}
}

func TestRunnerDirtySkipAndTransientK8sRetry(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	frame := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "App.main"}}

	// 1. Host-only partition skips K8s polls completely.
	var hostPolls atomic.Int32
	srvHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostPolls.Add(1)
		http.Error(w, "should not be polled for host-only partitions", http.StatusInternalServerError)
	}))
	defer srvHost.Close()
	k8sHost, err := NewK8sHTTPResolver(srvHost.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	writeTestDelta(t, deltasDir, 1, 1000, schema.ContainerDelta{
		HostPIDFallback: "host:pid-1",
		CgroupID:        99,
		JVMLabel:        allowlist.Temurin25Label,
		JVMBuildID:      allowlist.Temurin25BuildID,
		JVMSHA256:       allowlist.Temurin25JVMSHA256,
		Observations: []schema.DeltaObservation{{
			Class:             "open",
			Syscall:           "openat",
			BehaviorKey:       "open:/etc/hosts:O_RDONLY",
			Path:              "/etc/hosts",
			OpenFlags:         []string{"O_RDONLY"},
			CanonicalStackID:  "s-h",
			NormalizedStackID: "ns-h",
			Frames:            frame,
			Count:             1,
		}},
	})
	runnerHost, err := NewRunner(Config{
		DeltasDir:   deltasDir,
		OutputDir:   outDir,
		K8sResolver: k8sHost,
		SkipYAML:    true,
		CompactJSON: true,
		EmitSBOB:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runnerHost.Reconcile(context.Background()); err != nil {
		t.Fatalf("host-only Reconcile failed: %v", err)
	}
	if hostPolls.Load() != 0 {
		t.Fatalf("expected 0 K8s API polls for host-only partition, got %d", hostPolls.Load())
	}

	// 2. K8s-targeted Runner skips unchanged ticks, and retries after transient K8s error via pendingFlush.
	var k8sCalls atomic.Int32
	var failK8s atomic.Bool
	srvK8s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k8sCalls.Add(1)
		if failK8s.Load() {
			http.Error(w, "apiserver busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"app-pod","namespace":"prod","uid":"pod-dirty"},"status":{"containerStatuses":[{"name":"app","containerID":"containerd://cid-dirty","imageID":"img@sha256:111"}]}}]}`))
	}))
	defer srvK8s.Close()
	k8sRes, err := NewK8sHTTPResolver(srvK8s.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	deltasDir2 := t.TempDir()
	outDir2 := t.TempDir()
	writeTestDelta(t, deltasDir2, 1, 1000, schema.ContainerDelta{
		PodUID:      "pod-dirty",
		ContainerID: "cid-dirty",
		CgroupID:    5,
		JVMLabel:    allowlist.Temurin25Label,
		JVMBuildID:  allowlist.Temurin25BuildID,
		JVMSHA256:   allowlist.Temurin25JVMSHA256,
		Observations: []schema.DeltaObservation{{
			Class:             "exec",
			Syscall:           "execve",
			BehaviorKey:       "exec:/bin/true:",
			Path:              "/bin/true",
			CanonicalStackID:  "s-d1",
			NormalizedStackID: "ns-d1",
			Frames:            frame,
			Count:             1,
		}},
	})
	runner, err := NewRunner(Config{
		DeltasDir:   deltasDir2,
		OutputDir:   outDir2,
		K8sResolver: k8sRes,
		SkipYAML:    true,
		CompactJSON: true,
		EmitSBOB:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Reconcile(context.Background()); err != nil {
		t.Fatalf("first Reconcile failed: %v", err)
	}
	if calls := k8sCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 K8s poll on initial reconcile, got %d", calls)
	}
	jsonOut := filepath.Join(outDir2, "jvm-stack-enrichment.v1.json")
	info1, err := os.Stat(jsonOut)
	if err != nil {
		t.Fatal(err)
	}

	// Second unchanged Reconcile must skip output rewrite AND skip K8s poll.
	time.Sleep(15 * time.Millisecond)
	if _, err := runner.Reconcile(context.Background()); err != nil {
		t.Fatalf("second Reconcile failed: %v", err)
	}
	if calls := k8sCalls.Load(); calls != 1 {
		t.Fatalf("expected dirty-skip to avoid K8s poll on unchanged tick, got %d", calls)
	}
	info2, err := os.Stat(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	if !info2.ModTime().Equal(info1.ModTime()) {
		t.Fatalf("expected output mtime unchanged across idle tick")
	}

	// Ingest delta 2 while K8s fails -> pendingFlush stays true and next recovery tick flushes delta 2's data.
	failK8s.Store(true)
	writeTestDelta(t, deltasDir2, 2, 2000, schema.ContainerDelta{
		PodUID:      "pod-dirty",
		ContainerID: "cid-dirty",
		CgroupID:    5,
		JVMLabel:    allowlist.Temurin25Label,
		JVMBuildID:  allowlist.Temurin25BuildID,
		JVMSHA256:   allowlist.Temurin25JVMSHA256,
		Observations: []schema.DeltaObservation{{
			Class:             "exec",
			Syscall:           "execve",
			BehaviorKey:       "exec:/bin/date:",
			Path:              "/bin/date",
			CanonicalStackID:  "s-d2",
			NormalizedStackID: "ns-d2",
			Frames:            frame,
			Count:             1,
		}},
	})
	if _, err := runner.Reconcile(context.Background()); err == nil {
		t.Fatalf("expected transient K8s error to return error")
	}
	failK8s.Store(false)
	docRecover, err := runner.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("recovery Reconcile failed: %v", err)
	}
	if len(docRecover.Workloads) != 1 || len(docRecover.Workloads[0].UnmatchedObservations) != 2 {
		t.Fatalf("expected recovery tick to flush ingested delta 2 despite prior K8s failure, got %+v", docRecover.Workloads)
	}
}

func TestKubescapeStrictMatchingOpenFlagsAndNetwork(t *testing.T) {
	dir := t.TempDir()

	// Empty kind rejected on both profiles and network neighborhoods.
	emptyProf := filepath.Join(dir, "empty-prof.yaml")
	if err := os.WriteFile(emptyProf, []byte("metadata:\n  name: x\nspec:\n  opens: []\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKubescapeProfile(emptyProf); err == nil {
		t.Fatalf("expected empty kind profile to be rejected")
	}
	emptyNN := filepath.Join(dir, "empty-nn.yaml")
	if err := os.WriteFile(emptyNN, []byte("metadata:\n  name: x\nspec:\n  egress: []\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNetworkNeighborhood(emptyNN); err == nil {
		t.Fatalf("expected empty kind NetworkNeighborhood to be rejected")
	}

	// Container name mismatch does NOT fall back to an unrelated single container.
	profPath := filepath.Join(dir, "prof.yaml")
	profYAML := `
kind: ApplicationProfile
metadata:
  name: web
spec:
  containers:
    - name: main
      opens:
        - path: /etc/hosts
          flags: ["O_RDONLY"]
        - path: /var/work/⋯⋯/*
          flags: ["O_RDONLY", "O_CLOEXEC"]
`
	if err := os.WriteFile(profPath, []byte(profYAML), 0644); err != nil {
		t.Fatal(err)
	}
	prof, err := LoadKubescapeProfile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	if c := selectProfileContainer(prof, "sidecar"); c != nil {
		t.Fatalf("expected nil on missing containerName 'sidecar', got %+v", c)
	}
	ctr := selectProfileContainer(prof, "main")
	if ctr == nil {
		t.Fatal("expected main container")
	}

	// Relative AT_FDCWD path rejected.
	if _, ok := matchKubescapeOpen(schema.DeltaObservation{Class: "open", Path: "relative:etc/hosts", OpenFlags: []string{"O_RDONLY"}}, ctr); ok {
		t.Fatalf("expected relative path to fail matchKubescapeOpen")
	}
	// Trailing /* after segment placeholder matches nested path.
	if _, ok := matchKubescapeOpen(schema.DeltaObservation{Class: "open", Path: "/var/work/<uuid>/sub/file.txt", OpenFlags: []string{"O_RDONLY", "O_CLOEXEC"}}, ctr); !ok {
		t.Fatalf("expected trailing /* after segment placeholder to match")
	}

	// Access-mode openFlagsCompatible checks.
	if openFlagsCompatible([]string{"O_WRONLY", "O_CLOEXEC"}, []string{"O_CLOEXEC", "O_RDONLY"}) {
		t.Fatalf("O_WRONLY|O_CLOEXEC must NOT match read-only rule")
	}
	if openFlagsCompatible([]string{"O_ACCMODE_3"}, []string{"O_RDONLY"}) {
		t.Fatalf("O_ACCMODE_3 must NOT match O_RDONLY rule")
	}
	if !openFlagsCompatible([]string{"O_RDONLY"}, []string{"O_RDWR"}) {
		t.Fatalf("O_RDONLY should be allowed by O_RDWR rule")
	}

	// Network neighborhood strict CGNAT, plural ipAddresses, port bounds, and NetPort == nil.
	p443 := int32(443)
	pTooHigh := int32(70000)
	pNegative := int32(-1)
	pEph := int32(45000)
	nnCtr := &kubescapeNetCtr{
		Egress: []kubescapeNetRule{
			{
				Type:        "internal",
				PodSelector: map[string]any{"matchLabels": map[string]any{"app": "db"}},
				Ports:       []kubescapeNetPort{{Protocol: "TCP", Port: &p443}},
			},
			{
				IPAddresses: []string{"198.51.100.2"},
				Ports: []kubescapeNetPort{
					{Protocol: "TCP", Port: &pTooHigh},
					{Protocol: "TCP", Port: &pNegative},
					{Protocol: "TCP", Port: &p443},
				},
			},
			{
				IPAddresses: []string{"10.96.0.10"},
				Ports:       []kubescapeNetPort{{Protocol: "TCP", Port: &pEph}},
			},
		},
	}

	u443 := uint16(443)
	// CGNAT 100.64.1.5 matches selector empty-IP internal rule; IMDS 169.254.169.254 and public 8.8.8.8 must NOT.
	if _, _, ok := matchKubescapeNet(schema.DeltaObservation{Class: "net", Syscall: "connect", NetProto: "tcp", NetAddr: "100.64.1.5", NetPort: &u443}, nnCtr); !ok {
		t.Fatalf("expected CGNAT 100.64.1.5 to match selector-only internal rule")
	}
	for _, forbidden := range []string{"169.254.169.254", "8.8.8.8"} {
		if _, _, ok := matchKubescapeNet(schema.DeltaObservation{Class: "net", Syscall: "connect", NetProto: "tcp", NetAddr: forbidden, NetPort: &u443}, nnCtr); ok {
			t.Fatalf("expected %s to NOT match selector-only empty-IP rule", forbidden)
		}
	}
	// Plural ipAddresses matches valid port 443 and ignores out-of-range ports.
	if _, _, ok := matchKubescapeNet(schema.DeltaObservation{Class: "net", Syscall: "connect", NetProto: "tcp", NetAddr: "198.51.100.2", NetPort: &u443}, nnCtr); !ok {
		t.Fatalf("expected plural ipAddresses 198.51.100.2:443 to match")
	}
	u70000wrap := uint16(pTooHigh & 0xffff)
	if _, _, ok := matchKubescapeNet(schema.DeltaObservation{Class: "net", Syscall: "connect", NetProto: "tcp", NetAddr: "198.51.100.2", NetPort: &u70000wrap}, nnCtr); ok {
		t.Fatalf("wrapped uint16(70000) port must NOT match out-of-range rule port")
	}
	// Collapsed NetPort==nil rejects port-443-only rule, matches >= 32768 ephemeral rule.
	if _, _, ok := matchKubescapeNet(schema.DeltaObservation{Class: "net", Syscall: "connect", NetProto: "tcp", NetAddr: "198.51.100.2", NetPort: nil}, nnCtr); ok {
		t.Fatalf("collapsed ephemeral NetPort==nil must NOT match port 443 rule")
	}
	if _, _, ok := matchKubescapeNet(schema.DeltaObservation{Class: "net", Syscall: "connect", NetProto: "tcp", NetAddr: "10.96.0.10", NetPort: nil}, nnCtr); !ok {
		t.Fatalf("collapsed ephemeral NetPort==nil should match >=32768 peer rule")
	}
}

func TestK8sHTTPResolverRV0PaginationTargetFilterTemplateHashAndMultiContainer(t *testing.T) {
	var podQueries []string
	var rsRequests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/pods":
			podQueries = append(podQueries, r.URL.RawQuery)
			cont := r.URL.Query().Get("continue")
			if cont != "" && r.URL.Query().Has("resourceVersion") {
				http.Error(w, "continue cannot be combined with resourceVersion", http.StatusBadRequest)
				return
			}
			if cont == "" {
				_, _ = w.Write([]byte(`{
					"metadata":{"continue":"page2"},
					"items":[
						{
							"metadata":{"name":"non-jvm","namespace":"ns1","uid":"pod-nonjvm","ownerReferences":[{"kind":"ReplicaSet","name":"nonjvm-rs","controller":true}]},
							"status":{"containerStatuses":[{"name":"nginx","containerID":"containerd://cid-nginx"}]}
						},
						{
							"metadata":{"name":"single-jvm","namespace":"ns1","uid":"pod-single","labels":{"pod-template-hash":"7d9c"},"ownerReferences":[{"kind":"ReplicaSet","name":"single-rs","controller":true}]},
							"status":{"containerStatuses":[{"name":"app","containerID":"containerd://cid-new","imageID":"img@sha256:aaa","lastState":{"terminated":{"containerID":"containerd://cid-old"}}}]}
						}
					]
				}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"metadata":{},
				"items":[
					{
						"metadata":{"name":"multi-pod","namespace":"ns1","uid":"pod-multi","labels":{"controller-revision-hash":"rev-9"}},
						"status":{"containerStatuses":[
							{"name":"sidecar","containerID":"containerd://cid-sidecar"},
							{"name":"jvm","containerID":"containerd://cid-jvm"}
						]}
					}
				]
			}`))
		case strings.HasPrefix(r.URL.Path, "/apis/apps/v1/namespaces/ns1/replicasets/"):
			rsRequests++
			rsName := strings.TrimPrefix(r.URL.Path, "/apis/apps/v1/namespaces/ns1/replicasets/")
			if rsName == "nonjvm-rs" {
				t.Errorf("unexpected ReplicaSet fetch for non-JVM pod")
			}
			_, _ = w.Write([]byte(`{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"orders-api","controller":true}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := NewK8sHTTPResolver(srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := res.LoadPodIndexForTargets(
		context.Background(),
		map[string]bool{"pod-single": true, "pod-multi": true},
		map[string]bool{"cid-old": true, "cid-jvm": true},
	)
	if err != nil {
		t.Fatalf("LoadPodIndexForTargets failed: %v", err)
	}

	if len(podQueries) != 2 || !strings.Contains(podQueries[0], "resourceVersion=0") || strings.Contains(podQueries[1], "resourceVersion=") || !strings.Contains(podQueries[1], "continue=page2") {
		t.Fatalf("unexpected pod query params across pages: %v", podQueries)
	}
	if rsRequests != 1 {
		t.Fatalf("expected exactly 1 ReplicaSet request (skipping non-JVM pod), got %d", rsRequests)
	}

	// lastState.terminated.containerID resolves cleanly, plus single-container podUID fallback & TemplateHash.
	idTerm, ok, _ := idx.Resolve(context.Background(), "", "cid-old")
	if !ok || idTerm.WorkloadName != "orders-api" || idTerm.TemplateHash != "7d9c" {
		t.Fatalf("expected terminated cid-old to resolve orders-api with template_hash 7d9c, got ok=%v id=%+v", ok, idTerm)
	}
	if _, ok, _ := idx.Resolve(context.Background(), "pod-single", ""); !ok {
		t.Fatalf("expected single-container podUID fallback for pod-single")
	}

	// Multi-container pod must NOT resolve via podUID alone, only via explicit containerID.
	if _, ok, _ := idx.Resolve(context.Background(), "pod-multi", ""); ok {
		t.Fatalf("expected multi-container podUID-only lookup to return false")
	}
	idMulti, ok, _ := idx.Resolve(context.Background(), "pod-multi", "cid-jvm")
	if !ok || idMulti.ContainerName != "jvm" || idMulti.TemplateHash != "rev-9" {
		t.Fatalf("expected explicit cid-jvm lookup on multi-container pod to resolve container jvm + rev-9, got ok=%v id=%+v", ok, idMulti)
	}
}
