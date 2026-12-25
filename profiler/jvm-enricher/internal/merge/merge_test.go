package merge

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"go.yaml.in/yaml/v3"

	"io.mazewall/enricher-core/allowlist"
	"io.mazewall/enricher-core/schema"
)

func uint16Ptr(v uint16) *uint16 { return &v }

func TestMultiNodeIdempotentMergeKubescapeJoinAndSBOB040(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	fixturesDir := t.TempDir()

	cid := strings.Repeat("c", 64)
	podUID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

	profYAML := `apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
kind: ApplicationProfile
metadata:
  name: replicaset-orders
  namespace: prod
spec:
  containers:
    - name: orders
      opens:
        - path: /etc/hosts
          flags: ["O_RDONLY"]
        - path: /var/config/app.yml
          flags: ["O_RDONLY"]
      execs:
        - path: /bin/echo
          args: ["/bin/echo", "ok"]
      syscalls: ["openat", "execve"]
`
	nnYAML := `apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
kind: NetworkNeighborhood
metadata:
  name: replicaset-orders
  namespace: prod
spec:
  containers:
    - name: orders
      egress:
        - identifier: pg-db
          type: external
          ipAddress: 10.96.1.10
          ports:
            - name: tcp-5432
              protocol: TCP
              port: 5432
      ingress:
        - identifier: http-zero
          type: external
          ipAddress: 0.0.0.0
          ports:
            - name: tcp-0
              protocol: TCP
              port: 0
`
	profPath := filepath.Join(fixturesDir, "app-profile.yaml")
	nnPath := filepath.Join(fixturesDir, "net-neighborhood.yaml")
	if err := os.WriteFile(profPath, []byte(profYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nnPath, []byte(nnYAML), 0600); err != nil {
		t.Fatal(err)
	}

	mapPath := filepath.Join(fixturesDir, "container-map.json")
	mapJSON := `{"` + cid + `":{"namespace":"prod","workload_kind":"Deployment","workload_name":"orders","pod_name":"orders-abc","container_name":"orders","image_digest":"sha256:deadbeef"}}`
	if err := os.WriteFile(mapPath, []byte(mapJSON), 0600); err != nil {
		t.Fatal(err)
	}

	frameOpen := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Orders.loadHosts"}}
	frameNet := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.DbClient.connect"}}
	frameBind := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Health.bind"}}
	frameExec := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Tools.runEcho"}}
	frameRel := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Rel.open"}}

	// Delta 1 from node-a
	d1 := schema.DeltaDocument{
		SchemaVersion: 1,
		Node:          "node-a",
		Seq:           1,
		Containers: []schema.ContainerDelta{{
			PodUID:      podUID,
			ContainerID: cid,
			CgroupID:    100,
			JVMLabel:    allowlist.Temurin25Label,
			JVMBuildID:  allowlist.Temurin25BuildID,
			JVMSHA256:   allowlist.Temurin25JVMSHA256,
			QualityCounts: schema.QualityCounts{
				Resolved: 4,
			},
			Observations: []schema.DeltaObservation{
				{
					Class:             "open",
					Syscall:           "openat2",
					BehaviorKey:       "open:/etc/hosts:O_RDONLY",
					Path:              "/etc/hosts",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s1",
					NormalizedStackID: "ns1",
					Frames:            frameOpen,
					Count:             2,
				},
				{
					Class:             "exec",
					Syscall:           "exec",
					BehaviorKey:       "exec:/bin/echo",
					Path:              "/bin/echo",
					SpawnCorrelated:   true,
					CanonicalStackID:  "s2",
					NormalizedStackID: "ns2",
					Frames:            frameExec,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:relative:var/config/app.yml:O_RDONLY",
					Path:              "relative:var/config/app.yml",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s3",
					NormalizedStackID: "ns3",
					Frames:            frameRel,
					Count:             1,
				},
			},
		}},
	}
	// Delta 2 from node-b sharing the same Pod/Container partition (re-runs should never double-count)
	d2 := schema.DeltaDocument{
		SchemaVersion: 1,
		Node:          "node-b",
		Seq:           1,
		Containers: []schema.ContainerDelta{{
			PodUID:      podUID,
			ContainerID: cid,
			CgroupID:    200,
			JVMLabel:    allowlist.Temurin25Label,
			JVMBuildID:  allowlist.Temurin25BuildID,
			JVMSHA256:   allowlist.Temurin25JVMSHA256,
			QualityCounts: schema.QualityCounts{
				Resolved: 3,
			},
			Observations: []schema.DeltaObservation{
				{
					Class:             "open",
					Syscall:           "openat2",
					BehaviorKey:       "open:/etc/hosts:O_RDONLY",
					Path:              "/etc/hosts",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s1",
					NormalizedStackID: "ns1",
					Frames:            frameOpen,
					Count:             3,
				},
				{
					Class:             "net",
					Syscall:           "connect",
					BehaviorKey:       "net:egress:tcp:10.96.1.10:5432",
					NetProto:          "tcp",
					NetAddr:           "10.96.1.10",
					NetPort:           uint16Ptr(5432),
					CanonicalStackID:  "s4",
					NormalizedStackID: "ns4",
					Frames:            frameNet,
					Count:             1,
				},
				{
					Class:             "net",
					Syscall:           "bind",
					BehaviorKey:       "net:ingress:tcp:127.0.0.1:0",
					NetProto:          "tcp",
					NetAddr:           "127.0.0.1",
					NetPort:           uint16Ptr(0),
					CanonicalStackID:  "s5",
					NormalizedStackID: "ns5",
					Frames:            frameBind,
					Count:             1,
				},
			},
		}},
	}

	writeDelta := func(name string, d schema.DeltaDocument) {
		raw, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(deltasDir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeDelta("delta-node-a-000001-100.v1.json", d1)
	writeDelta("delta-node-b-000001-200.v1.json", d2)

	cfg := Config{
		DeltasDir:               deltasDir,
		OutputDir:               outDir,
		ProfilePath:             profPath,
		NetworkNeighborhoodPath: nnPath,
		ContainerMapPath:        mapPath,
		EmitSBOB:                true,
		Subject:                 "container",
	}
	doc1, err := RunOnce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}
	if doc1.PolicyEligibility || doc1.CoverageComplete || len(doc1.Workloads) != 1 {
		t.Fatalf("unexpected doc1 flags/workloads: %+v", doc1)
	}
	w := doc1.Workloads[0]
	if w.Identity.WorkloadName != "orders" || w.Identity.ImageDigest != "sha256:deadbeef" {
		t.Fatalf("unexpected resolved identity: %+v", w.Identity)
	}
	if w.QualityCounts.Resolved != 7 {
		t.Fatalf("expected merged resolved=7, got %d", w.QualityCounts.Resolved)
	}
	// Expect 4 matched (open:/etc/hosts count=5, exec:/bin/echo, egress:5432, ingress:0) & 1 unmatched (relative path!)
	if len(w.MatchedObservations) != 4 || len(w.UnmatchedObservations) != 1 {
		t.Fatalf("expected 4 matched & 1 unmatched, got %d / %d", len(w.MatchedObservations), len(w.UnmatchedObservations))
	}
	if w.UnmatchedObservations[0].Path != "relative:var/config/app.yml" {
		t.Fatalf("relative path should stay unmatched, got %+v", w.UnmatchedObservations[0])
	}

	// Second RunOnce on exact same deltasDir must be idempotent (zero double counting!).
	doc2, err := RunOnce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("second RunOnce failed: %v", err)
	}
	if doc2.Workloads[0].QualityCounts.Resolved != 7 {
		t.Fatalf("merger double counted on re-run: %d", doc2.Workloads[0].QualityCounts.Resolved)
	}

	// Verify generated SBOB 0.4.0 YAML conformance
	sbobRaw, err := os.ReadFile(filepath.Join(outDir, "runtime-profile.sbob040.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed sbobRuntimeProfile
	if err := yaml.Unmarshal(sbobRaw, &parsed); err != nil {
		t.Fatalf("parse generated sbob040: %v", err)
	}
	if parsed.APIVersion != "profiles.sbob/v1beta1" || parsed.Kind != "RuntimeProfile" || parsed.Subject != "container" {
		t.Fatalf("wrong sbob header: %s / %s / %s", parsed.APIVersion, parsed.Kind, parsed.Subject)
	}
	if _, hasManagedBy := parsed.Metadata.Annotations["sbob/managed-by"]; hasManagedBy {
		t.Fatal("learned SBOB must NEVER carry sbob/managed-by")
	}
	if parsed.Metadata.Annotations["sbob/completion"] != "partial" || parsed.Metadata.Annotations["sbob/status"] != "incomplete" {
		t.Fatalf("wrong completion/status annotations: %+v", parsed.Metadata.Annotations)
	}
	if len(parsed.Spec.Execs) != 1 || len(parsed.Spec.Execs[0].Args) != 1 || parsed.Spec.Execs[0].Args[0] != sbobExecRunToken {
		t.Fatalf("expected path-only exec args=[⋯⋯], got %+v", parsed.Spec.Execs)
	}
	hasExecve := false
	for _, s := range parsed.Spec.Syscalls {
		if strings.ToLower(s) != s {
			t.Fatalf("non-lowercase syscall name in SBOB: %q", s)
		}
		if s == "exec" {
			t.Fatal("SBOB spec.syscalls must normalize legacy 'exec' to 'execve'")
		}
		if s == "execve" {
			hasExecve = true
		}
	}
	if !hasExecve {
		t.Fatalf("expected 'execve' in SBOB spec.syscalls, got %v", parsed.Spec.Syscalls)
	}
}

func TestK8sHTTPResolverPodReplicaSetAndDigest(t *testing.T) {
	cid := strings.Repeat("d", 64)
	podUID := "11111111-2222-3333-4444-555555555555"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{
						"name":      "web-rs-xyz",
						"namespace": "apps",
						"uid":       podUID,
						"ownerReferences": []map[string]any{{
							"kind": "ReplicaSet",
							"name": "web-rs",
						}},
					},
					"status": map[string]any{
						"containerStatuses": []map[string]any{{
							"name":        "jvm",
							"containerID": "containerd://" + cid,
							"imageID":     "docker.io/library/eclipse-temurin@sha256:119a3d18f160a3e7655a66034d0f43beee31cd7b3b9142d57a5de29772011de6",
						}},
					},
				}},
			})
		case "/apis/apps/v1/namespaces/apps/replicasets/web-rs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"ownerReferences": []map[string]any{{
						"kind": "Deployment",
						"name": "web-api",
					}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	res, err := NewK8sHTTPResolver(srv.URL, "test-tok", certPEM)
	if err != nil {
		t.Fatal(err)
	}
	id, ok, err := res.Resolve(context.Background(), podUID, cid)
	if err != nil || !ok {
		t.Fatalf("Resolve failed: ok=%v err=%v", ok, err)
	}
	if id.WorkloadKind != "Deployment" || id.WorkloadName != "web-api" || id.ContainerName != "jvm" || !strings.HasPrefix(id.ImageDigest, "sha256:119a3d") {
		t.Fatalf("unexpected resolved identity: %+v", id)
	}
}

func TestMultiWorkloadSBOBIsolationAndProcessedFilesPruning(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	fixturesDir := t.TempDir()

	cidA := strings.Repeat("a", 64)
	cidB := strings.Repeat("b", 64)
	podA := "11111111-1111-1111-1111-111111111111"
	podB := "22222222-2222-2222-2222-222222222222"

	mapPath := filepath.Join(fixturesDir, "cmap.json")
	mapJSON := `{"` + cidA + `":{"namespace":"ns-a","workload_kind":"Deployment","workload_name":"orders","pod_name":"orders-1","container_name":"api"},"` +
		cidB + `":{"namespace":"ns-b","workload_kind":"StatefulSet","workload_name":"billing","pod_name":"billing-0","container_name":"worker"}}`
	if err := os.WriteFile(mapPath, []byte(mapJSON), 0600); err != nil {
		t.Fatal(err)
	}

	writeObsDelta := func(fileName string, seq uint64, podUID, cid string, cgID uint64, path string) {
		doc := schema.DeltaDocument{
			SchemaVersion: 1,
			Node:          "node-1",
			Seq:           seq,
			Containers: []schema.ContainerDelta{{
				PodUID:        podUID,
				ContainerID:   cid,
				CgroupID:      cgID,
				JVMLabel:      allowlist.Temurin25Label,
				JVMBuildID:    allowlist.Temurin25BuildID,
				JVMSHA256:     allowlist.Temurin25JVMSHA256,
				QualityCounts: schema.QualityCounts{Resolved: 1},
				Observations: []schema.DeltaObservation{{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:" + path + ":O_RDONLY",
					Path:              path,
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s-" + fileName,
					NormalizedStackID: "ns-" + fileName,
					Frames:            []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Worker.run"}},
					Count:             1,
				}},
			}},
		}
		raw, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.WriteFile(filepath.Join(deltasDir, fileName), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Start with 1 workload (top-level runtime-profile.sbob040.yaml gets created).
	writeObsDelta("delta-node-1-000001-1.v1.json", 1, podA, cidA, 1, "/etc/orders-only.conf")
	cfg := Config{
		DeltasDir:        deltasDir,
		OutputDir:        outDir,
		ContainerMapPath: mapPath,
		EmitSBOB:         true,
		Subject:          "container",
	}
	if _, err := RunOnce(context.Background(), cfg); err != nil {
		t.Fatalf("first RunOnce failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "runtime-profile.sbob040.yaml")); err != nil {
		t.Fatalf("expected single-workload runtime-profile.sbob040.yaml: %v", err)
	}

	// Add second distinct workload -> top-level file MUST be removed, and sbob/ holds 2 isolated profiles!
	writeObsDelta("delta-node-1-000002-2.v1.json", 2, podB, cidB, 2, "/etc/billing-only.conf")
	doc2, err := RunOnce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("second RunOnce failed: %v", err)
	}
	if doc2.SBOBProfilesEmitted != 2 {
		t.Fatalf("expected SBOBProfilesEmitted=2, got %d", doc2.SBOBProfilesEmitted)
	}
	if _, err := os.Stat(filepath.Join(outDir, "runtime-profile.sbob040.yaml")); !os.IsNotExist(err) {
		t.Fatal("stale single-workload runtime-profile.sbob040.yaml must be removed when >1 workloads exist")
	}

	var idx SBOBIndexDocument
	idxRaw, err := os.ReadFile(filepath.Join(outDir, "sbob", "index.json"))
	if err != nil {
		t.Fatalf("read sbob/index.json: %v", err)
	}
	if err := json.Unmarshal(idxRaw, &idx); err != nil {
		t.Fatalf("decode sbob/index.json: %v", err)
	}
	if idx.PolicyEligibility || idx.CoverageComplete || len(idx.Profiles) != 2 {
		t.Fatalf("unexpected sbob index: %+v", idx)
	}

	for _, entry := range idx.Profiles {
		raw, err := os.ReadFile(filepath.Join(outDir, "sbob", entry.File))
		if err != nil {
			t.Fatalf("read %s: %v", entry.File, err)
		}
		text := string(raw)
		if entry.WorkloadName == "orders" && (strings.Contains(text, "billing-only") || !strings.Contains(text, "orders-only")) {
			t.Fatalf("orders SBOB leaked or missed paths:\n%s", text)
		}
		if entry.WorkloadName == "billing" && (strings.Contains(text, "orders-only") || !strings.Contains(text, "billing-only")) {
			t.Fatalf("billing SBOB leaked or missed paths:\n%s", text)
		}
	}

	// Simulate GC eviction of delta-node-1-000001-1.v1.json -> .merger-state.json must prune evicted file
	// while keeping accumulated partition counts intact and not double-counting remaining file!
	if err := os.Remove(filepath.Join(deltasDir, "delta-node-1-000001-1.v1.json")); err != nil {
		t.Fatal(err)
	}
	doc3, err := RunOnce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("third RunOnce after eviction failed: %v", err)
	}
	if len(doc3.ProcessedDeltaFiles) != 1 || doc3.ProcessedDeltaFiles[0] != "delta-node-1-000002-2.v1.json" {
		t.Fatalf("expected pruned ProcessedDeltaFiles=[delta-node-1-000002-2.v1.json], got %v", doc3.ProcessedDeltaFiles)
	}
	if len(doc3.Workloads) != 2 || doc3.Workloads[0].QualityCounts.Resolved != 1 || doc3.Workloads[1].QualityCounts.Resolved != 1 {
		t.Fatalf("expected accumulated counts preserved without double-counting: %+v", doc3.Workloads)
	}
}

func TestK8sHTTPResolverTokenRotationPaginationNodeSelectorAndContainerTypes(t *testing.T) {
	var expectedToken atomic.Value
	expectedToken.Store("Bearer token-v1")

	cidInit := strings.Repeat("1", 64)
	cidEphem := strings.Repeat("2", 64)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := expectedToken.Load().(string)
		if r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v1/pods" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		if q.Get("fieldSelector") != "spec.nodeName=worker-7" {
			t.Fatalf("unexpected fieldSelector %q", q.Get("fieldSelector"))
		}
		if q.Get("continue") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": "page-2"},
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "p1", "namespace": "default", "uid": "u1"},
					"status": map[string]any{
						"initContainerStatuses": []map[string]any{{
							"name":        "init-db",
							"containerID": "containerd://" + cidInit,
							"imageID":     "img@sha256:aaa",
						}},
					},
				}},
			})
			return
		}
		if q.Get("continue") == "page-2" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"continue": ""},
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "p2", "namespace": "default", "uid": "u2"},
					"status": map[string]any{
						"ephemeralContainerStatuses": []map[string]any{{
							"name":        "debug-jvm",
							"containerID": "cri-o://" + cidEphem,
							"imageID":     "img@sha256:bbb",
						}},
					},
				}},
			})
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(tokenPath, []byte("token-v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}

	res, err := NewK8sHTTPResolverFromFiles(srv.URL, tokenPath, caPath, "worker-7")
	if err != nil {
		t.Fatalf("NewK8sHTTPResolverFromFiles failed: %v", err)
	}
	idx1, err := res.LoadPodIndex(context.Background())
	if err != nil {
		t.Fatalf("LoadPodIndex v1 failed: %v", err)
	}
	if id, ok, _ := idx1.Resolve(context.Background(), "", cidInit); !ok || id.ContainerName != "init-db" {
		t.Fatalf("missing init container across pagination: ok=%v id=%+v", ok, id)
	}
	if id, ok, _ := idx1.Resolve(context.Background(), "", cidEphem); !ok || id.ContainerName != "debug-jvm" {
		t.Fatalf("missing ephemeral container across pagination: ok=%v id=%+v", ok, id)
	}

	// Rotate ServiceAccount token in both API server and token file -> next call must seamlessly use token-v2.
	expectedToken.Store("Bearer token-v2")
	if err := os.WriteFile(tokenPath, []byte("token-v2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := res.LoadPodIndex(context.Background()); err != nil {
		t.Fatalf("LoadPodIndex after token rotation failed: %v", err)
	}
}

func TestMergerHealthServerLifecycle(t *testing.T) {
	srv, err := StartHealthServer("127.0.0.1:0", func() MergerMetricsSnapshot {
		return MergerMetricsSnapshot{
			ReconcilesTotal:     4,
			WorkloadsActive:     2,
			SBOBProfilesEmitted: 2,
		}
	})
	if err != nil {
		t.Fatalf("StartHealthServer failed: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	base := "http://" + srv.Addr()
	checkStatus := func(method, path string, wantCode int, wantSub string) {
		t.Helper()
		req, _ := http.NewRequest(method, base+path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s status=%d want %d (body=%q)", method, path, resp.StatusCode, wantCode, string(raw))
		}
		if wantSub != "" && !strings.Contains(string(raw), wantSub) {
			t.Fatalf("%s %s body %q missing %q", method, path, string(raw), wantSub)
		}
	}

	checkStatus(http.MethodGet, "/healthz", http.StatusOK, "ok")
	checkStatus(http.MethodGet, "/readyz", http.StatusServiceUnavailable, "not ready")
	srv.SetReady(true)
	checkStatus(http.MethodGet, "/readyz", http.StatusOK, "ready")
	checkStatus(http.MethodPost, "/healthz", http.StatusMethodNotAllowed, "")
	checkStatus(http.MethodGet, "/metrics", http.StatusOK, "mw_merger_sbob_profiles_emitted 2")
	srv.SetHealthy(false)
	checkStatus(http.MethodGet, "/healthz", http.StatusServiceUnavailable, "unhealthy")
	checkStatus(http.MethodGet, "/readyz", http.StatusServiceUnavailable, "not ready")
}

func TestKubescapePatternMatchingAndMultiArgvRunOncePreservation(t *testing.T) {
	prof := &KubescapeProfile{
		Containers: map[string]kubescapeContainer{
			"app": {
				Name: "app",
				Opens: []kubescapeOpen{
					{Path: "/tmp/work/*/data.bin", Flags: []string{"O_RDONLY"}},
					{Path: "/tmp/jobs/⋯/req-⋯.tmp", Flags: []string{"O_WRONLY"}},
					{Path: "/var/log/app/*", Flags: []string{"O_WRONLY"}},
				},
			},
		},
	}
	obs := []schema.DeltaObservation{
		{Class: "open", BehaviorKey: "1", Path: "/tmp/work/tenant-a/data.bin", OpenFlags: []string{"O_RDONLY"}},
		{Class: "open", BehaviorKey: "2", Path: "/tmp/jobs/<uuid>/req-<uuid>.tmp", OpenFlags: []string{"O_WRONLY", "O_CREAT"}},
		{Class: "open", BehaviorKey: "3", Path: "/var/log/app/sub/events.log", OpenFlags: []string{"O_WRONLY"}},
		{Class: "open", BehaviorKey: "4", Path: "/tmp/jobs/<uuid>/other.tmp", OpenFlags: []string{"O_WRONLY"}},
		{Class: "open", BehaviorKey: "5", Path: "/tmp/work/a/b/data.bin", OpenFlags: []string{"O_RDONLY"}},
	}
	matched, unmatched := JoinContainerObservations("app", obs, prof, nil)
	if len(matched) != 3 || len(unmatched) != 2 {
		t.Fatalf("expected 3 matched (mid-path *, inline req-⋯.tmp, trailing /*) and 2 unmatched, got matched=%+v unmatched=%+v", matched, unmatched)
	}

	// Verify two distinct ExecArgs for the same Path and NormalizedStackID survive RunOnce merge into SBOB spec.execs.
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	doc := schema.DeltaDocument{
		SchemaVersion: 1,
		Node:          "node-1",
		Seq:           1,
		Containers: []schema.ContainerDelta{{
			PodUID:        "pod-exec",
			ContainerID:   strings.Repeat("e", 64),
			CgroupID:      99,
			JVMLabel:      allowlist.Temurin25Label,
			JVMBuildID:    allowlist.Temurin25BuildID,
			JVMSHA256:     allowlist.Temurin25JVMSHA256,
			QualityCounts: schema.QualityCounts{Resolved: 2},
			Observations: []schema.DeltaObservation{
				{
					Class:             "exec",
					Syscall:           "execve",
					BehaviorKey:       "exec:/usr/bin/git:argv=1111",
					Path:              "/usr/bin/git",
					ExecArgs:          []string{"/usr/bin/git", "status"},
					CanonicalStackID:  "s-same",
					NormalizedStackID: "ns-same",
					Frames:            []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Git.run"}},
					Count:             1,
				},
				{
					Class:             "exec",
					Syscall:           "execve",
					BehaviorKey:       "exec:/usr/bin/git:argv=2222",
					Path:              "/usr/bin/git",
					ExecArgs:          []string{"/usr/bin/git", "log"},
					CanonicalStackID:  "s-same",
					NormalizedStackID: "ns-same",
					Frames:            []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Git.run"}},
					Count:             1,
				},
			},
		}},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(filepath.Join(deltasDir, "delta-node-1-000001-1.v1.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	outDoc, err := RunOnce(context.Background(), Config{
		DeltasDir: deltasDir,
		OutputDir: outDir,
		EmitSBOB:  true,
		Subject:   "container",
	})
	if err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}
	if len(outDoc.Workloads) != 1 || len(outDoc.Workloads[0].UnmatchedObservations) != 2 {
		t.Fatalf("expected both distinct argv observations preserved, got %+v", outDoc.Workloads)
	}
	sbobRaw, err := os.ReadFile(filepath.Join(outDir, "runtime-profile.sbob040.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rp sbobRuntimeProfile
	if err := yaml.Unmarshal(sbobRaw, &rp); err != nil {
		t.Fatal(err)
	}
	if len(rp.Spec.Execs) != 2 {
		t.Fatalf("expected 2 distinct spec.execs entries in SBOB, got %+v", rp.Spec.Execs)
	}
}

func TestMergerPreservesCachedIdentityAfterPodDeletionAndCapsPartitions(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	fixturesDir := t.TempDir()

	cid1 := strings.Repeat("1", 64)
	cid2 := strings.Repeat("2", 64)
	cid3 := strings.Repeat("3", 64)
	pod1 := "11111111-aaaa-bbbb-cccc-000000000001"
	pod2 := "22222222-aaaa-bbbb-cccc-000000000002"
	pod3 := "33333333-aaaa-bbbb-cccc-000000000003"

	mapPath := filepath.Join(fixturesDir, "cmap.json")
	if err := os.WriteFile(mapPath, []byte(`{"`+cid1+`":{"namespace":"prod","workload_kind":"Deployment","workload_name":"orders-api","pod_name":"orders-api-1","container_name":"orders-api"}}`), 0600); err != nil {
		t.Fatal(err)
	}

	writeDelta := func(fileName string, seq uint64, podUID, cid string) {
		doc := schema.DeltaDocument{
			SchemaVersion: 1,
			Node:          "node-1",
			Seq:           seq,
			Containers: []schema.ContainerDelta{{
				PodUID:        podUID,
				ContainerID:   cid,
				CgroupID:      seq,
				JVMLabel:      allowlist.Temurin25Label,
				JVMBuildID:    allowlist.Temurin25BuildID,
				JVMSHA256:     allowlist.Temurin25JVMSHA256,
				QualityCounts: schema.QualityCounts{Resolved: 1},
				Observations: []schema.DeltaObservation{{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/etc/hosts:O_RDONLY",
					Path:              "/etc/hosts",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s1",
					NormalizedStackID: "ns1",
					Frames:            []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.App.run"}},
					Count:             1,
				}},
			}},
		}
		raw, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.WriteFile(filepath.Join(deltasDir, fileName), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Run 1: resolve orders-api identity -> emits orders-api SBOB profile.
	writeDelta("delta-node-1-000001-1.v1.json", 1, pod1, cid1)
	if _, err := RunOnce(context.Background(), Config{
		DeltasDir:        deltasDir,
		OutputDir:        outDir,
		ContainerMapPath: mapPath,
		EmitSBOB:         true,
		Subject:          "container",
	}); err != nil {
		t.Fatalf("RunOnce 1 failed: %v", err)
	}

	// Run 2: resolver no longer knows pod1/cid1 (simulates pod deletion/rollout) -> cached identity persists!
	emptyMapPath := filepath.Join(fixturesDir, "empty-cmap.json")
	if err := os.WriteFile(emptyMapPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	doc2, err := RunOnce(context.Background(), Config{
		DeltasDir:        deltasDir,
		OutputDir:        outDir,
		ContainerMapPath: emptyMapPath,
		EmitSBOB:         true,
		Subject:          "container",
	})
	if err != nil {
		t.Fatalf("RunOnce 2 failed: %v", err)
	}
	if len(doc2.Workloads) != 1 || doc2.Workloads[0].Identity.WorkloadName != "orders-api" {
		t.Fatalf("expected persisted workload identity orders-api after pod removal, got %+v", doc2.Workloads)
	}
	matches, _ := filepath.Glob(filepath.Join(outDir, "sbob", "orders-api-*.sbob040.yaml"))
	if len(matches) != 1 {
		t.Fatalf("expected preserved sbob/orders-api-*.sbob040.yaml, got %v", matches)
	}

	// Run 3: ingest 2 more partitions with MaxPartitions=2 -> oldest (pod1) is evicted, pod2 and pod3 kept.
	writeDelta("delta-node-1-000002-2.v1.json", 2, pod2, cid2)
	writeDelta("delta-node-1-000003-3.v1.json", 3, pod3, cid3)
	doc3, err := RunOnce(context.Background(), Config{
		DeltasDir:     deltasDir,
		OutputDir:     outDir,
		EmitSBOB:      true,
		Subject:       "container",
		MaxPartitions: 2,
	})
	if err != nil {
		t.Fatalf("RunOnce 3 with MaxPartitions=2 failed: %v", err)
	}
	if len(doc3.Workloads) != 2 {
		t.Fatalf("expected 2 partitions retained under MaxPartitions=2, got %d", len(doc3.Workloads))
	}
	kept := map[string]bool{}
	for _, w := range doc3.Workloads {
		kept[w.PodUID] = true
	}
	if kept[pod1] || !kept[pod2] || !kept[pod3] {
		t.Fatalf("expected oldest partition pod1 evicted and pod2/pod3 kept, got %v", kept)
	}
}

func TestK8sHTTPResolverPrefersControllerOwnerReference(t *testing.T) {
	cid := strings.Repeat("f", 64)
	podUID := "99999999-1111-2222-3333-444444444444"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{
						"name":      "web-rs-abc",
						"namespace": "apps",
						"uid":       podUID,
						"ownerReferences": []map[string]any{
							{"kind": "ConfigMap", "name": "non-controller-ref", "controller": false},
							{"kind": "ReplicaSet", "name": "web-rs", "controller": true},
						},
					},
					"status": map[string]any{
						"containerStatuses": []map[string]any{{
							"name":        "jvm",
							"containerID": "containerd://" + cid,
							"imageID":     "docker.io/library/eclipse-temurin@sha256:aaa",
						}},
					},
				}},
			})
		case "/apis/apps/v1/namespaces/apps/replicasets/web-rs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"ownerReferences": []map[string]any{
						{"kind": "CustomResource", "name": "umbrella-non-ctrl", "controller": false},
						{"kind": "Deployment", "name": "web-deploy", "controller": true},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	res, err := NewK8sHTTPResolver(srv.URL, "test-tok", certPEM)
	if err != nil {
		t.Fatal(err)
	}
	id, ok, err := res.Resolve(context.Background(), podUID, cid)
	if err != nil || !ok {
		t.Fatalf("Resolve failed: ok=%v err=%v", ok, err)
	}
	if id.WorkloadKind != "Deployment" || id.WorkloadName != "web-deploy" || id.ContainerName != "jvm" {
		t.Fatalf("expected controller owner Deployment/web-deploy, got %+v", id)
	}
}

func TestUnifiedKubescapeContainerProfileNodeRejectionsAndBounds(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	fixturesDir := t.TempDir()

	cid := strings.Repeat("d", 64)
	podUID := "bbbbbbbb-1111-2222-3333-cccccccccccc"

	// Real Kubescape 1.43.0 unified ContainerProfile shape: top-level spec.opens/execs/egress,
	// container name via label, symlink target path + argv[0], concrete UUID opens, and /proc/⋯/stat.
	cpYAML := `apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
kind: ContainerProfile
metadata:
  name: replicaset-orders-demo-59f777f567-orders-d199
  namespace: mw-e2e-demo
  labels:
    kubescape.io/workload-container-name: orders
    kubescape.io/workload-kind: Deployment
    kubescape.io/workload-name: orders-demo
spec:
  architectures: ["amd64"]
  opens:
    - path: /etc/hosts
      flags: ["O_CLOEXEC", "O_RDONLY"]
    - path: /tmp/demo-work/133bf338-300b-43f4-bfca-443333baae1d/item.dat
      flags: ["O_CREAT", "O_TRUNC", "O_RDONLY", "O_WRONLY"]
    - path: /proc/⋯/stat
      flags: ["O_RDONLY"]
  execs:
    - path: /usr/lib/cargo/bin/coreutils/echo
      args: ["/bin/echo", "mazewall-e2e-ping"]
  egress:
    - identifier: e5e8ca3d76f701a19b7478fdc1c8c24ccc6cef9902b52c8c7e015439e2a1ddf3
      type: internal
      ipAddress: ""
      ports:
        - name: UDP-53
          protocol: UDP
          port: 53
`
	cpPath := filepath.Join(fixturesDir, "container-profile.yaml")
	if err := os.WriteFile(cpPath, []byte(cpYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNetworkNeighborhood(cpPath); err != nil {
		t.Fatalf("LoadNetworkNeighborhood should accept unified ContainerProfile: %v", err)
	}
	badPath := filepath.Join(fixturesDir, "bad-kind.yaml")
	if err := os.WriteFile(badPath, []byte("kind: Pod\nmetadata:\n  name: p\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNetworkNeighborhood(badPath); err == nil {
		t.Fatal("expected LoadNetworkNeighborhood to reject kind Pod")
	}

	mapPath := filepath.Join(fixturesDir, "cmap.json")
	if err := os.WriteFile(mapPath, []byte(`{"`+cid+`":{"namespace":"mw-e2e-demo","workload_kind":"Deployment","workload_name":"orders-demo","pod_name":"orders-demo-1","container_name":"orders"}}`), 0600); err != nil {
		t.Fatal(err)
	}

	frames := []schema.StackFrame{{FrameType: "jvm", FunctionName: "void ClusterDemoApp.main(java.lang.String[])"}}
	nodeRej := schema.UnpinnedRejection{PID: 4242, Reason: "unpinned_jvm", Error: "host jdk"}
	legacyRej := schema.UnpinnedRejection{PID: 4343, Reason: "unpinned_jvm", Error: "legacy host jdk"}

	// Delta 1: legacy node rejection-only CgroupID:0 container + document-level rejection (must NOT create cg-0 workload).
	d1 := schema.DeltaDocument{
		SchemaVersion:      1,
		Node:               "microk8s-node",
		Seq:                1,
		UnpinnedRejections: []schema.UnpinnedRejection{nodeRej},
		Containers: []schema.ContainerDelta{{
			CgroupID:           0,
			UnpinnedRejections: []schema.UnpinnedRejection{legacyRej},
			Observations:       []schema.DeltaObservation{},
		}},
	}
	// Delta 2: active orders container exercising all 4 previously unmatched shapes + 1 negative mismatch.
	d2 := schema.DeltaDocument{
		SchemaVersion: 1,
		Node:          "microk8s-node",
		Seq:           2,
		Containers: []schema.ContainerDelta{{
			PodUID:      podUID,
			ContainerID: cid,
			CgroupID:    700,
			JVMLabel:    allowlist.Temurin25Label,
			JVMBuildID:  allowlist.Temurin25BuildID,
			JVMSHA256:   allowlist.Temurin25JVMSHA256,
			QualityCounts: schema.QualityCounts{
				Resolved: 6,
			},
			Observations: []schema.DeltaObservation{
				{
					Class:             "exec",
					Syscall:           "execve",
					BehaviorKey:       "exec:/bin/echo",
					Path:              "/bin/echo",
					CanonicalStackID:  "s1",
					NormalizedStackID: "ns1",
					Frames:            frames,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/tmp/demo-work/<uuid>/item.dat:O_CREAT,O_TRUNC,O_WRONLY",
					Path:              "/tmp/demo-work/<uuid>/item.dat",
					OpenFlags:         []string{"O_CREAT", "O_TRUNC", "O_WRONLY"},
					CanonicalStackID:  "s2",
					NormalizedStackID: "ns2",
					Frames:            frames,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/proc/<num>/stat:O_RDONLY",
					Path:              "/proc/<num>/stat",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s3",
					NormalizedStackID: "ns3",
					Frames:            frames,
					Count:             1,
				},
				{
					Class:             "net",
					Syscall:           "connect",
					BehaviorKey:       "net:egress:udp:10.152.183.10:53",
					NetProto:          "udp",
					NetAddr:           "10.152.183.10",
					NetPort:           uint16Ptr(53),
					CanonicalStackID:  "s4",
					NormalizedStackID: "ns4",
					Frames:            frames,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/tmp/demo-work/not-a-uuid/item.dat:O_RDONLY",
					Path:              "/tmp/demo-work/not-a-uuid/item.dat",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s5",
					NormalizedStackID: "ns5",
					Frames:            frames,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/etc/unobserved:O_RDONLY",
					Path:              "/etc/unobserved",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s6",
					NormalizedStackID: "ns6",
					Frames:            frames,
					Count:             2,
				},
			},
		}},
	}
	for name, d := range map[string]schema.DeltaDocument{
		"delta-microk8s-000001-1.v1.json": d1,
		"delta-microk8s-000002-2.v1.json": d2,
	} {
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(deltasDir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Pass ONLY ProfilePath (no NetworkNeighborhoodPath) and MaxObservationsPerPartition=5 so 6th obs drops cleanly.
	doc, err := RunOnce(context.Background(), Config{
		DeltasDir:                   deltasDir,
		OutputDir:                   outDir,
		ProfilePath:                 cpPath,
		ContainerMapPath:            mapPath,
		EmitSBOB:                    true,
		Subject:                     "container",
		MaxObservationsPerPartition: 5,
	})
	if err != nil {
		t.Fatalf("RunOnce with unified ContainerProfile failed: %v", err)
	}
	if len(doc.Workloads) != 1 || doc.SBOBProfilesEmitted != 1 {
		t.Fatalf("expected exactly 1 workload and 1 SBOB (no phantom cg-0), got workloads=%d sbob=%d", len(doc.Workloads), doc.SBOBProfilesEmitted)
	}
	if len(doc.UnpinnedRejections) != 2 {
		t.Fatalf("expected 2 document-level unpinned rejections, got %+v", doc.UnpinnedRejections)
	}
	w := doc.Workloads[0]
	if len(w.UnpinnedRejections) != 0 {
		t.Fatalf("expected zero leaked host rejections in orders workload, got %+v", w.UnpinnedRejections)
	}
	if len(w.MatchedObservations) != 4 || len(w.UnmatchedObservations) != 1 {
		t.Fatalf("expected 4 matched and 1 unmatched (5 kept of 6 under cap=5), got matched=%d unmatched=%d", len(w.MatchedObservations), len(w.UnmatchedObservations))
	}
	if w.QualityCounts.Dropped != 2 {
		t.Fatalf("expected QualityCounts.Dropped=2 for capped 6th observation, got %d", w.QualityCounts.Dropped)
	}
	if cgFiles, _ := filepath.Glob(filepath.Join(outDir, "sbob", "cg-0-*.sbob040.yaml")); len(cgFiles) != 0 {
		t.Fatalf("unexpected phantom cg-0 SBOB emitted: %v", cgFiles)
	}
	stateRaw, err := os.ReadFile(filepath.Join(outDir, mergerStateFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateRaw), "\n  \"") {
		t.Fatalf("expected compact .merger-state.json without indentation")
	}
	// Verify second RunOnce reloads compact .merger-state.json cleanly.
	if _, err := RunOnce(context.Background(), Config{
		DeltasDir:   deltasDir,
		OutputDir:   outDir,
		ProfilePath: cpPath,
		EmitSBOB:    true,
		Subject:     "container",
	}); err != nil {
		t.Fatalf("second RunOnce reload failed: %v", err)
	}
	if !segmentMatchesPattern("/tmp/demo-work/133bf338-300b-43f4-bfca-443333baae1d/item.dat", "/tmp/demo-work/⋯/item.dat") {
		t.Fatal("expected exact clean UUID check helper sanity")
	}
	if segmentMatchesPattern("<num>", "self") {
		t.Fatal("<num> must not match non-numeric 'self'")
	}
}

func TestCompactMergerStateDeduplicatesAndHydratesStacks(t *testing.T) {
	frames := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "App.work"}}
	st := &mergerState{
		SchemaVersion:  1,
		ProcessedFiles: map[string]bool{},
		Partitions: map[string]*partitionAccum{
			"p1": {
				PartitionKey: "p1",
				Observations: map[string]schema.DeltaObservation{
					"k1": {BehaviorKey: "open:/a:O_RDONLY", NormalizedStackID: "sid-1", Frames: frames},
					"k2": {BehaviorKey: "open:/b:O_RDONLY", NormalizedStackID: "sid-1", Frames: frames},
				},
			},
		},
	}
	compact := compactMergerStateForDisk(st)
	if len(compact.Partitions["p1"].Stacks) != 1 {
		t.Fatalf("expected 1 deduplicated stack entry, got %d", len(compact.Partitions["p1"].Stacks))
	}
	for k, o := range compact.Partitions["p1"].Observations {
		if len(o.Frames) != 0 {
			t.Fatalf("expected inline Frames stripped on %s, got %+v", k, o.Frames)
		}
	}
	path := filepath.Join(t.TempDir(), ".merger-state.json")
	if err := atomicWriteJSON(path, compact, false); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadMergerState(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, o := range loaded.Partitions["p1"].Observations {
		if len(o.Frames) != 1 || o.Frames[0].FunctionName != "App.work" {
			t.Fatalf("expected hydrated Frames on %s, got %+v", k, o.Frames)
		}
	}
}
