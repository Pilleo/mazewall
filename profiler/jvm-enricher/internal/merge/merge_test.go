package merge

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/schema"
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
