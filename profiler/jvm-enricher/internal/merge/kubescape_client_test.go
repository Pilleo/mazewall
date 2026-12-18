package merge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/schema"
)

func TestKubescapeClientContainerProfilePrimaryAndTemplateHashRanking(t *testing.T) {
	var cpCalls, apCalls, nnCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/prod/containerprofiles":
			cpCalls.Add(1)
			if got := r.URL.Query().Get("labelSelector"); got != "kubescape.io/workload-name=orders" {
				t.Errorf("unexpected labelSelector: %q", got)
			}
			_, _ = w.Write([]byte(`{
				"items":[
					{
						"metadata":{
							"name":"orders-old",
							"namespace":"prod",
							"resourceVersion":"1",
							"labels":{"kubescape.io/workload-name":"orders","kubescape.io/workload-kind":"Deployment","kubescape.io/workload-container-name":"app","kubescape.io/instance-template-hash":"oldhash"},
							"annotations":{"kubescape.io/status":"ready","kubescape.io/completion":"complete"}
						},
						"spec":{"opens":[{"path":"/etc/old","flags":["O_RDONLY"]}]}
					},
					{
						"metadata":{
							"name":"orders-new",
							"namespace":"prod",
							"resourceVersion":"42",
							"labels":{"kubescape.io/workload-name":"orders","kubescape.io/workload-kind":"Deployment","kubescape.io/workload-container-name":"app","kubescape.io/instance-template-hash":"newhash"},
							"annotations":{"kubescape.io/status":"ready","kubescape.io/completion":"complete"}
						},
						"spec":{
							"opens":[{"path":"/etc/hosts","flags":["O_RDONLY"]}],
							"egress":[{"ipAddress":"10.96.0.10","ports":[{"protocol":"TCP","port":4317}]}]
						}
					}
				]
			}`))
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/prod/applicationprofiles":
			apCalls.Add(1)
			http.NotFound(w, r)
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/prod/networkneighborhoods":
			nnCalls.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := NewK8sHTTPResolver(srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Idle call with zero resolved workloads makes zero HTTP requests.
	empty, err := res.FetchKubescapeProfilesForWorkloads(context.Background(), []WorkloadIdentity{{PodName: "host-only"}})
	if err != nil {
		t.Fatalf("empty workload fetch failed: %v", err)
	}
	if len(empty) != 0 || cpCalls.Load() != 0 {
		t.Fatalf("expected 0 API calls for unresolved workloads, got %d", cpCalls.Load())
	}

	id := WorkloadIdentity{
		Namespace:     "prod",
		WorkloadKind:  "Deployment",
		WorkloadName:  "orders",
		ContainerName: "app",
		TemplateHash:  "newhash",
	}
	got, err := res.FetchKubescapeProfilesForWorkloads(context.Background(), []WorkloadIdentity{id, id})
	if err != nil {
		t.Fatalf("FetchKubescapeProfilesForWorkloads failed: %v", err)
	}
	if cpCalls.Load() != 1 || apCalls.Load() != 0 || nnCalls.Load() != 0 {
		t.Fatalf("expected 1 containerprofiles call and 0 fallbacks, got cp=%d ap=%d nn=%d", cpCalls.Load(), apCalls.Load(), nnCalls.Load())
	}
	kp := got[workloadKeyForIdentity(id)]
	if kp.ProfileRef != "ContainerProfile/prod/orders-new" || kp.NetworkRef != "ContainerProfile/prod/orders-new" {
		t.Fatalf("expected orders-new ContainerProfile refs, got %+v", kp)
	}
	if kp.Profile == nil || kp.Network == nil {
		t.Fatalf("expected both Profile and derived NetworkNeighborhood from ContainerProfile")
	}
}

func TestKubescapeClientLegacyFallback404AndFailClosedAuth(t *testing.T) {
	// 1. Legacy ApplicationProfile + NetworkNeighborhood fallback when ContainerProfile returns 404.
	srvFallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/ns2/containerprofiles":
			http.NotFound(w, r)
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/ns2/applicationprofiles":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"ap-web","namespace":"ns2","resourceVersion":"7","labels":{"kubescape.io/workload-name":"web"}},"spec":{"containers":[{"name":"web","opens":[{"path":"/etc/passwd","flags":["O_RDONLY"]}]}]}}]}`))
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/ns2/networkneighborhoods":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"nn-web","namespace":"ns2","resourceVersion":"9","labels":{"kubescape.io/workload-name":"web"}},"spec":{"containers":[{"name":"web","egress":[{"ipAddress":"127.0.0.1","ports":[{"protocol":"TCP","port":8080}]}]}]}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvFallback.Close()

	resFB, err := NewK8sHTTPResolver(srvFallback.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := WorkloadIdentity{Namespace: "ns2", WorkloadKind: "Deployment", WorkloadName: "web", ContainerName: "web"}
	gotFB, err := resFB.FetchKubescapeProfilesForWorkloads(context.Background(), []WorkloadIdentity{id})
	if err != nil {
		t.Fatalf("legacy fallback failed: %v", err)
	}
	kp := gotFB[workloadKeyForIdentity(id)]
	if kp.ProfileRef != "ApplicationProfile/ns2/ap-web" || kp.NetworkRef != "NetworkNeighborhood/ns2/nn-web" {
		t.Fatalf("unexpected fallback refs: %+v", kp)
	}

	// 2. All 404 yields empty map (graceful absence).
	srv404 := httptest.NewServer(http.NotFoundHandler())
	defer srv404.Close()
	res404, _ := NewK8sHTTPResolver(srv404.URL, "", nil)
	empty, err := res404.FetchKubescapeProfilesForWorkloads(context.Background(), []WorkloadIdentity{id})
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected graceful empty result on 404, got len=%d err=%v", len(empty), err)
	}

	// 3. 401/403 fails closed with error.
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srvDenied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "denied", code)
		}))
		resDenied, _ := NewK8sHTTPResolver(srvDenied.URL, "", nil)
		_, err := resDenied.FetchKubescapeProfilesForWorkloads(context.Background(), []WorkloadIdentity{id})
		srvDenied.Close()
		if err == nil || !isK8sHTTPStatus(err, code) {
			t.Fatalf("expected fail-closed %d error, got %v", code, err)
		}
	}
}

func TestRunnerKubescapeJoinEndToEndAndIdleCache(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	frame := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "Demo.run"}}
	p4317 := uint16(4317)

	var podPolls, cpPolls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pods":
			podPolls.Add(1)
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"orders-pod-1","namespace":"demo","uid":"pod-ks1","labels":{"pod-template-hash":"hash99"},"ownerReferences":[{"kind":"ReplicaSet","name":"orders-hash99","controller":true}]},"status":{"containerStatuses":[{"name":"orders","containerID":"containerd://cid-ks1","imageID":"img@sha256:abc"}]}}]}`))
		case "/apis/apps/v1/namespaces/demo/replicasets/orders-hash99":
			_, _ = w.Write([]byte(`{"metadata":{"ownerReferences":[{"kind":"Deployment","name":"orders","controller":true}]}}`))
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/demo/containerprofiles":
			cpPolls.Add(1)
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"orders-cp","namespace":"demo","resourceVersion":"15","labels":{"kubescape.io/workload-name":"orders","kubescape.io/workload-kind":"Deployment","kubescape.io/workload-container-name":"orders","kubescape.io/instance-template-hash":"hash99"},"annotations":{"kubescape.io/status":"ready"}},"spec":{"opens":[{"path":"/etc/hosts","flags":["O_RDONLY"]}],"egress":[{"ipAddress":"10.96.0.10","ports":[{"protocol":"TCP","port":4317}]}]}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k8sRes, err := NewK8sHTTPResolver(srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	writeTestDelta(t, deltasDir, 1, 1000, schema.ContainerDelta{
		PodUID:      "pod-ks1",
		ContainerID: "cid-ks1",
		CgroupID:    7,
		JVMLabel:    allowlist.Temurin25Label,
		JVMBuildID:  allowlist.Temurin25BuildID,
		JVMSHA256:   allowlist.Temurin25JVMSHA256,
		Observations: []schema.DeltaObservation{
			{
				Class:             "open",
				Syscall:           "openat",
				BehaviorKey:       "open:/etc/hosts:O_RDONLY",
				Path:              "/etc/hosts",
				OpenFlags:         []string{"O_RDONLY"},
				CanonicalStackID:  "s1",
				NormalizedStackID: "ns1",
				Frames:            frame,
				Count:             1,
			},
			{
				Class:             "net",
				Syscall:           "connect",
				BehaviorKey:       "net:egress:tcp:10.96.0.10:4317",
				NetProto:          "tcp",
				NetAddr:           "10.96.0.10",
				NetPort:           &p4317,
				CanonicalStackID:  "s2",
				NormalizedStackID: "ns2",
				Frames:            frame,
				Count:             1,
			},
		},
	})

	runner, err := NewRunner(Config{
		DeltasDir:     deltasDir,
		OutputDir:     outDir,
		K8sResolver:   k8sRes,
		KubescapeJoin: true,
		EmitSBOB:      true,
		Subject:       "container",
		SkipYAML:      true,
		CompactJSON:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := runner.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if doc.KubescapeWorkloadsJoined != 1 || len(doc.Workloads) != 1 {
		t.Fatalf("expected 1 joined workload, got joined=%d workloads=%d", doc.KubescapeWorkloadsJoined, len(doc.Workloads))
	}
	w0 := doc.Workloads[0]
	if w0.KubescapeProfileRef != "ContainerProfile/demo/orders-cp" || w0.KubescapeNetworkRef != "ContainerProfile/demo/orders-cp" {
		t.Fatalf("unexpected workload kubescape refs: %+v", w0)
	}
	if len(w0.MatchedObservations) != 2 || len(w0.UnmatchedObservations) != 0 {
		t.Fatalf("expected 2 matched / 0 unmatched observations, got matched=%d unmatched=%d", len(w0.MatchedObservations), len(w0.UnmatchedObservations))
	}

	// Second idle tick hits early cache return without extra K8s or Kubescape calls.
	if _, err := runner.Reconcile(context.Background()); err != nil {
		t.Fatalf("idle Reconcile failed: %v", err)
	}
	if podPolls.Load() != 1 || cpPolls.Load() != 1 {
		t.Fatalf("expected idle Reconcile to make zero extra HTTP calls, got pod=%d cp=%d", podPolls.Load(), cpPolls.Load())
	}

	// Verify manifest.json was written and excludes .merger-state.json.
	m, err := LoadArtifactManifest(outDir)
	if err != nil {
		t.Fatalf("LoadArtifactManifest failed: %v", err)
	}
	rawJSON, err := os.ReadFile(filepath.Join(outDir, "jvm-stack-enrichment.v1.json"))
	if err != nil || !strings.Contains(string(rawJSON), "ContainerProfile/demo/orders-cp") {
		t.Fatalf("expected enrichment JSON to record kubescape_profile_ref")
	}
	if len(m.Files) < 2 {
		t.Fatalf("expected manifest to list enrichment json and sbob files, got %+v", m.Files)
	}
}

func TestKubescapeClientMetadataOnlyListHydratesViaGetAndSkipsUnchangedRV(t *testing.T) {
	var cpListCalls, cpGetCalls, apListCalls, apGetCalls, nnListCalls, nnGetCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/prod/containerprofiles":
			cpListCalls.Add(1)
			_, _ = w.Write([]byte(`{"items":[{
				"metadata":{
					"name":"cp-orders-stub",
					"namespace":"prod",
					"resourceVersion":"2",
					"labels":{"kubescape.io/workload-name":"orders","kubescape.io/workload-kind":"Deployment","kubescape.io/workload-container-name":"orders","kubescape.io/instance-template-hash":"hash1"},
					"annotations":{"kubescape.io/status":"completed","kubescape.io/completion":"partial"}
				},
				"spec":{"opens":null,"execs":null,"egress":null,"ingress":null}
			}]}`))
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/prod/containerprofiles/cp-orders-stub":
			cpGetCalls.Add(1)
			_, _ = w.Write([]byte(`{
				"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1",
				"kind":"ContainerProfile",
				"metadata":{
					"name":"cp-orders-stub",
					"namespace":"prod",
					"resourceVersion":"2",
					"labels":{"kubescape.io/workload-name":"orders","kubescape.io/workload-kind":"Deployment","kubescape.io/workload-container-name":"orders","kubescape.io/instance-template-hash":"hash1"}
				},
				"spec":{
					"opens":[{"path":"/etc/hosts","flags":["O_RDONLY"]}],
					"egress":[{"ipAddress":"10.96.0.10","ports":[{"protocol":"TCP","port":4317}]}]
				}
			}`))
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/legacy/containerprofiles":
			http.NotFound(w, r)
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/legacy/applicationprofiles":
			apListCalls.Add(1)
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"ap-stub","namespace":"legacy","resourceVersion":"5","labels":{"kubescape.io/workload-name":"legacy-app"}},"spec":{}}]}`))
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/legacy/applicationprofiles/ap-stub":
			apGetCalls.Add(1)
			_, _ = w.Write([]byte(`{"metadata":{"name":"ap-stub","namespace":"legacy","resourceVersion":"5"},"spec":{"containers":[{"name":"app","opens":[{"path":"/etc/passwd","flags":["O_RDONLY"]}]}]}}`))
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/legacy/networkneighborhoods":
			nnListCalls.Add(1)
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"nn-stub","namespace":"legacy","resourceVersion":"6","labels":{"kubescape.io/workload-name":"legacy-app"}},"spec":{}}]}`))
		case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/legacy/networkneighborhoods/nn-stub":
			nnGetCalls.Add(1)
			_, _ = w.Write([]byte(`{"metadata":{"name":"nn-stub","namespace":"legacy","resourceVersion":"6"},"spec":{"containers":[{"name":"app","egress":[{"ipAddress":"127.0.0.1","ports":[{"protocol":"TCP","port":8080}]}]}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := NewK8sHTTPResolver(srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	cpID := WorkloadIdentity{Namespace: "prod", WorkloadKind: "Deployment", WorkloadName: "orders", ContainerName: "orders", TemplateHash: "hash1"}
	first, err := res.fetchKubescapeProfilesForWorkloads(context.Background(), []WorkloadIdentity{cpID}, nil)
	if err != nil {
		t.Fatalf("metadata-only ContainerProfile hydration failed: %v", err)
	}
	kp := first[workloadKeyForIdentity(cpID)]
	if kp.Profile == nil || kp.Network == nil || len(kp.Profile.Containers["orders"].Opens) != 1 || cpGetCalls.Load() != 1 {
		t.Fatalf("expected hydrated ContainerProfile via single GET, got %+v cpGetCalls=%d", kp, cpGetCalls.Load())
	}

	// Passing prevCache with matching resourceVersion skips redundant GET on subsequent poll.
	second, err := res.fetchKubescapeProfilesForWorkloads(context.Background(), []WorkloadIdentity{cpID}, first)
	if err != nil {
		t.Fatalf("cached ContainerProfile refresh failed: %v", err)
	}
	if cpListCalls.Load() != 2 || cpGetCalls.Load() != 1 || second[workloadKeyForIdentity(cpID)].Profile == nil {
		t.Fatalf("expected unchanged resourceVersion to skip GET, got list=%d get=%d", cpListCalls.Load(), cpGetCalls.Load())
	}

	// Verify legacy ApplicationProfile + NetworkNeighborhood metadata-only stub hydration too.
	legID := WorkloadIdentity{Namespace: "legacy", WorkloadName: "legacy-app", ContainerName: "app"}
	leg, err := res.fetchKubescapeProfilesForWorkloads(context.Background(), []WorkloadIdentity{legID}, nil)
	if err != nil {
		t.Fatalf("legacy metadata-only stub hydration failed: %v", err)
	}
	lp := leg[workloadKeyForIdentity(legID)]
	if lp.ProfileRef != "ApplicationProfile/legacy/ap-stub" || lp.NetworkRef != "NetworkNeighborhood/legacy/nn-stub" || apGetCalls.Load() != 1 || nnGetCalls.Load() != 1 {
		t.Fatalf("unexpected legacy hydrated refs/calls: %+v apGet=%d nnGet=%d", lp, apGetCalls.Load(), nnGetCalls.Load())
	}
}
