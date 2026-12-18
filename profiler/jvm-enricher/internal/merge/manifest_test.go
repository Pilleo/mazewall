package merge

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestDaemonSetManifestInvariants(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "daemonset.yaml"))
	if err != nil {
		t.Fatalf("read deploy/daemonset.yaml: %v", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []map[string]any
	for {
		var m map[string]any
		err := dec.Decode(&m)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode daemonset.yaml document: %v", err)
		}
		if len(m) > 0 {
			docs = append(docs, m)
		}
	}
	if len(docs) != 6 {
		t.Fatalf("expected 6 YAML documents in daemonset.yaml, got %d", len(docs))
	}

	var foundDS bool
	for _, d := range docs {
		kind, _ := d["kind"].(string)
		if kind == "ClusterRole" {
			rules, _ := d["rules"].([]any)
			for _, r := range rules {
				rm, _ := r.(map[string]any)
				verbs, _ := rm["verbs"].([]any)
				for _, v := range verbs {
					if v != "get" && v != "list" {
						t.Fatalf("ClusterRole must be read-only (get/list), got verb %v", v)
					}
				}
			}
		}
		if kind == "NetworkPolicy" {
			spec := d["spec"].(map[string]any)
			ingress := spec["ingress"].([]any)
			ports := ingress[0].(map[string]any)["ports"].([]any)
			seenPorts := make(map[int]bool)
			for _, p := range ports {
				pm := p.(map[string]any)
				if portVal, ok := pm["port"].(int); ok {
					seenPorts[portVal] = true
				}
			}
			if !seenPorts[9090] || !seenPorts[9091] {
				t.Fatalf("NetworkPolicy ingress must allow ports 9090 and 9091, got %v", seenPorts)
			}
		}
		if kind != "DaemonSet" {
			continue
		}
		foundDS = true
		spec := d["spec"].(map[string]any)
		tmpl := spec["template"].(map[string]any)
		pspec := tmpl["spec"].(map[string]any)
		if pspec["automountServiceAccountToken"] != false {
			t.Fatalf("pod spec must set automountServiceAccountToken: false")
		}
		if pspec["hostPID"] != true {
			t.Fatalf("pod spec must set hostPID: true")
		}
		podSC := pspec["securityContext"].(map[string]any)
		if fsGrp, ok := podSC["fsGroup"].(int); !ok || fsGrp != 65532 {
			t.Fatalf("pod securityContext fsGroup expected 65532, got %v", podSC["fsGroup"])
		}
		var checkedSAPermissions bool
		for _, vol := range pspec["volumes"].([]any) {
			vm := vol.(map[string]any)
			if vm["name"] != "kube-api-access" {
				continue
			}
			proj := vm["projected"].(map[string]any)
			if dm, ok := proj["defaultMode"].(int); !ok || dm != 288 {
				t.Fatalf("kube-api-access projected.defaultMode expected 288 (0440 for fsGroup 65532), got %v", proj["defaultMode"])
			}
			checkedSAPermissions = true
		}
		if !checkedSAPermissions {
			t.Fatalf("missing kube-api-access projected volume")
		}
		containers := pspec["containers"].([]any)
		if len(containers) != 2 {
			t.Fatalf("expected 2 containers (reader, merger), got %d", len(containers))
		}
		reader := containers[0].(map[string]any)
		merger := containers[1].(map[string]any)
		if reader["name"] != "reader" || merger["name"] != "merger" {
			t.Fatalf("unexpected container names %v / %v", reader["name"], merger["name"])
		}
		rSC := reader["securityContext"].(map[string]any)
		if rSC["privileged"] != true || rSC["readOnlyRootFilesystem"] != true {
			t.Fatalf("reader securityContext unexpected: %v", rSC)
		}
		mSC := merger["securityContext"].(map[string]any)
		if mSC["runAsNonRoot"] != true || mSC["allowPrivilegeEscalation"] != false || mSC["readOnlyRootFilesystem"] != true {
			t.Fatalf("merger must be non-root read-only with allowPrivilegeEscalation=false: %v", mSC)
		}
		if uid, ok := mSC["runAsUser"].(int); !ok || uid != 65532 {
			t.Fatalf("merger runAsUser expected 65532, got %v", mSC["runAsUser"])
		}
		// Ensure reader mounts sys-tracing (readOnly) for --discover and NEVER mounts kube-api-access.
		var readerHasTracingRO bool
		for _, vm := range reader["volumeMounts"].([]any) {
			vmm := vm.(map[string]any)
			if vmm["name"] == "kube-api-access" {
				t.Fatalf("reader container must never mount kube-api-access token")
			}
			if vmm["name"] == "sys-tracing" && vmm["readOnly"] == true {
				readerHasTracingRO = true
			}
		}
		if !readerHasTracingRO {
			t.Fatalf("reader container must mount sys-tracing readOnly: true for sched_process_exec")
		}
		// Ensure merger NEVER mounts sys-tracing/sys-btf/sys-cgroup and has health/node flags + probes on 9091.
		for _, vm := range merger["volumeMounts"].([]any) {
			vmm := vm.(map[string]any)
			switch vmm["name"] {
			case "sys-tracing", "sys-btf", "sys-cgroup":
				t.Fatalf("merger container must never mount host kernel volume %v", vmm["name"])
			}
		}
		mPorts := merger["ports"].([]any)
		if mPorts[0].(map[string]any)["containerPort"] != 9091 {
			t.Fatalf("expected merger containerPort 9091, got %v", mPorts[0])
		}
		if merger["livenessProbe"] == nil || merger["readinessProbe"] == nil {
			t.Fatalf("merger must configure livenessProbe and readinessProbe")
		}
		var hasNodeArg, hasListenArg bool
		for _, a := range merger["args"].([]any) {
			switch a {
			case "--node-name=$(NODE_NAME)":
				hasNodeArg = true
			case "--listen-addr=0.0.0.0:9091":
				hasListenArg = true
			}
		}
		if !hasNodeArg || !hasListenArg {
			t.Fatalf("merger missing --node-name or --listen-addr arg: %v", merger["args"])
		}
	}
	if !foundDS {
		t.Fatalf("missing DaemonSet document")
	}
}
