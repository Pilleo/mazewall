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
			var sawKubescapeRule bool
			rules, _ := d["rules"].([]any)
			for _, r := range rules {
				rm, _ := r.(map[string]any)
				verbs, _ := rm["verbs"].([]any)
				for _, v := range verbs {
					if v != "get" && v != "list" {
						t.Fatalf("ClusterRole must be read-only (get/list), got verb %v", v)
					}
				}
				groups, _ := rm["apiGroups"].([]any)
				for _, g := range groups {
					if g == "spdx.softwarecomposition.kubescape.io" {
						sawKubescapeRule = true
					}
				}
			}
			if !sawKubescapeRule {
				t.Fatalf("ClusterRole must grant read-only spdx.softwarecomposition.kubescape.io access")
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
			if seenPorts[9092] {
				t.Fatalf("NetworkPolicy must not expose loopback-only artifacts port 9092 by default")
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
		if len(mPorts) != 1 || mPorts[0].(map[string]any)["containerPort"] != 9091 {
			t.Fatalf("expected only merger containerPort 9091 exposed by default, got %v", mPorts)
		}
		if merger["livenessProbe"] == nil || merger["readinessProbe"] == nil {
			t.Fatalf("merger must configure livenessProbe and readinessProbe")
		}
		var hasNodeArg, hasListenArg, hasKubescapeJoin, hasEmitYAMLFalse, hasPrettyFalse bool
		for _, a := range merger["args"].([]any) {
			s, _ := a.(string)
			switch s {
			case "--node-name=$(NODE_NAME)":
				hasNodeArg = true
			case "--listen-addr=0.0.0.0:9091":
				hasListenArg = true
			case "--kubescape-join":
				hasKubescapeJoin = true
			case "--emit-yaml=false":
				hasEmitYAMLFalse = true
			case "--pretty=false":
				hasPrettyFalse = true
			}
			if len(s) >= len("--artifacts-listen-addr") && s[:len("--artifacts-listen-addr")] == "--artifacts-listen-addr" {
				t.Fatalf("merger must not enable --artifacts-listen-addr by default: %v", s)
			}
		}
		if !hasNodeArg || !hasListenArg || !hasKubescapeJoin || !hasEmitYAMLFalse || !hasPrettyFalse {
			t.Fatalf("merger missing expected default args: %v", merger["args"])
		}
	}
	if !foundDS {
		t.Fatalf("missing DaemonSet document")
	}
}
