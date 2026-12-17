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
		// Ensure reader does NOT mount kube-api-access service account token.
		for _, vm := range reader["volumeMounts"].([]any) {
			vmm := vm.(map[string]any)
			if vmm["name"] == "kube-api-access" {
				t.Fatalf("reader container must never mount kube-api-access token")
			}
		}
	}
	if !foundDS {
		t.Fatalf("missing DaemonSet document")
	}
}
