package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIFlagsEmitYAMLFalsePrettyFalseAndEmitSBOBFalse(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()

	deltaJSON := `{
  "schema_version": 1,
  "node": "node-cli",
  "seq": 1,
  "window_start_ns": 100,
  "window_end_ns": 200,
  "containers": [
    {
      "pod_uid": "pod-cli",
      "container_id": "cid-cli",
      "cgroup_id": 42,
      "jvm_label": "temurin-25",
      "jvm_build_id": "bid-25",
      "jvm_sha256": "sha-256",
      "quality_counts": {"resolved": 1},
      "observations": []
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(deltasDir, "delta-node-cli-00000000000000000200-000001.v1.json"), []byte(deltaJSON), 0644); err != nil {
		t.Fatal(err)
	}

	err := run([]string{
		"--deltas-dir", deltasDir,
		"--output-dir", outDir,
		"--emit-yaml=false",
		"--pretty=false",
		"--emit-sbob=false",
		"--once",
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}

	jsonBytes, err := os.ReadFile(filepath.Join(outDir, "jvm-stack-enrichment.v1.json"))
	if err != nil {
		t.Fatalf("read enrichment json: %v", err)
	}
	trimmed := strings.TrimSuffix(string(jsonBytes), "\n")
	if strings.Contains(trimmed, "\n") {
		t.Fatalf("expected --pretty=false single-line compact JSON, got:\n%s", string(jsonBytes))
	}
	if _, err := os.Stat(filepath.Join(outDir, "jvm-stack-enrichment.v1.yaml")); !os.IsNotExist(err) {
		t.Fatalf("expected --emit-yaml=false to omit YAML output")
	}
	if _, err := os.Stat(filepath.Join(outDir, "sbob")); !os.IsNotExist(err) {
		t.Fatalf("expected --emit-sbob=false with empty --kubescape-profile to omit sbob dir")
	}
}
