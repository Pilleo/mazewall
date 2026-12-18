package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"io.mazewall/jvm-enricher/internal/merge"
)

func TestCLIExportSubcommandFormatsAndStateRejection(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	deltaJSON := `{
  "schema_version": 1,
  "node": "node-exp",
  "seq": 1,
  "window_start_ns": 100,
  "window_end_ns": 200,
  "containers": [
    {
      "pod_uid": "pod-exp",
      "container_id": "cid-exp",
      "cgroup_id": 88,
      "jvm_label": "temurin-25",
      "jvm_build_id": "bid-25",
      "jvm_sha256": "sha-256",
      "quality_counts": {"resolved": 1},
      "observations": []
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(deltasDir, "delta-node-exp-00000000000000000200-000001.v1.json"), []byte(deltaJSON), 0644); err != nil {
		t.Fatal(err)
	}

	if err := run([]string{
		"--deltas-dir", deltasDir,
		"--output-dir", outDir,
		"--emit-sbob",
		"--emit-yaml=false",
		"--pretty=false",
		"--once",
	}); err != nil {
		t.Fatalf("initial run failed: %v", err)
	}

	// Default tar.gz export bundles manifest.json + indexed artifacts without .merger-state.json.
	var tarBuf bytes.Buffer
	if err := runExport([]string{"--output-dir", outDir}, &tarBuf); err != nil {
		t.Fatalf("runExport tar.gz failed: %v", err)
	}
	gr, err := gzip.NewReader(&tarBuf)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gr)
	seen := make(map[string]bool)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[hdr.Name] = true
	}
	_ = gr.Close()
	if !seen["manifest.json"] || !seen["jvm-stack-enrichment.v1.json"] || !seen["sbob/index.json"] {
		t.Fatalf("missing expected files in tar export: %v", seen)
	}
	if seen[".merger-state.json"] {
		t.Fatalf("export tar.gz leaked internal .merger-state.json")
	}

	// manifest format decodes cleanly.
	var manBuf bytes.Buffer
	if err := runExport([]string{"--output-dir", outDir, "--format=manifest"}, &manBuf); err != nil {
		t.Fatalf("runExport manifest failed: %v", err)
	}
	var man merge.ArtifactManifest
	if err := json.Unmarshal(manBuf.Bytes(), &man); err != nil || len(man.Files) == 0 {
		t.Fatalf("invalid exported manifest.json: err=%v len=%d", err, len(man.Files))
	}

	// json format and --file work for indexed paths.
	var jsonBuf bytes.Buffer
	if err := runExport([]string{"--output-dir", outDir, "--format=json"}, &jsonBuf); err != nil {
		t.Fatalf("runExport json failed: %v", err)
	}
	if !strings.Contains(jsonBuf.String(), `"pod-exp"`) {
		t.Fatalf("exported json missing pod-exp: %s", jsonBuf.String())
	}

	var fileBuf bytes.Buffer
	if err := runExport([]string{"--output-dir", outDir, "--file=sbob/index.json"}, &fileBuf); err != nil {
		t.Fatalf("runExport --file=sbob/index.json failed: %v", err)
	}
	if !strings.Contains(fileBuf.String(), `"profiles"`) {
		t.Fatalf("exported sbob/index.json missing profiles: %s", fileBuf.String())
	}

	// Forbidden files fail closed.
	for _, bad := range []string{".merger-state.json", "../etc/passwd"} {
		if err := runExport([]string{"--output-dir", outDir, "--file=" + bad}, io.Discard); err == nil {
			t.Fatalf("expected runExport --file=%q to fail", bad)
		}
	}
}
