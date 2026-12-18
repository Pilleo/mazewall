package merge

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestArtifactManifestExportAndSecurityBoundaries(t *testing.T) {
	outDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outDir, "sbob"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "jvm-stack-enrichment.v1.json"), []byte(`{"schema_version":1}`+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "sbob", "index.json"), []byte(`{"profiles":[]}`+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Internal state and unindexed files must never be exportable or served.
	if err := os.WriteFile(filepath.Join(outDir, mergerStateFileName), []byte(`{"secret":"state"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "unindexed.txt"), []byte("unindexed"), 0644); err != nil {
		t.Fatal(err)
	}

	m, err := WriteArtifactManifest(outDir, []string{"sbob/index.json", "jvm-stack-enrichment.v1.json"})
	if err != nil {
		t.Fatalf("WriteArtifactManifest failed: %v", err)
	}
	if len(m.Files) != 2 || m.Files[0].Path != "jvm-stack-enrichment.v1.json" || m.Files[1].Path != "sbob/index.json" {
		t.Fatalf("unexpected manifest entries: %+v", m.Files)
	}

	// Attempting to include dotfiles in manifest fails closed.
	if _, err := WriteArtifactManifest(outDir, []string{mergerStateFileName}); !errors.Is(err, ErrArtifactNotAllowed) {
		t.Fatalf("expected ErrArtifactNotAllowed for %s, got %v", mergerStateFileName, err)
	}

	// ReadManifestArtifact allows indexed files & blocks traversal/state/unindexed.
	if _, err := ReadManifestArtifact(outDir, "sbob/index.json"); err != nil {
		t.Fatalf("expected indexed sbob/index.json to succeed: %v", err)
	}
	for _, forbidden := range []string{mergerStateFileName, "../etc/passwd", "unindexed.txt", "sbob/../../x"} {
		if _, err := ReadManifestArtifact(outDir, forbidden); !errors.Is(err, ErrArtifactNotAllowed) {
			t.Fatalf("expected ErrArtifactNotAllowed for %q, got %v", forbidden, err)
		}
	}

	// Symlink escape inside outputDir must be rejected.
	outside := filepath.Join(t.TempDir(), "host-secret")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(outDir, "sbob", "evil.yaml")); err == nil {
		if _, err := WriteArtifactManifest(outDir, []string{"sbob/evil.yaml"}); !errors.Is(err, ErrArtifactNotAllowed) {
			t.Fatalf("expected ErrArtifactNotAllowed for symlink entry, got %v", err)
		}
		_ = os.Remove(filepath.Join(outDir, "sbob", "evil.yaml"))
	}

	// Export tarball contains manifest.json + indexed files only, with deterministic zero timestamps.
	var tarBuf bytes.Buffer
	if err := WriteExportTarGz(outDir, &tarBuf); err != nil {
		t.Fatalf("WriteExportTarGz failed: %v", err)
	}
	gr, err := gzip.NewReader(&tarBuf)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	var archived []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Uid != 0 || hdr.Gid != 0 {
			t.Fatalf("expected deterministic uid/gid 0, got %d:%d", hdr.Uid, hdr.Gid)
		}
		archived = append(archived, hdr.Name)
	}
	want := []string{"manifest.json", "jvm-stack-enrichment.v1.json", "sbob/index.json"}
	if len(archived) != len(want) {
		t.Fatalf("archived entries = %v, want %v", archived, want)
	}
	for i := range want {
		if archived[i] != want[i] {
			t.Fatalf("archived[%d] = %q, want %q", i, archived[i], want[i])
		}
	}
}

func TestArtifactsServerLoopbackOnlyAndEndpoints(t *testing.T) {
	outDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outDir, "jvm-stack-enrichment.v1.json"), []byte(`{"ok":true}`+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, mergerStateFileName), []byte(`{"internal":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteArtifactManifest(outDir, []string{"jvm-stack-enrichment.v1.json"}); err != nil {
		t.Fatal(err)
	}

	// Non-loopback bind addresses must be rejected fail-closed.
	for _, badAddr := range []string{"0.0.0.0:9092", "[::]:9092", ":9092", "10.0.0.5:9092", "example.com:9092"} {
		if _, err := StartArtifactsServer(badAddr, outDir); err == nil {
			t.Fatalf("expected StartArtifactsServer(%q) to fail closed", badAddr)
		}
	}

	srv, err := StartArtifactsServer("127.0.0.1:0", outDir)
	if err != nil {
		t.Fatalf("StartArtifactsServer loopback failed: %v", err)
	}
	defer func() {
		_ = srv.Shutdown(context.Background())
	}()

	base := "http://" + srv.Addr()
	for _, ep := range []string{"/v1/manifest.json", "/v1/enrichment.json", "/v1/export.tar.gz", "/v1/files/jvm-stack-enrichment.v1.json"} {
		resp, err := http.Get(base + ep)
		if err != nil {
			t.Fatalf("GET %s failed: %v", ep, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", ep, resp.StatusCode)
		}
	}

	respState, err := http.Get(base + "/v1/files/" + mergerStateFileName)
	if err != nil {
		t.Fatal(err)
	}
	_ = respState.Body.Close()
	if respState.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on internal merger state, got %d", respState.StatusCode)
	}
}
