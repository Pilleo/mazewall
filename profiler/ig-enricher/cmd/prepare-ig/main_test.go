package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyDownloadInfo(t *testing.T) {
	valid := []byte(`{"Dir":"/tmp/mod","Sum":"h1:expected="}`)
	info, err := verifyDownloadInfo(valid, "h1:expected=")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Dir != "/tmp/mod" {
		t.Fatalf("unexpected dir: %q", info.Dir)
	}

	if _, err := verifyDownloadInfo(valid, "h1:other="); err == nil {
		t.Fatal("expected sum mismatch error")
	}
	if _, err := verifyDownloadInfo([]byte(`{"Dir":"","Sum":"h1:expected="}`), "h1:expected="); err == nil {
		t.Fatal("expected empty dir error")
	}
	if _, err := verifyDownloadInfo([]byte(`not-json`), "h1:expected="); err == nil {
		t.Fatal("expected json parse error")
	}
}

func TestManifestMatches(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, manifestFileName)
	expected := expectedManifest(igSpec, "abc123")

	ok, err := manifestMatches(path, expected)
	if err != nil || ok {
		t.Fatalf("missing manifest should return (false, nil), got (%v, %v)", ok, err)
	}
	if err := writeJSON(path, expected); err != nil {
		t.Fatal(err)
	}
	ok, err = manifestMatches(path, expected)
	if err != nil || !ok {
		t.Fatalf("matching manifest should return (true, nil), got (%v, %v)", ok, err)
	}
	mismatched := expectedManifest(igSpec, "def456")
	if _, err := manifestMatches(path, mismatched); err == nil {
		t.Fatal("expected manifest mismatch error")
	}
}

func TestComputePatchIDDeterminism(t *testing.T) {
	root := t.TempDir()
	spec := overlaySpec{
		name:        "test",
		module:      "example.com/mod",
		replacement: "example.com/mod",
		version:     "v1.0.0",
		revision:    "000000",
		sum:         "h1:abc=",
		patches:     []string{"patches/a.patch", "patches/b.patch"},
	}
	if err := os.MkdirAll(filepath.Join(root, "patches"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "patches", "a.patch"), []byte("patch-a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "patches", "b.patch"), []byte("patch-b"), 0o644); err != nil {
		t.Fatal(err)
	}

	id1, err := computePatchID(root, spec)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := computePatchID(root, spec)
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("patch ID not deterministic: %q != %q", id1, id2)
	}

	if err := os.WriteFile(filepath.Join(root, "patches", "b.patch"), []byte("patch-b-changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	id3, err := computePatchID(root, spec)
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id3 {
		t.Fatal("expected patch ID to change when patch bytes change")
	}
}

func TestVerifyEBPFRoundTrip(t *testing.T) {
	root := t.TempDir()
	patchDir := filepath.Join(root, "patches")
	if err := os.MkdirAll(patchDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range profilerSpec.patches {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(rel)), []byte("stub-"+rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	id, err := computePatchID(root, profilerSpec)
	if err != nil {
		t.Fatal(err)
	}
	ebpfPath := filepath.Join(root, "build", "deps", "profiler-"+id, "support", "ebpf", "tracer.ebpf.amd64")
	if err := os.MkdirAll(filepath.Dir(ebpfPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ebpfPath, []byte("ebpf-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := stampEBPF(root); err != nil {
		t.Fatalf("stampEBPF failed: %v", err)
	}
	if err := verifyEBPF(root); err != nil {
		t.Fatalf("verifyEBPF failed: %v", err)
	}
	if err := os.WriteFile(ebpfPath, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyEBPF(root); err == nil {
		t.Fatal("expected verifyEBPF to fail after tampering")
	}
}
