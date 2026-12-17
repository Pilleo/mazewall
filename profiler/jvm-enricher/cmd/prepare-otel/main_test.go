package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupSyntheticModuleRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "patches", "profiler-additions", "libpf"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range otelPatches {
		if err := os.WriteFile(filepath.Join(root, rel), []byte("patch-"+rel), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "patches", "profiler-additions", "libpf", "extra.go.txt"), []byte("package libpf\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestComputePatchIDDeterministic(t *testing.T) {
	root := setupSyntheticModuleRoot(t)
	id1, err := computePatchID(root)
	if err != nil {
		t.Fatalf("computePatchID failed: %v", err)
	}
	id2, err := computePatchID(root)
	if err != nil || id1 != id2 || len(id1) != 64 {
		t.Fatalf("non-deterministic patchID: %q vs %q (err=%v)", id1, id2, err)
	}

	if err := os.WriteFile(filepath.Join(root, "patches", "profiler-additions", "libpf", "extra.go.txt"), []byte("package libpf // changed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	id3, err := computePatchID(root)
	if err != nil || id3 == id1 {
		t.Fatalf("patchID failed to change when addition changed: %q vs %q", id1, id3)
	}
}

func TestVerifyDownloadInfoRejectsChecksumMismatch(t *testing.T) {
	if _, err := verifyDownloadInfo([]byte(`{"Dir":"/tmp/otel","Sum":"h1:bad"}`), pinnedProfilerSum); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	if _, err := verifyDownloadInfo([]byte(`{"Dir":"","Sum":"`+pinnedProfilerSum+`"}`), pinnedProfilerSum); err == nil {
		t.Fatal("expected empty dir error")
	}
	info, err := verifyDownloadInfo([]byte(`{"Dir":"/tmp/otel","Sum":"`+pinnedProfilerSum+`"}`), pinnedProfilerSum)
	if err != nil || info.Dir != "/tmp/otel" {
		t.Fatalf("unexpected error for matching sum: %v", err)
	}
}

func TestManifestMatchesDetectsTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, manifestFileName)
	expected := expectedManifest("abc")
	if ok, err := manifestMatches(path, expected); err != nil || ok {
		t.Fatalf("missing manifest should return false, nil; got %v, %v", ok, err)
	}
	if err := writeJSON(path, expected); err != nil {
		t.Fatal(err)
	}
	if ok, err := manifestMatches(path, expected); err != nil || !ok {
		t.Fatalf("matching manifest failed: %v, %v", ok, err)
	}
	if err := writeJSON(path, map[string]any{"patch_id": "other"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := manifestMatches(path, expected); err == nil || ok {
		t.Fatalf("tampered manifest accepted: %v, %v", ok, err)
	}
}

func TestRunProfilerDir(t *testing.T) {
	root := setupSyntheticModuleRoot(t)
	var out bytes.Buffer
	if err := run([]string{"profiler-dir", "-root", root}, &out); err != nil {
		t.Fatalf("profiler-dir failed: %v", err)
	}
	got := strings.TrimSpace(out.String())
	if !strings.HasPrefix(got, "build/deps/profiler-") {
		t.Fatalf("unexpected profiler-dir output: %q", got)
	}
}
