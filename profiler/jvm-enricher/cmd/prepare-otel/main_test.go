package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"io.mazewall/enricher-core/overlay"
)

func setupSyntheticModuleRoot(t *testing.T) string {
	t.Helper()
	parent := t.TempDir()
	root := filepath.Join(parent, "jvm-enricher")
	if err := os.MkdirAll(filepath.Join(root, "patches", "profiler-additions", "libpf"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range profilerSpec.Patches {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("patch-"+rel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "patches", "profiler-additions", "libpf", "extra.go.txt"), []byte("package libpf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestComputePatchIDDeterministicAndIncludesAdditions(t *testing.T) {
	root := setupSyntheticModuleRoot(t)
	id1, err := overlay.ComputePatchID(root, profilerSpec)
	if err != nil {
		t.Fatalf("ComputePatchID failed: %v", err)
	}
	id2, err := overlay.ComputePatchID(root, profilerSpec)
	if err != nil || id1 != id2 || len(id1) != 64 {
		t.Fatalf("non-deterministic patchID: %q vs %q (err=%v)", id1, id2, err)
	}

	if err := os.WriteFile(filepath.Join(root, "patches", "profiler-additions", "libpf", "extra.go.txt"), []byte("package libpf // changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	id3, err := overlay.ComputePatchID(root, profilerSpec)
	if err != nil || id3 == id1 {
		t.Fatalf("patchID failed to change when addition changed: %q vs %q", id1, id3)
	}
}

func TestRunProfilerDirAndListPatches(t *testing.T) {
	root := setupSyntheticModuleRoot(t)
	var out bytes.Buffer
	if err := run([]string{"profiler-dir", "-root", root}, &out); err != nil {
		t.Fatalf("profiler-dir failed: %v", err)
	}
	got := strings.TrimSpace(out.String())
	if !strings.HasPrefix(got, "build/deps/profiler-") {
		t.Fatalf("unexpected profiler-dir output: %q", got)
	}

	out.Reset()
	if err := run([]string{"list-patches", "-root", root}, &out); err != nil {
		t.Fatalf("list-patches failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != len(profilerSpec.Patches) {
		t.Fatalf("list-patches count = %d, want %d", len(lines), len(profilerSpec.Patches))
	}
}

func TestRunPrepareRejectsGoModPinDrift(t *testing.T) {
	root := setupSyntheticModuleRoot(t)
	drifted := "module io.mazewall/jvm-enricher\n\nreplace go.opentelemetry.io/ebpf-profiler => github.com/inspektor-gadget/opentelemetry-ebpf-profiler v0.0.202699-0.20261225000000-deadbeef\n"
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(drifted), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run([]string{"prepare", "-root", root}, &out)
	if err == nil || !strings.Contains(err.Error(), "pin drift") {
		t.Fatalf("expected pin drift error, got %v", err)
	}
}
