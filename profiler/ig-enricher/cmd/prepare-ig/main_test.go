package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"io.mazewall/enricher-core/overlay"
)

func setupSyntheticIGRoot(t *testing.T) string {
	t.Helper()
	parent := t.TempDir()
	root := filepath.Join(parent, "ig-enricher")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range append(append([]string(nil), igSpec.Patches...), profilerSpec.Patches...) {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("patch-"+rel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestRunPrepareIGRejectsGoModPinDrift(t *testing.T) {
	root := setupSyntheticIGRoot(t)
	drifted := `
module io.mazewall/ig-enricher

require (
	github.com/inspektor-gadget/inspektor-gadget v0.59.1
)

replace go.opentelemetry.io/ebpf-profiler => github.com/inspektor-gadget/opentelemetry-ebpf-profiler v0.0.202650-0.20261208150058-69731273afc6
`
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(drifted), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run([]string{"prepare", "-root", root}, &out)
	if err == nil || !strings.Contains(err.Error(), "pin drift") {
		t.Fatalf("expected pin drift error for bumped inspektor-gadget, got %v", err)
	}
}

func TestRunPatchIDAndListPatches(t *testing.T) {
	root := setupSyntheticIGRoot(t)
	var out bytes.Buffer
	if err := run([]string{"patch-id", "-root", root}, &out); err != nil {
		t.Fatalf("patch-id failed: %v", err)
	}
	if !strings.Contains(out.String(), "ig=") || !strings.Contains(out.String(), "profiler=") {
		t.Fatalf("unexpected patch-id output: %q", out.String())
	}
	id1, err := overlay.ComputePatchID(root, profilerSpec)
	if err != nil || len(id1) != 64 {
		t.Fatalf("unexpected profiler patch ID: %q (%v)", id1, err)
	}
}
