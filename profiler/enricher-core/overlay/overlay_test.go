package overlay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateGoModContent(t *testing.T) {
	igSpec := Spec{
		Name:        "ig",
		Module:      "github.com/inspektor-gadget/inspektor-gadget",
		Replacement: "github.com/inspektor-gadget/inspektor-gadget",
		Version:     "v0.58.1-0.20261223162438-7eb6e346efda",
	}
	profSpec := Spec{
		Name:        "profiler",
		Module:      "go.opentelemetry.io/ebpf-profiler",
		Replacement: "github.com/inspektor-gadget/opentelemetry-ebpf-profiler",
		Version:     "v0.0.202650-0.20261208150058-69731273afc6",
	}

	good := `
module io.mazewall/test

require (
	github.com/inspektor-gadget/inspektor-gadget v0.58.1-0.20261223162438-7eb6e346efda
	go.opentelemetry.io/ebpf-profiler v0.0.202536
)

replace go.opentelemetry.io/ebpf-profiler => github.com/inspektor-gadget/opentelemetry-ebpf-profiler v0.0.202650-0.20261208150058-69731273afc6
`
	if err := ValidateGoModContent(good, []Spec{igSpec, profSpec}); err != nil {
		t.Fatalf("expected valid go.mod to pass, got %v", err)
	}

	driftedIG := strings.ReplaceAll(good, igSpec.Version, "v0.59.1")
	if err := ValidateGoModContent(driftedIG, []Spec{igSpec, profSpec}); err == nil || !strings.Contains(err.Error(), "pin drift") {
		t.Fatalf("expected pin drift error for bumped inspektor-gadget, got %v", err)
	}

	driftedProf := strings.ReplaceAll(good, profSpec.Version, "v0.0.202699-0.20261225000000-deadbeef")
	if err := ValidateGoModContent(driftedProf, []Spec{igSpec, profSpec}); err == nil || !strings.Contains(err.Error(), "pin drift") {
		t.Fatalf("expected pin drift error for bumped ebpf-profiler replace, got %v", err)
	}
}

func TestComputePatchIDIncludesVersionMetadata(t *testing.T) {
	dir := t.TempDir()
	patchPath := filepath.Join(dir, "a.patch")
	if err := os.WriteFile(patchPath, []byte("diff --git a/x b/x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s1 := Spec{
		Name:        "profiler",
		Module:      "m",
		Replacement: "r",
		Version:     "v1.0.0",
		Revision:    "aaa",
		Sum:         "h1:aaa=",
		Patches:     []string{"a.patch"},
	}
	s2 := s1
	s2.Version = "v1.0.1"

	id1, err := ComputePatchID(dir, s1)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := ComputePatchID(dir, s2)
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id2 {
		t.Fatalf("ComputePatchID ignored Version change: both %q", id1)
	}
}
