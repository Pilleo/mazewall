package internal_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestZeroInspektorGadgetOrContainerdDependencies(t *testing.T) {
	modRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	modFlags := []string{}
	if _, err := os.Stat(filepath.Join(modRoot, "build", "enricher.go.mod")); err == nil {
		modFlags = append(modFlags, "-modfile", filepath.Join(modRoot, "build", "enricher.go.mod"))
	}

	forbiddenAll := []string{
		"github.com/inspektor-gadget/inspektor-gadget",
		"github.com/containerd/containerd",
	}

	for _, args := range [][]string{
		append(append([]string{"list"}, modFlags...), "-m", "all"),
		append(append([]string{"list"}, modFlags...), "-deps", "./..."),
	} {
		cmd := exec.Command("go", args...)
		cmd.Dir = modRoot
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go %v failed: %v\n%s", args, err, string(out))
		}
		text := string(out)
		for _, needle := range forbiddenAll {
			if strings.Contains(text, needle) {
				t.Fatalf("forbidden dependency %q found in `go %v`:\n%s", needle, args, text)
			}
		}
	}

	// Unprivileged merger must never link eBPF or OTel profiler runtime packages.
	mergerArgs := append(append([]string{"list"}, modFlags...), "-deps", "./cmd/mw-kubescape-merge")
	cmd := exec.Command("go", mergerArgs...)
	cmd.Dir = modRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %v failed: %v\n%s", mergerArgs, err, string(out))
	}
	text := string(out)
	for _, needle := range []string{"github.com/cilium/ebpf", "go.opentelemetry.io/ebpf-profiler"} {
		if strings.Contains(text, needle) {
			t.Fatalf("unprivileged merger linked privileged dependency %q:\n%s", needle, text)
		}
	}
}
