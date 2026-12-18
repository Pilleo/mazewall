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

	// Production binaries must never link test-only sbob-go; merger and mw-pin-jvm must never link eBPF or OTel profiler runtime packages.
	for _, target := range []string{"./cmd/mw-jvm-enricher", "./cmd/mw-kubescape-merge", "./cmd/mw-pin-jvm"} {
		args := append(append([]string{"list"}, modFlags...), "-deps", target)
		cmd := exec.Command("go", args...)
		cmd.Dir = modRoot
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go %v failed: %v\n%s", args, err, string(out))
		}
		text := string(out)
		forbidden := []string{"github.com/k8sstormcenter/sbob-go"}
		if target != "./cmd/mw-jvm-enricher" {
			forbidden = append(forbidden, "github.com/cilium/ebpf", "go.opentelemetry.io/ebpf-profiler")
		}
		for _, needle := range forbidden {
			if strings.Contains(text, needle) {
				t.Fatalf("target %s linked forbidden dependency %q:\n%s", target, needle, text)
			}
		}
	}
}
