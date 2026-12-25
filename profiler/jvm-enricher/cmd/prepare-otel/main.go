package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"io.mazewall/enricher-core/overlay"
)

const (
	pinnedProfilerModule      = "go.opentelemetry.io/ebpf-profiler"
	pinnedProfilerReplacement = "github.com/inspektor-gadget/opentelemetry-ebpf-profiler"
	pinnedProfilerVersion     = "v0.0.202650-0.20261208150058-69731273afc6"
	pinnedProfilerRevision    = "69731273afc6bb35552f510f9be7ac59a1ca1dd2"
	pinnedProfilerSum         = "h1:G3exAnQZkIEqK4FLu91+D8R2INZBuiwH3lsrI6XZPrM="
)

var profilerSpec = overlay.Spec{
	Name:        "profiler",
	Module:      pinnedProfilerModule,
	Replacement: pinnedProfilerReplacement,
	Version:     pinnedProfilerVersion,
	Revision:    pinnedProfilerRevision,
	Sum:         pinnedProfilerSum,
	Patches: []string{
		"../enricher-core/patches/otel/pr-2251-hotspot-ptrcheck.patch",
		"../enricher-core/patches/otel/ig-generic-params-ringbuf-drop.patch",
		"../enricher-core/patches/otel/hotspot-recordingreader-growth.patch",
		"../enricher-core/patches/otel/hotspot-pcdesc-stride.patch",
		"../enricher-core/patches/otel/hotspot-scope-bounds.patch",
		"patches/otel-hotspot-quality.patch",
	},
	AdditionsDir: "patches/profiler-additions",
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "prepare-otel: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	sub := "prepare"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}

	fsFlags := flag.NewFlagSet("prepare-otel "+sub, flag.ContinueOnError)
	rootDir := fsFlags.String("root", ".", "module root directory")
	skipPatch := fsFlags.Bool("skip-patch", false, "copy sources without running patch(1)")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	root, err := filepath.Abs(*rootDir)
	if err != nil {
		return err
	}

	switch sub {
	case "patch-id":
		id, err := overlay.ComputePatchID(root, profilerSpec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, id)
		return err
	case "profiler-dir":
		rel, err := overlay.OverlayRelDir(root, profilerSpec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, rel)
		return err
	case "prepare":
		if err := overlay.ValidateGoModPin(filepath.Join(root, "go.mod"), []overlay.Spec{profilerSpec}); err != nil {
			return err
		}
		rel, err := overlay.PrepareOne(root, profilerSpec, *skipPatch)
		if err != nil {
			return err
		}
		if err := writeModfile(root, rel); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "Prepared OTel profiler dir: %s\n", rel)
		return err
	case "list-patches":
		for _, p := range profilerSpec.Patches {
			if _, err := fmt.Fprintln(stdout, p); err != nil {
				return err
			}
		}
		return nil
	case "stamp-ebpf":
		return overlay.StampEBPF(root, profilerSpec)
	case "verify-ebpf":
		return overlay.VerifyEBPF(root, profilerSpec)
	default:
		return fmt.Errorf("unknown subcommand %q (expected prepare|patch-id|profiler-dir|list-patches|stamp-ebpf|verify-ebpf)", sub)
	}
}

func writeModfile(root, relDir string) error {
	modOut := filepath.Join(root, "build", "enricher.go.mod")
	sumOut := filepath.Join(root, "build", "enricher.go.sum")
	if err := os.MkdirAll(filepath.Dir(modOut), 0o755); err != nil {
		return err
	}
	for srcName, dstPath := range map[string]string{"go.mod": modOut, "go.sum": sumOut} {
		data, err := os.ReadFile(filepath.Join(root, srcName))
		if err != nil {
			if srcName == "go.sum" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if err := os.WriteFile(dstPath, data, 0o644); err != nil {
			return err
		}
	}
	replaceSpec := pinnedProfilerModule + "=./" + filepath.ToSlash(relDir)
	cmd := exec.Command("go", "mod", "edit", "-modfile="+modOut, "-replace="+replaceSpec)
	cmd.Dir = root
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
