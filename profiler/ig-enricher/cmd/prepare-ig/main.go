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
	pinnedIGModule   = "github.com/inspektor-gadget/inspektor-gadget"
	pinnedIGVersion  = "v0.58.1-0.20261223162438-7eb6e346efda"
	pinnedIGRevision = "7eb6e346efdadcee17bff2849f48082bbc344116"
	pinnedIGSum      = "h1:BnbDODEA+gpdfzgl6DkrYFn1lTNK2zlldXLQA5/5rbc="

	pinnedProfilerModule      = "go.opentelemetry.io/ebpf-profiler"
	pinnedProfilerReplacement = "github.com/inspektor-gadget/opentelemetry-ebpf-profiler"
	pinnedProfilerVersion     = "v0.0.202650-0.20261208150058-69731273afc6"
	pinnedProfilerRevision    = "69731273afc6bb35552f510f9be7ac59a1ca1dd2"
	pinnedProfilerSum         = "h1:G3exAnQZkIEqK4FLu91+D8R2INZBuiwH3lsrI6XZPrM="

	notationGoReplace = "github.com/notaryproject/notation-go=github.com/inspektor-gadget/notation-go@v1.3.3"

	modfileOutRel = "build/ig-enricher.go.mod"
	sumfileOutRel = "build/ig-enricher.go.sum"
)

var igSpec = overlay.Spec{
	Name:        "ig",
	Module:      pinnedIGModule,
	Replacement: pinnedIGModule,
	Version:     pinnedIGVersion,
	Revision:    pinnedIGRevision,
	Sum:         pinnedIGSum,
	Patches: []string{
		"patches/ig-otel-resolve-short-stacks.patch",
	},
}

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
	},
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "prepare-ig: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	sub := "prepare"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}

	fsFlags := flag.NewFlagSet("prepare-ig "+sub, flag.ContinueOnError)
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
		igID, err := overlay.ComputePatchID(root, igSpec)
		if err != nil {
			return err
		}
		profID, err := overlay.ComputePatchID(root, profilerSpec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "ig=%s profiler=%s\n", igID, profID)
		return err
	case "ig-dir":
		dir, err := overlay.OverlayRelDir(root, igSpec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, dir)
		return err
	case "profiler-dir":
		dir, err := overlay.OverlayRelDir(root, profilerSpec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, dir)
		return err
	case "ig-patches":
		for _, p := range igSpec.Patches {
			if _, err := fmt.Fprintln(stdout, p); err != nil {
				return err
			}
		}
		return nil
	case "profiler-patches":
		for _, p := range profilerSpec.Patches {
			if _, err := fmt.Fprintln(stdout, p); err != nil {
				return err
			}
		}
		return nil
	case "prepare":
		if err := overlay.ValidateGoModPin(filepath.Join(root, "go.mod"), []overlay.Spec{igSpec, profilerSpec}); err != nil {
			return err
		}
		igRel, err := overlay.PrepareOne(root, igSpec, *skipPatch)
		if err != nil {
			return err
		}
		profRel, err := overlay.PrepareOne(root, profilerSpec, *skipPatch)
		if err != nil {
			return err
		}
		if err := writeModfile(root, igRel, profRel); err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "Prepared IG overlay: %s\nPrepared OTel profiler overlay: %s\n", igRel, profRel)
		return err
	case "stamp-ebpf":
		return overlay.StampEBPF(root, profilerSpec)
	case "verify-ebpf":
		return overlay.VerifyEBPF(root, profilerSpec)
	default:
		return fmt.Errorf("unknown subcommand %q (expected prepare|patch-id|ig-dir|profiler-dir|ig-patches|profiler-patches|stamp-ebpf|verify-ebpf)", sub)
	}
}

func writeModfile(root, igRel, profRel string) error {
	modOut := filepath.Join(root, filepath.FromSlash(modfileOutRel))
	sumOut := filepath.Join(root, filepath.FromSlash(sumfileOutRel))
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
	replaces := []string{
		pinnedIGModule + "=./" + filepath.ToSlash(igRel),
		pinnedProfilerModule + "=./" + filepath.ToSlash(profRel),
		notationGoReplace,
	}
	args := []string{"mod", "edit", "-modfile=" + modOut}
	for _, r := range replaces {
		args = append(args, "-replace="+r)
	}
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
