package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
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

	manifestFileName  = ".mw-manifest.json"
	ebpfStampFileName = ".mw-ebpf-stamp.json"
	modfileOutRel     = "build/ig-enricher.go.mod"
	sumfileOutRel     = "build/ig-enricher.go.sum"
)

type overlaySpec struct {
	name        string
	module      string
	replacement string
	version     string
	revision    string
	sum         string
	patches     []string
}

var igSpec = overlaySpec{
	name:        "ig",
	module:      pinnedIGModule,
	replacement: pinnedIGModule,
	version:     pinnedIGVersion,
	revision:    pinnedIGRevision,
	sum:         pinnedIGSum,
	patches: []string{
		"patches/ig-otel-resolve-short-stacks.patch",
	},
}

var profilerSpec = overlaySpec{
	name:        "profiler",
	module:      pinnedProfilerModule,
	replacement: pinnedProfilerReplacement,
	version:     pinnedProfilerVersion,
	revision:    pinnedProfilerRevision,
	sum:         pinnedProfilerSum,
	patches: []string{
		"patches/pr-2251-hotspot-ptrcheck.patch",
		"patches/ig-generic-params-ringbuf-drop.patch",
		"patches/hotspot-recordingreader-growth.patch",
		"patches/hotspot-pcdesc-stride.patch",
	},
}

type modDownloadInfo struct {
	Dir string `json:"Dir"`
	Sum string `json:"Sum"`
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
		igID, err := computePatchID(root, igSpec)
		if err != nil {
			return err
		}
		profID, err := computePatchID(root, profilerSpec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "ig=%s profiler=%s\n", igID, profID)
		return err
	case "ig-dir":
		dir, err := overlayRelDir(root, igSpec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, dir)
		return err
	case "profiler-dir":
		dir, err := overlayRelDir(root, profilerSpec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, dir)
		return err
	case "ig-patches":
		for _, p := range igSpec.patches {
			if _, err := fmt.Fprintln(stdout, p); err != nil {
				return err
			}
		}
		return nil
	case "profiler-patches":
		for _, p := range profilerSpec.patches {
			if _, err := fmt.Fprintln(stdout, p); err != nil {
				return err
			}
		}
		return nil
	case "prepare":
		igRel, profRel, err := prepareAll(root, *skipPatch)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "Prepared IG overlay: %s\nPrepared OTel profiler overlay: %s\n", igRel, profRel)
		return err
	case "stamp-ebpf":
		return stampEBPF(root)
	case "verify-ebpf":
		return verifyEBPF(root)
	default:
		return fmt.Errorf("unknown subcommand %q (expected prepare|patch-id|ig-dir|profiler-dir|ig-patches|profiler-patches|stamp-ebpf|verify-ebpf)", sub)
	}
}

func overlayRelDir(root string, spec overlaySpec) (string, error) {
	id, err := computePatchID(root, spec)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("build/deps/%s-%s", spec.name, id), nil
}

func computePatchID(root string, spec overlaySpec) (string, error) {
	h := sha256.New()
	_, _ = h.Write([]byte(spec.module))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(spec.replacement))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(spec.version))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(spec.revision))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(spec.sum))
	_, _ = h.Write([]byte{0})
	for _, rel := range spec.patches {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return "", fmt.Errorf("read %s: %w", rel, err)
		}
		_, _ = h.Write([]byte(rel))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func expectedManifest(spec overlaySpec, patchID string) map[string]any {
	return map[string]any{
		"module":      spec.module,
		"replacement": spec.replacement,
		"version":     spec.version,
		"revision":    spec.revision,
		"sum":         spec.sum,
		"patch_id":    patchID,
	}
}

func prepareAll(root string, skipPatch bool) (string, string, error) {
	igRel, err := prepareOne(root, igSpec, skipPatch)
	if err != nil {
		return "", "", err
	}
	profRel, err := prepareOne(root, profilerSpec, skipPatch)
	if err != nil {
		return "", "", err
	}
	if err := writeModfile(root, igRel, profRel); err != nil {
		return "", "", err
	}
	return igRel, profRel, nil
}

func prepareOne(root string, spec overlaySpec, skipPatch bool) (string, error) {
	patchID, err := computePatchID(root, spec)
	if err != nil {
		return "", err
	}
	rel := fmt.Sprintf("build/deps/%s-%s", spec.name, patchID)
	targetDir := filepath.Join(root, filepath.FromSlash(rel))
	manifestPath := filepath.Join(targetDir, manifestFileName)
	expected := expectedManifest(spec, patchID)

	ok, err := manifestMatches(manifestPath, expected)
	if err != nil {
		return "", err
	}
	if !ok {
		info, err := downloadPinnedModule(root, spec)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(targetDir), 0o755); err != nil {
			return "", err
		}
		_ = os.RemoveAll(targetDir)
		if err := copyTree(info.Dir, targetDir); err != nil {
			return "", fmt.Errorf("copy %s upstream tree: %w", spec.name, err)
		}
		if !skipPatch {
			if err := applyPatches(root, targetDir, spec.patches); err != nil {
				return "", err
			}
		}
		if err := writeJSON(manifestPath, expected); err != nil {
			return "", err
		}
	}
	return rel, nil
}

func downloadPinnedModule(root string, spec overlaySpec) (modDownloadInfo, error) {
	cmd := exec.Command("go", "mod", "download", "-json", spec.replacement+"@"+spec.version)
	cmd.Dir = root
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return modDownloadInfo{}, fmt.Errorf("go mod download %s: %w", spec.replacement, err)
	}
	return verifyDownloadInfo(out, spec.sum)
}

func verifyDownloadInfo(raw []byte, expectedSum string) (modDownloadInfo, error) {
	var info modDownloadInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return modDownloadInfo{}, fmt.Errorf("parse mod download json: %w", err)
	}
	if info.Sum != expectedSum {
		return modDownloadInfo{}, fmt.Errorf("module sum mismatch: got %q, want %q", info.Sum, expectedSum)
	}
	if info.Dir == "" {
		return modDownloadInfo{}, errors.New("empty module download Dir")
	}
	return info, nil
}

func applyPatches(root, destDir string, patches []string) error {
	if _, err := exec.LookPath("patch"); err != nil {
		return fmt.Errorf("patch binary not in PATH (re-run with --skip-patch and apply on host): %w", err)
	}
	for _, rel := range patches {
		cmd := exec.Command("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", filepath.Join(root, filepath.FromSlash(rel)))
		cmd.Dir = destDir
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("apply %s: %w", rel, err)
		}
	}
	return nil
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

func stampEBPF(root string) error {
	id, err := computePatchID(root, profilerSpec)
	if err != nil {
		return err
	}
	targetDir := filepath.Join(root, "build", "deps", profilerSpec.name+"-"+id)
	ebpfPath := filepath.Join(targetDir, "support", "ebpf", "tracer.ebpf.amd64")
	sum, err := fileSHA256(ebpfPath)
	if err != nil {
		return err
	}
	return writeJSON(filepath.Join(targetDir, ebpfStampFileName), map[string]any{
		"patch_id":                       id,
		"support/ebpf/tracer.ebpf.amd64": sum,
	})
}

func verifyEBPF(root string) error {
	id, err := computePatchID(root, profilerSpec)
	if err != nil {
		return err
	}
	targetDir := filepath.Join(root, "build", "deps", profilerSpec.name+"-"+id)
	data, err := os.ReadFile(filepath.Join(targetDir, ebpfStampFileName))
	if err != nil {
		return err
	}
	var stamp map[string]string
	if err := json.Unmarshal(data, &stamp); err != nil {
		return err
	}
	if stamp["patch_id"] != id {
		return errors.New("ebpf stamp patch_id mismatch")
	}
	ebpfPath := filepath.Join(targetDir, "support", "ebpf", "tracer.ebpf.amd64")
	actual, err := fileSHA256(ebpfPath)
	if err != nil {
		return err
	}
	if actual != stamp["support/ebpf/tracer.ebpf.amd64"] {
		return errors.New("ebpf object digest mismatch")
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func manifestMatches(path string, expected map[string]any) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var actual map[string]any
	if err := json.Unmarshal(data, &actual); err != nil {
		return false, err
	}
	if !reflect.DeepEqual(actual, expected) {
		return false, fmt.Errorf("manifest mismatch at %s", path)
	}
	return true, nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func copyTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	return filepath.WalkDir(src, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported non-regular file in module tree: %s", path)
		}
		return copyFile(path, target)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	return errors.Join(copyErr, closeErr)
}
