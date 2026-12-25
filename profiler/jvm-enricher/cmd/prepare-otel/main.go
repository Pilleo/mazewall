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
	"sort"
	"strings"
)

const (
	pinnedProfilerModule      = "go.opentelemetry.io/ebpf-profiler"
	pinnedProfilerReplacement = "github.com/inspektor-gadget/opentelemetry-ebpf-profiler"
	pinnedProfilerVersion     = "v0.0.202650-0.20261208150058-69731273afc6"
	pinnedProfilerRevision    = "69731273afc6bb35552f510f9be7ac59a1ca1dd2"
	pinnedProfilerSum         = "h1:G3exAnQZkIEqK4FLu91+D8R2INZBuiwH3lsrI6XZPrM="
	manifestFileName          = ".mw-manifest.json"
	ebpfStampFileName         = ".mw-ebpf-stamp.json"
)

var otelPatches = []string{
	"patches/pr-2251-hotspot-ptrcheck.patch",
	"patches/ig-generic-params-ringbuf-drop.patch",
	"patches/hotspot-recordingreader-growth.patch",
	"patches/hotspot-pcdesc-stride.patch",
	"patches/otel-quality-strict-bounds.patch",
}

type modDownloadInfo struct {
	Dir string `json:"Dir"`
	Sum string `json:"Sum"`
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
		id, err := computePatchID(root)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, id)
		return err
	case "profiler-dir":
		id, err := computePatchID(root)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "build/deps/profiler-%s\n", id)
		return err
	case "prepare":
		dir, err := prepare(root, *skipPatch)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "Prepared OTel profiler dir: %s\n", dir)
		return err
	case "list-patches":
		for _, p := range otelPatches {
			if _, err := fmt.Fprintln(stdout, p); err != nil {
				return err
			}
		}
		return nil
	case "stamp-ebpf":
		return stampEBPF(root)
	case "verify-ebpf":
		return verifyEBPF(root)
	default:
		return fmt.Errorf("unknown subcommand %q (expected prepare|patch-id|profiler-dir|list-patches|stamp-ebpf|verify-ebpf)", sub)
	}
}

func listAdditions(root string) ([]string, error) {
	addDir := filepath.Join(root, "patches", "profiler-additions")
	var paths []string
	err := filepath.WalkDir(addDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".go.txt") {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			paths = append(paths, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(paths)
	return paths, err
}

func computePatchID(root string) (string, error) {
	inputs := append([]string(nil), otelPatches...)
	adds, err := listAdditions(root)
	if err != nil {
		return "", err
	}
	inputs = append(inputs, adds...)

	h := sha256.New()
	for _, rel := range inputs {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return "", fmt.Errorf("read %s: %w", rel, err)
		}
		_, _ = h.Write([]byte(rel))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func expectedManifest(patchID string) map[string]any {
	return map[string]any{
		"module":      pinnedProfilerModule,
		"replacement": pinnedProfilerReplacement,
		"version":     pinnedProfilerVersion,
		"revision":    pinnedProfilerRevision,
		"sum":         pinnedProfilerSum,
		"patch_id":    patchID,
	}
}

func prepare(root string, skipPatch bool) (string, error) {
	patchID, err := computePatchID(root)
	if err != nil {
		return "", err
	}
	targetDir := filepath.Join(root, "build", "deps", "profiler-"+patchID)
	manifestPath := filepath.Join(targetDir, manifestFileName)
	expected := expectedManifest(patchID)

	if ok, err := manifestMatches(manifestPath, expected); err != nil {
		return "", err
	} else if !ok {
		info, err := downloadPinnedModule(root)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(targetDir), 0755); err != nil {
			return "", err
		}
		// Remove partial/stale directory only if manifest was absent (dirty partial prepare).
		_ = os.RemoveAll(targetDir)
		if err := copyTree(info.Dir, targetDir); err != nil {
			return "", fmt.Errorf("copy upstream tree: %w", err)
		}
		if !skipPatch {
			if err := applyPatches(root, targetDir); err != nil {
				return "", err
			}
		}
		if err := copyAdditions(root, targetDir); err != nil {
			return "", err
		}
		if err := writeJSON(manifestPath, expected); err != nil {
			return "", err
		}
	}

	if err := writeModfile(root, targetDir); err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, targetDir)
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(rel), nil
}

func downloadPinnedModule(root string) (modDownloadInfo, error) {
	cmd := exec.Command("go", "mod", "download", "-json", pinnedProfilerReplacement+"@"+pinnedProfilerVersion)
	cmd.Dir = root
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return modDownloadInfo{}, fmt.Errorf("go mod download: %w", err)
	}
	return verifyDownloadInfo(out, pinnedProfilerSum)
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

func applyPatches(root, destDir string) error {
	if _, err := exec.LookPath("patch"); err != nil {
		return fmt.Errorf("patch binary not in PATH (re-run with --skip-patch and apply on host): %w", err)
	}
	for _, rel := range otelPatches {
		cmd := exec.Command("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", filepath.Join(root, rel))
		cmd.Dir = destDir
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("apply %s: %w", rel, err)
		}
	}
	return nil
}

func copyAdditions(root, destDir string) error {
	adds, err := listAdditions(root)
	if err != nil {
		return err
	}
	baseRel := filepath.ToSlash(filepath.Join("patches", "profiler-additions"))
	for _, rel := range adds {
		trimmed := strings.TrimPrefix(rel, baseRel+"/")
		dest := filepath.Join(destDir, strings.TrimSuffix(filepath.FromSlash(trimmed), ".txt"))
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			return err
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		if err := os.WriteFile(dest, data, 0644); err != nil {
			return err
		}
	}
	return nil
}

func writeModfile(root, targetDir string) error {
	relDir, err := filepath.Rel(root, targetDir)
	if err != nil {
		return err
	}
	modOut := filepath.Join(root, "build", "enricher.go.mod")
	sumOut := filepath.Join(root, "build", "enricher.go.sum")

	for srcName, dstPath := range map[string]string{"go.mod": modOut, "go.sum": sumOut} {
		data, err := os.ReadFile(filepath.Join(root, srcName))
		if err != nil {
			if srcName == "go.sum" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if err := os.WriteFile(dstPath, data, 0644); err != nil {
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

func stampEBPF(root string) error {
	id, err := computePatchID(root)
	if err != nil {
		return err
	}
	targetDir := filepath.Join(root, "build", "deps", "profiler-"+id)
	ebpfPath := filepath.Join(targetDir, "support", "ebpf", "tracer.ebpf.amd64")
	sum, err := fileSHA256(ebpfPath)
	if err != nil {
		return err
	}
	return writeJSON(filepath.Join(targetDir, ebpfStampFileName), map[string]any{
		"patch_id":                    id,
		"support/ebpf/tracer.ebpf.amd64": sum,
	})
}

func verifyEBPF(root string) error {
	id, err := computePatchID(root)
	if err != nil {
		return err
	}
	targetDir := filepath.Join(root, "build", "deps", "profiler-"+id)
	data, err := os.ReadFile(filepath.Join(targetDir, ebpfStampFileName))
	if err != nil {
		return err
	}
	var stamp map[string]string
	if err := json.Unmarshal(data, &stamp); err != nil {
		return err
	}
	if stamp["patch_id"] != id {
		return fmt.Errorf("ebpf stamp patch_id mismatch")
	}
	ebpfPath := filepath.Join(targetDir, "support", "ebpf", "tracer.ebpf.amd64")
	actual, err := fileSHA256(ebpfPath)
	if err != nil {
		return err
	}
	if actual != stamp["support/ebpf/tracer.ebpf.amd64"] {
		return fmt.Errorf("ebpf object digest mismatch")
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
	return os.WriteFile(path, append(data, '\n'), 0644)
}

func copyTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0755); err != nil {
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
			return os.MkdirAll(target, 0755)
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
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	return errors.Join(copyErr, closeErr)
}
