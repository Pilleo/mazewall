package overlay

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	ManifestFileName   = ".mw-manifest.json"
	DownloadedFileName = ".mw-downloaded.json"
	PatchedMarkerName  = ".mw-patched"
	EBPFStampFileName  = ".mw-ebpf-stamp.json"
)

// Spec describes one content-addressed patched upstream Go module overlay.
type Spec struct {
	Name         string
	Module       string
	Replacement  string
	Version      string
	Revision     string
	Sum          string
	Patches      []string // paths relative to caller root (may include "../enricher-core/...")
	AdditionsDir string   // optional dir relative to caller root containing *.go.txt files
}

type modDownloadInfo struct {
	Dir string `json:"Dir"`
	Sum string `json:"Sum"`
}

// ListAdditions returns sorted slash-separated relative paths of *.go.txt files inside spec.AdditionsDir.
func ListAdditions(root string, spec Spec) ([]string, error) {
	if spec.AdditionsDir == "" {
		return nil, nil
	}
	addDir := filepath.Join(root, filepath.FromSlash(spec.AdditionsDir))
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

// ComputePatchID hashes module identity/version/revision/sum plus all ordered patch and addition bytes.
func ComputePatchID(root string, spec Spec) (string, error) {
	h := sha256.New()
	for _, field := range []string{spec.Module, spec.Replacement, spec.Version, spec.Revision, spec.Sum} {
		_, _ = h.Write([]byte(field))
		_, _ = h.Write([]byte{0})
	}
	inputs := append([]string(nil), spec.Patches...)
	adds, err := ListAdditions(root, spec)
	if err != nil {
		return "", err
	}
	inputs = append(inputs, adds...)
	for _, rel := range inputs {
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

// OverlayRelDir returns the content-addressed relative directory path under build/deps.
func OverlayRelDir(root string, spec Spec) (string, error) {
	id, err := ComputePatchID(root, spec)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("build/deps/%s-%s", spec.Name, id), nil
}

// ExpectedManifest builds the canonical manifest metadata map for spec and patchID.
func ExpectedManifest(spec Spec, patchID string) map[string]any {
	return map[string]any{
		"module":      spec.Module,
		"replacement": spec.Replacement,
		"version":     spec.Version,
		"revision":    spec.Revision,
		"sum":         spec.Sum,
		"patch_id":    patchID,
	}
}

// ValidateGoModPin parses go.mod at goModPath and fails closed if any overlay-managed
// module's effective require/replace pin diverges from its Spec.
func ValidateGoModPin(goModPath string, specs []Spec) error {
	data, err := os.ReadFile(goModPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", goModPath, err)
	}
	return ValidateGoModContent(string(data), specs)
}

type replacePin struct {
	target  string
	version string
}

// ValidateGoModContent checks raw go.mod text against specs without touching disk.
func ValidateGoModContent(content string, specs []Spec) error {
	requires := make(map[string]string)
	replaces := make(map[string]replacePin)

	inRequire := false
	inReplace := false
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				requires[fields[0]] = fields[1]
			}
			continue
		}
		if inReplace {
			if line == ")" {
				inReplace = false
				continue
			}
			parseReplaceLine(line, replaces)
			continue
		}
		switch {
		case strings.HasPrefix(line, "require ("):
			inRequire = true
		case strings.HasPrefix(line, "replace ("):
			inReplace = true
		case strings.HasPrefix(line, "require "):
			fields := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(fields) >= 2 {
				requires[fields[0]] = fields[1]
			}
		case strings.HasPrefix(line, "replace "):
			parseReplaceLine(strings.TrimPrefix(line, "replace "), replaces)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan go.mod: %w", err)
	}

	for _, spec := range specs {
		if rep, ok := replaces[spec.Module]; ok {
			if rep.target != spec.Replacement || rep.version != spec.Version {
				return fmt.Errorf(
					"go.mod replace pin drift for %s: got %s %s, want %s %s (update overlay constants and patch stack together)",
					spec.Module, rep.target, rep.version, spec.Replacement, spec.Version,
				)
			}
			continue
		}
		if spec.Replacement != spec.Module {
			if reqVer, ok := requires[spec.Replacement]; ok {
				if reqVer != spec.Version {
					return fmt.Errorf(
						"go.mod require pin drift for %s: got %s, want %s (update overlay constants and patch stack together)",
						spec.Replacement, reqVer, spec.Version,
					)
				}
				continue
			}
			return fmt.Errorf(
				"go.mod is missing pinned replace %s => %s %s",
				spec.Module, spec.Replacement, spec.Version,
			)
		}
		reqVer, ok := requires[spec.Module]
		if !ok {
			return fmt.Errorf("go.mod is missing pinned require %s %s", spec.Module, spec.Version)
		}
		if reqVer != spec.Version {
			return fmt.Errorf(
				"go.mod require pin drift for %s: got %s, want %s (update overlay constants and patch stack together)",
				spec.Module, reqVer, spec.Version,
			)
		}
	}
	return nil
}

func parseReplaceLine(line string, out map[string]replacePin) {
	left, right, ok := strings.Cut(line, "=>")
	if !ok {
		return
	}
	lf := strings.Fields(strings.TrimSpace(left))
	rf := strings.Fields(strings.TrimSpace(right))
	if len(lf) == 0 || len(rf) == 0 {
		return
	}
	pin := replacePin{target: rf[0]}
	if len(rf) >= 2 {
		pin.version = rf[1]
	}
	out[lf[0]] = pin
}

// PrepareOne downloads, verifies, copies, optionally patches, and stamps one overlay.
// When skipPatch is true, it writes .mw-downloaded.json instead of .mw-manifest.json
// so an unpatched or interrupted tree is never mistaken for a completed patched overlay.
func PrepareOne(root string, spec Spec, skipPatch bool) (string, error) {
	patchID, err := ComputePatchID(root, spec)
	if err != nil {
		return "", err
	}
	rel := fmt.Sprintf("build/deps/%s-%s", spec.Name, patchID)
	targetDir := filepath.Join(root, filepath.FromSlash(rel))
	manifestPath := filepath.Join(targetDir, ManifestFileName)
	downloadedPath := filepath.Join(targetDir, DownloadedFileName)
	expected := ExpectedManifest(spec, patchID)

	if ok, err := ManifestMatches(manifestPath, expected); err != nil {
		return "", err
	} else if ok {
		return rel, nil
	}

	if skipPatch {
		if ok, err := ManifestMatches(downloadedPath, expected); err != nil {
			return "", err
		} else if ok {
			return rel, nil
		}
	}

	info, err := downloadPinnedModule(root, spec)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(targetDir), 0o755); err != nil {
		return "", err
	}
	_ = os.RemoveAll(targetDir)
	if err := CopyTree(info.Dir, targetDir); err != nil {
		return "", fmt.Errorf("copy %s upstream tree: %w", spec.Name, err)
	}
	if !skipPatch {
		if err := ApplyPatches(root, targetDir, spec.Patches); err != nil {
			return "", err
		}
		if err := CopyAdditions(root, targetDir, spec); err != nil {
			return "", err
		}
		if err := WriteJSON(manifestPath, expected); err != nil {
			return "", err
		}
		return rel, nil
	}
	if err := CopyAdditions(root, targetDir, spec); err != nil {
		return "", err
	}
	if err := WriteJSON(downloadedPath, expected); err != nil {
		return "", err
	}
	return rel, nil
}

func downloadPinnedModule(root string, spec Spec) (modDownloadInfo, error) {
	cmd := exec.Command("go", "mod", "download", "-json", spec.Replacement+"@"+spec.Version)
	cmd.Dir = root
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return modDownloadInfo{}, fmt.Errorf("go mod download %s: %w", spec.Replacement, err)
	}
	return VerifyDownloadInfo(out, spec.Sum)
}

// VerifyDownloadInfo checks go mod download JSON output against expectedSum.
func VerifyDownloadInfo(raw []byte, expectedSum string) (modDownloadInfo, error) {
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

// ApplyPatches runs patch(1) strictly (--batch --forward --fuzz=0 -p1) for every patch in order.
func ApplyPatches(root, destDir string, patches []string) error {
	if _, err := exec.LookPath("patch"); err != nil {
		return fmt.Errorf("patch binary not in PATH (re-run with --skip-patch and apply on host): %w", err)
	}
	for _, rel := range patches {
		patchPath := filepath.Clean(filepath.Join(root, filepath.FromSlash(rel)))
		cmd := exec.Command("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", patchPath)
		cmd.Dir = destDir
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("apply %s: %w", rel, err)
		}
	}
	return nil
}

// CopyAdditions copies *.go.txt files from spec.AdditionsDir into destDir stripping ".txt".
func CopyAdditions(root, destDir string, spec Spec) error {
	adds, err := ListAdditions(root, spec)
	if err != nil {
		return err
	}
	if len(adds) == 0 {
		return nil
	}
	baseRel := filepath.ToSlash(spec.AdditionsDir)
	for _, rel := range adds {
		trimmed := strings.TrimPrefix(rel, baseRel+"/")
		dest := filepath.Join(destDir, strings.TrimSuffix(filepath.FromSlash(trimmed), ".txt"))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// StampEBPF records the SHA-256 digest of support/ebpf/tracer.ebpf.amd64 for spec.
func StampEBPF(root string, spec Spec) error {
	id, err := ComputePatchID(root, spec)
	if err != nil {
		return err
	}
	targetDir := filepath.Join(root, "build", "deps", spec.Name+"-"+id)
	ebpfPath := filepath.Join(targetDir, "support", "ebpf", "tracer.ebpf.amd64")
	sum, err := FileSHA256(ebpfPath)
	if err != nil {
		return err
	}
	return WriteJSON(filepath.Join(targetDir, EBPFStampFileName), map[string]any{
		"patch_id":                       id,
		"support/ebpf/tracer.ebpf.amd64": sum,
	})
}

// VerifyEBPF confirms tracer.ebpf.amd64 matches the recorded stamp for spec.
func VerifyEBPF(root string, spec Spec) error {
	id, err := ComputePatchID(root, spec)
	if err != nil {
		return err
	}
	targetDir := filepath.Join(root, "build", "deps", spec.Name+"-"+id)
	data, err := os.ReadFile(filepath.Join(targetDir, EBPFStampFileName))
	if err != nil {
		return fmt.Errorf("read %s: %w", EBPFStampFileName, err)
	}
	var stamp map[string]string
	if err := json.Unmarshal(data, &stamp); err != nil {
		return fmt.Errorf("parse %s: %w", EBPFStampFileName, err)
	}
	if stamp["patch_id"] != id {
		return fmt.Errorf("ebpf stamp patch_id mismatch: got %q, want %q", stamp["patch_id"], id)
	}
	want := stamp["support/ebpf/tracer.ebpf.amd64"]
	got, err := FileSHA256(filepath.Join(targetDir, "support", "ebpf", "tracer.ebpf.amd64"))
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("tracer.ebpf.amd64 sha256 mismatch: got %q, want %q", got, want)
	}
	return nil
}

// ManifestMatches compares an on-disk JSON manifest against expected.
func ManifestMatches(path string, expected map[string]any) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		return false, nil
	}
	return reflect.DeepEqual(got, expected), nil
}

// WriteJSON writes v as pretty JSON with trailing newline.
func WriteJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// FileSHA256 computes the lowercase hex SHA-256 digest of path.
func FileSHA256(path string) (string, error) {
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

// CopyTree copies a Go module directory tree making files writable so patch(1) can edit them.
func CopyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		mode := info.Mode().Perm() | 0o200
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
}
