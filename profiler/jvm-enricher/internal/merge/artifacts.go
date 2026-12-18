package merge

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// ArtifactManifestFileName is the atomic index of exported merger outputs inside OutputDir.
const ArtifactManifestFileName = "manifest.json"

// ErrArtifactNotAllowed indicates an export or HTTP request targeted an unindexed or sensitive path.
var ErrArtifactNotAllowed = errors.New("artifact path is not indexed in manifest.json")

// ArtifactFileEntry describes one verified file inside an enrichment output directory.
type ArtifactFileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// ArtifactManifest records all safe-to-export artifacts emitted by mw-kubescape-merge.
type ArtifactManifest struct {
	SchemaVersion     int                 `json:"schema_version"`
	GeneratedAt       string              `json:"generated_at"`
	PolicyEligibility bool                `json:"policy_eligibility"`
	CoverageComplete  bool                `json:"coverage_complete"`
	Files             []ArtifactFileEntry `json:"files"`
}

func sanitizeArtifactRelPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: invalid path %q", ErrArtifactNotAllowed, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: absolute path rejected %q", ErrArtifactNotAllowed, raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: traversal rejected %q", ErrArtifactNotAllowed, raw)
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return "", fmt.Errorf("%w: hidden or unsafe segment in %q", ErrArtifactNotAllowed, raw)
		}
	}
	return cleaned, nil
}

func readRegularNoFollow(outputDir, cleanRel string) ([]byte, os.FileInfo, error) {
	cur := filepath.Clean(outputDir)
	for _, seg := range strings.Split(cleanRel, "/") {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			return nil, nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("%w: symlink not allowed (%s)", ErrArtifactNotAllowed, cleanRel)
		}
	}
	info, err := os.Lstat(cur)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: non-regular artifact (%s)", ErrArtifactNotAllowed, cleanRel)
	}
	raw, err := os.ReadFile(cur)
	if err != nil {
		return nil, nil, err
	}
	return raw, info, nil
}

// WriteArtifactManifest hashes relPaths inside outputDir and atomically writes manifest.json.
func WriteArtifactManifest(outputDir string, relPaths []string) (ArtifactManifest, error) {
	seen := make(map[string]bool, len(relPaths))
	cleanPaths := make([]string, 0, len(relPaths))
	for _, p := range relPaths {
		cp, err := sanitizeArtifactRelPath(p)
		if err != nil {
			return ArtifactManifest{}, err
		}
		if cp == ArtifactManifestFileName || seen[cp] {
			continue
		}
		seen[cp] = true
		cleanPaths = append(cleanPaths, cp)
	}
	sort.Strings(cleanPaths)

	entries := make([]ArtifactFileEntry, 0, len(cleanPaths))
	for _, cp := range cleanPaths {
		raw, info, err := readRegularNoFollow(outputDir, cp)
		if err != nil {
			return ArtifactManifest{}, fmt.Errorf("stat/read artifact %s: %w", cp, err)
		}
		sum := sha256.Sum256(raw)
		entries = append(entries, ArtifactFileEntry{
			Path:   cp,
			Size:   info.Size(),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}

	m := ArtifactManifest{
		SchemaVersion:     1,
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		PolicyEligibility: false,
		CoverageComplete:  false,
		Files:             entries,
	}
	if err := atomicWriteJSON(filepath.Join(outputDir, ArtifactManifestFileName), m, true); err != nil {
		return ArtifactManifest{}, err
	}
	return m, nil
}

// LoadArtifactManifest reads and validates <outputDir>/manifest.json without following symlinks.
func LoadArtifactManifest(outputDir string) (ArtifactManifest, error) {
	raw, _, err := readRegularNoFollow(outputDir, ArtifactManifestFileName)
	if err != nil {
		return ArtifactManifest{}, err
	}
	var m ArtifactManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return ArtifactManifest{}, fmt.Errorf("decode %s: %w", ArtifactManifestFileName, err)
	}
	for i := range m.Files {
		cp, err := sanitizeArtifactRelPath(m.Files[i].Path)
		if err != nil || cp == ArtifactManifestFileName {
			return ArtifactManifest{}, fmt.Errorf("invalid manifest file entry %q", m.Files[i].Path)
		}
		m.Files[i].Path = cp
	}
	return m, nil
}

// ReadManifestArtifact reads either manifest.json or a single file explicitly indexed in manifest.json,
// verifying its SHA-256 digest and blocking access to `.merger-state.json` or paths outside outputDir.
func ReadManifestArtifact(outputDir, relPath string) ([]byte, error) {
	cp, err := sanitizeArtifactRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if cp == ArtifactManifestFileName {
		raw, _, err := readRegularNoFollow(outputDir, ArtifactManifestFileName)
		return raw, err
	}
	m, err := LoadArtifactManifest(outputDir)
	if err != nil {
		return nil, err
	}
	idx := slices.IndexFunc(m.Files, func(e ArtifactFileEntry) bool { return e.Path == cp })
	if idx < 0 {
		return nil, fmt.Errorf("%w: %s", ErrArtifactNotAllowed, cp)
	}
	raw, _, err := readRegularNoFollow(outputDir, cp)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	gotHex := hex.EncodeToString(sum[:])
	if m.Files[idx].SHA256 != "" && gotHex != m.Files[idx].SHA256 {
		return nil, fmt.Errorf("artifact %s digest mismatch (manifest=%s actual=%s)", cp, m.Files[idx].SHA256, gotHex)
	}
	return raw, nil
}

// WriteExportTarGz streams a deterministic .tar.gz containing manifest.json and all manifest-listed files.
func WriteExportTarGz(outputDir string, w io.Writer) error {
	m, err := LoadArtifactManifest(outputDir)
	if err != nil {
		return err
	}
	manifestBytes, _, err := readRegularNoFollow(outputDir, ArtifactManifestFileName)
	if err != nil {
		return err
	}

	gw := gzip.NewWriter(w)
	gw.Header.ModTime = time.Unix(0, 0).UTC()
	gw.Header.OS = 255
	tw := tar.NewWriter(gw)

	writeEntry := func(name string, data []byte) error {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0644,
			Uid:      0,
			Gid:      0,
			Size:     int64(len(data)),
			ModTime:  time.Unix(0, 0).UTC(),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if err := writeEntry(ArtifactManifestFileName, manifestBytes); err != nil {
		_ = tw.Close()
		_ = gw.Close()
		return err
	}

	entries := slices.Clone(m.Files)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	for _, entry := range entries {
		data, _, err := readRegularNoFollow(outputDir, entry.Path)
		if err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return fmt.Errorf("read export artifact %s: %w", entry.Path, err)
		}
		sum := sha256.Sum256(data)
		if entry.SHA256 != "" && hex.EncodeToString(sum[:]) != entry.SHA256 {
			_ = tw.Close()
			_ = gw.Close()
			return fmt.Errorf("artifact %s digest mismatch during export", entry.Path)
		}
		if err := writeEntry(entry.Path, data); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return err
		}
	}

	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return err
	}
	return gw.Close()
}
