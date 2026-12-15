package tooling

import (
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

const buildReceiptSchemaVersion = 1

const linkedWorktreeVCSNote = "Go automatic VCS stamping requires a .git directory, ignores linked-worktree .git files (stamping the ancestor checkout instead), and is not a source receipt. Canonical -trimpath -buildvcs=false suppresses VCS stamps without substituting for before/after source-input hashing."

var sourceSelectionEnvKeys = []string{
	"GOWORK",
	"GOFLAGS",
	"GOMODCACHE",
	"GOPROXY",
	"GOSUMDB",
	"GOOS",
	"GOARCH",
	"CGO_ENABLED",
	"GOTOOLCHAIN",
	"SOURCE_DATE_EPOCH",
}

type worktreeVCSState struct {
	GitDirKind      string `json:"git_dir_kind"`
	Head            string `json:"head,omitempty"`
	StatusPorcelain string `json:"status_porcelain,omitempty"`
	GoVCSStampNote  string `json:"go_vcs_stamp_note"`
}

type buildReceiptRequest struct {
	Root                  string
	InputPaths            []string
	OutputBinary          string
	ReceiptPath           string
	Command               []string
	MeasurementInvocation []string
	Env                   []string
	Execute               bool
}

type buildReceipt struct {
	SchemaVersion         int               `json:"schema_version"`
	Status                string            `json:"status"`
	Root                  string            `json:"root"`
	WorkingDir            string            `json:"working_dir"`
	WorktreeVCS           worktreeVCSState  `json:"worktree_vcs"`
	Toolchain             string            `json:"toolchain"`
	Environment           map[string]string `json:"environment"`
	Command               []string          `json:"command"`
	MeasurementInvocation []string          `json:"measurement_invocation,omitempty"`
	BeforeInputSHA256     map[string]string `json:"before_input_sha256"`
	AfterInputSHA256      map[string]string `json:"after_input_sha256,omitempty"`
	InputsUnchanged       bool              `json:"inputs_unchanged"`
	OutputBinary          string            `json:"output_binary"`
	OutputSHA256          string            `json:"output_sha256,omitempty"`
	OutputBuildInfo       string            `json:"output_build_info,omitempty"`
	ExitCode              *int              `json:"exit_code,omitempty"`
	BuildLog              string            `json:"build_log,omitempty"`
}

func resolveReceiptInputPath(root, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return "", fmt.Errorf("invalid receipt input path: %s", rel)
	}
	parts := strings.Split(rel, "/")
	cur := root
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid receipt input path: %s", rel)
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("symbolic receipt input path: %s", rel)
		}
	}
	return cur, nil
}

func hashReceiptInputs(root string, inputPaths []string) (map[string]string, error) {
	if len(inputPaths) == 0 {
		return nil, fmt.Errorf("at least one receipt input path is required")
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("invalid/symbolic receipt root: %s", root)
	}
	hashes := map[string]string{}
	for _, rel := range inputPaths {
		target, err := resolveReceiptInputPath(root, rel)
		if err != nil {
			return nil, err
		}
		info, err := os.Lstat(target)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symbolic receipt input path: %s", rel)
		}
		if info.Mode().IsRegular() {
			digest, err := fileHash(target)
			if err != nil {
				return nil, err
			}
			hashes[filepath.ToSlash(rel)] = digest
			continue
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("unsupported receipt input type: %s", rel)
		}
		err = filepath.WalkDir(target, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("symbolic receipt input path: %s", path)
			}
			if entry.IsDir() {
				return nil
			}
			entryInfo, err := entry.Info()
			if err != nil {
				return err
			}
			if !entryInfo.Mode().IsRegular() {
				return fmt.Errorf("unsupported receipt input member: %s", path)
			}
			relPath, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			digest, err := fileHash(path)
			if err != nil {
				return err
			}
			hashes[filepath.ToSlash(relPath)] = digest
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(hashes) == 0 {
		return nil, fmt.Errorf("receipt inputs resolved to zero regular files")
	}
	return hashes, nil
}

func inspectWorktreeVCS(root string) worktreeVCSState {
	state := worktreeVCSState{
		GitDirKind:     "absent",
		GoVCSStampNote: linkedWorktreeVCSNote,
	}
	dir := root
	for {
		gitPath := filepath.Join(dir, ".git")
		info, err := os.Lstat(gitPath)
		if err == nil {
			if info.Mode().IsRegular() {
				state.GitDirKind = "gitfile_linked_worktree"
			} else if info.IsDir() {
				state.GitDirKind = "directory"
			}
			if out, gitErr := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output(); gitErr == nil {
				state.Head = strings.TrimSpace(string(out))
			}
			if out, gitErr := exec.Command("git", "-C", root, "status", "--porcelain").Output(); gitErr == nil {
				state.StatusPorcelain = strings.TrimRight(string(out), "\r\n")
			}
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return state
}

func mergeReceiptEnv(base, overrides []string) []string {
	merged := map[string]string{}
	var order []string
	apply := func(entries []string) {
		for _, entry := range entries {
			key, val, ok := strings.Cut(entry, "=")
			if !ok || key == "" {
				continue
			}
			if _, exists := merged[key]; !exists {
				order = append(order, key)
			}
			merged[key] = val
		}
	}
	apply(base)
	apply(overrides)
	out := make([]string, 0, len(order))
	for _, key := range order {
		out = append(out, key+"="+merged[key])
	}
	return out
}

func captureSourceSelectionEnv(env []string) map[string]string {
	values := map[string]string{}
	for _, entry := range env {
		key, val, ok := strings.Cut(entry, "=")
		if ok {
			values[key] = val
		}
	}
	selected := map[string]string{}
	for _, key := range sourceSelectionEnvKeys {
		if val, ok := values[key]; ok {
			selected[key] = val
		}
	}
	return selected
}

func detectGoToolchain(root string, env []string) string {
	cmd := exec.Command("go", "version")
	cmd.Dir = root
	cmd.Env = env
	if out, err := cmd.Output(); err == nil {
		if trimmed := strings.TrimSpace(string(out)); trimmed != "" {
			return trimmed
		}
	}
	return runtime.Version()
}

func writeReceiptExclusive(receiptPath string, receipt buildReceipt) (failure error) {
	if receiptPath == "" {
		return fmt.Errorf("explicit receipt destination required")
	}
	if _, err := os.Lstat(receiptPath); err == nil {
		return fmt.Errorf("receipt destination exists: %s: %w", receiptPath, os.ErrExist)
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(receiptPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mw-receipt-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if failure != nil {
			failure = errors.Join(failure, os.Remove(tmpName))
		}
	}()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return unix.Renameat2(unix.AT_FDCWD, tmpName, unix.AT_FDCWD, receiptPath, unix.RENAME_NOREPLACE)
}

func captureBuildReceipt(req buildReceiptRequest) (buildReceipt, error) {
	var receipt buildReceipt
	if req.Root == "" || len(req.InputPaths) == 0 || len(req.Command) == 0 || req.OutputBinary == "" || req.ReceiptPath == "" {
		return receipt, fmt.Errorf("root, input paths, command, output binary, and receipt path are required")
	}
	absRoot, err := filepath.Abs(req.Root)
	if err != nil {
		return receipt, err
	}
	absReceipt, err := filepath.Abs(req.ReceiptPath)
	if err != nil {
		return receipt, err
	}
	if _, err := os.Lstat(absReceipt); err == nil {
		return receipt, fmt.Errorf("receipt destination exists: %s: %w", absReceipt, os.ErrExist)
	} else if !os.IsNotExist(err) {
		return receipt, err
	}
	absOutput := req.OutputBinary
	if !filepath.IsAbs(absOutput) {
		absOutput = filepath.Join(absRoot, absOutput)
	}
	absOutput, err = filepath.Abs(absOutput)
	if err != nil {
		return receipt, err
	}
	before, err := hashReceiptInputs(absRoot, req.InputPaths)
	if err != nil {
		return receipt, err
	}
	mergedEnv := mergeReceiptEnv(os.Environ(), req.Env)
	receipt = buildReceipt{
		SchemaVersion:         buildReceiptSchemaVersion,
		Root:                  absRoot,
		WorkingDir:            absRoot,
		WorktreeVCS:           inspectWorktreeVCS(absRoot),
		Toolchain:             detectGoToolchain(absRoot, mergedEnv),
		Environment:           captureSourceSelectionEnv(mergedEnv),
		Command:               slices.Clone(req.Command),
		MeasurementInvocation: slices.Clone(req.MeasurementInvocation),
		BeforeInputSHA256:     before,
		InputsUnchanged:       false,
		OutputBinary:          absOutput,
	}
	if !req.Execute {
		receipt.Status = "requested_not_executed"
		if writeErr := writeReceiptExclusive(absReceipt, receipt); writeErr != nil {
			return receipt, writeErr
		}
		return receipt, nil
	}
	cmd := exec.Command(req.Command[0], req.Command[1:]...)
	cmd.Dir = absRoot
	cmd.Env = mergedEnv
	out, runErr := cmd.CombinedOutput()
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	receipt.ExitCode = &exitCode
	receipt.BuildLog = string(out)

	after, afterErr := hashReceiptInputs(absRoot, req.InputPaths)
	if afterErr == nil {
		receipt.AfterInputSHA256 = after
		receipt.InputsUnchanged = maps.Equal(before, after)
	}
	if runErr != nil {
		receipt.Status = "failed"
		writeErr := writeReceiptExclusive(absReceipt, receipt)
		return receipt, errors.Join(fmt.Errorf("qualification build failed: %w", runErr), writeErr)
	}
	if afterErr != nil || !receipt.InputsUnchanged {
		receipt.Status = "inputs_mutated_during_build"
		receipt.InputsUnchanged = false
		writeErr := writeReceiptExclusive(absReceipt, receipt)
		return receipt, errors.Join(fmt.Errorf("source inputs changed during build"), afterErr, writeErr)
	}
	outHash, err := fileHash(absOutput)
	if err != nil {
		return receipt, err
	}
	receipt.OutputSHA256 = outHash
	if bi, biErr := buildinfo.ReadFile(absOutput); biErr == nil {
		receipt.OutputBuildInfo = bi.String()
	}
	receipt.Status = "succeeded"
	if writeErr := writeReceiptExclusive(absReceipt, receipt); writeErr != nil {
		return receipt, writeErr
	}
	return receipt, nil
}

func verifyBuildReceipt(receiptPath string) (buildReceipt, error) {
	var receipt buildReceipt
	data, err := os.ReadFile(receiptPath)
	if err != nil {
		return receipt, err
	}
	if err := json.Unmarshal(data, &receipt); err != nil {
		return receipt, err
	}
	if receipt.SchemaVersion != buildReceiptSchemaVersion {
		return receipt, fmt.Errorf("unsupported build receipt schema version: %d", receipt.SchemaVersion)
	}
	if receipt.Status != "succeeded" {
		return receipt, fmt.Errorf("build receipt is not succeeded: %s", receipt.Status)
	}
	if !receipt.InputsUnchanged || len(receipt.BeforeInputSHA256) == 0 || !maps.Equal(receipt.BeforeInputSHA256, receipt.AfterInputSHA256) {
		return receipt, fmt.Errorf("build receipt source inputs did not remain unchanged")
	}
	if receipt.OutputBinary == "" || !shaPattern.MatchString(receipt.OutputSHA256) {
		return receipt, fmt.Errorf("build receipt missing valid output binary checksum")
	}
	actualHash, err := fileHash(receipt.OutputBinary)
	if err != nil {
		return receipt, err
	}
	if actualHash != receipt.OutputSHA256 {
		return receipt, fmt.Errorf("output binary checksum mismatch: recorded %s != actual %s", receipt.OutputSHA256, actualHash)
	}
	return receipt, nil
}
