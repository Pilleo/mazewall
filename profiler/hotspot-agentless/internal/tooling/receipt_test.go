package tooling

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func newReceiptModuleFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "cmd/app"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/receiptapp\n\ngo 1.26\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cmd/app/main.go"), []byte("package main\nfunc main(){}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestBuildReceiptCapturesRealBuildAndVerifiesBinary(t *testing.T) {
	root := newReceiptModuleFixture(t)
	receiptPath := filepath.Join(t.TempDir(), "receipts/build.json")
	outBin := filepath.Join(root, "bin/app")
	if err := os.MkdirAll(filepath.Dir(outBin), 0755); err != nil {
		t.Fatal(err)
	}
	receipt, err := captureBuildReceipt(buildReceiptRequest{
		Root:                  root,
		InputPaths:            []string{"go.mod", "cmd"},
		OutputBinary:          "bin/app",
		ReceiptPath:           receiptPath,
		Command:               []string{"go", "build", "-trimpath", "-buildvcs=false", "-o", "bin/app", "./cmd/app"},
		MeasurementInvocation: []string{"./bin/app", "--measure"},
		Env:                   []string{"GOWORK=off", "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64"},
		Execute:               true,
	})
	if err != nil {
		t.Fatalf("captureBuildReceipt failed: %v", err)
	}
	if receipt.Status != "succeeded" || !receipt.InputsUnchanged {
		t.Fatalf("unexpected receipt status=%q inputsUnchanged=%v", receipt.Status, receipt.InputsUnchanged)
	}
	if !maps.Equal(receipt.BeforeInputSHA256, receipt.AfterInputSHA256) {
		t.Fatal("before and after input hashes differed on untouched build")
	}
	if !shaPattern.MatchString(receipt.OutputSHA256) {
		t.Fatalf("invalid output checksum: %q", receipt.OutputSHA256)
	}
	if !strings.Contains(receipt.OutputBuildInfo, "example.test/receiptapp/cmd/app") {
		t.Fatalf("missing buildinfo in receipt: %q", receipt.OutputBuildInfo)
	}
	if receipt.Environment["GOWORK"] != "off" || receipt.Environment["GOOS"] != "linux" || receipt.Environment["GOARCH"] != "amd64" {
		t.Fatalf("unexpected captured env: %v", receipt.Environment)
	}
	if !slices.Equal(receipt.MeasurementInvocation, []string{"./bin/app", "--measure"}) {
		t.Fatalf("unexpected measurement invocation: %v", receipt.MeasurementInvocation)
	}
	if receipt.ExitCode == nil || *receipt.ExitCode != 0 {
		t.Fatalf("unexpected exit code: %v", receipt.ExitCode)
	}
	if _, err := verifyBuildReceipt(receiptPath); err != nil {
		t.Fatalf("verifyBuildReceipt rejected valid receipt: %v", err)
	}

	raw, err := os.ReadFile(outBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outBin, append(raw, byte(0)), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBuildReceipt(receiptPath); err == nil {
		t.Fatal("verifyBuildReceipt accepted modified output binary")
	}
}

func TestBuildReceiptDistinguishesDryRunAndFailedBuilds(t *testing.T) {
	root := newReceiptModuleFixture(t)
	dryPath := filepath.Join(t.TempDir(), "dry.json")
	if err := Run(root, []string{
		"build-receipt",
		"--input", "go.mod",
		"--input", "cmd",
		"--output", "bin/dry-app",
		"--receipt", dryPath,
		"--dry-run",
		"--", "go", "build", "-o", "bin/dry-app", "./cmd/app",
	}); err != nil {
		t.Fatalf("CLI dry-run build-receipt failed: %v", err)
	}
	data, err := os.ReadFile(dryPath)
	if err != nil {
		t.Fatal(err)
	}
	var dry buildReceipt
	if err := json.Unmarshal(data, &dry); err != nil {
		t.Fatal(err)
	}
	if dry.Status != "requested_not_executed" {
		t.Fatalf("expected requested_not_executed, got %q", dry.Status)
	}
	if _, statErr := os.Lstat(filepath.Join(root, "bin/dry-app")); !os.IsNotExist(statErr) {
		t.Fatal("dry-run receipt executed build command")
	}
	if _, err := verifyBuildReceipt(dryPath); err == nil {
		t.Fatal("verifyBuildReceipt accepted non-executed receipt")
	}

	failPath := filepath.Join(t.TempDir(), "fail.json")
	failed, err := captureBuildReceipt(buildReceiptRequest{
		Root:         root,
		InputPaths:   []string{"go.mod", "cmd"},
		OutputBinary: "bin/failed-app",
		ReceiptPath:  failPath,
		Command:      []string{"go", "build", "./missing-package"},
		Env:          []string{"GOWORK=off"},
		Execute:      true,
	})
	if err == nil {
		t.Fatal("failing build command unexpectedly succeeded")
	}
	if failed.Status != "failed" || failed.ExitCode == nil || *failed.ExitCode == 0 || failed.BuildLog == "" {
		t.Fatalf("unexpected failed receipt: status=%q exit=%v log=%q", failed.Status, failed.ExitCode, failed.BuildLog)
	}
	if _, err := verifyBuildReceipt(failPath); err == nil {
		t.Fatal("verifyBuildReceipt accepted failed receipt")
	}
}

func TestBuildReceiptRejectsInputMutationDuringBuild(t *testing.T) {
	root := newReceiptModuleFixture(t)
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(t.TempDir(), "mutated.json")
	receipt, err := captureBuildReceipt(buildReceiptRequest{
		Root:         root,
		InputPaths:   []string{"go.mod", "cmd"},
		OutputBinary: "bin/app",
		ReceiptPath:  receiptPath,
		Command:      []string{"sh", "-c", "printf '// mutated\\n' >> cmd/app/main.go && go build -trimpath -buildvcs=false -o bin/app ./cmd/app"},
		Env:          []string{"GOWORK=off", "CGO_ENABLED=0"},
		Execute:      true,
	})
	if err == nil {
		t.Fatal("mutated-input build unexpectedly succeeded")
	}
	if receipt.Status != "inputs_mutated_during_build" || receipt.InputsUnchanged {
		t.Fatalf("unexpected mutated receipt: status=%q unchanged=%v", receipt.Status, receipt.InputsUnchanged)
	}
	if _, err := verifyBuildReceipt(receiptPath); err == nil {
		t.Fatal("verifyBuildReceipt accepted receipt with mutated inputs")
	}
}

func TestBuildReceiptDetectsLinkedWorktreeGitFile(t *testing.T) {
	root := newReceiptModuleFixture(t)
	if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: /nonexistent/worktree\n"), 0644); err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(t.TempDir(), "worktree.json")
	receipt, err := captureBuildReceipt(buildReceiptRequest{
		Root:         root,
		InputPaths:   []string{"go.mod", "cmd"},
		OutputBinary: "bin/app",
		ReceiptPath:  receiptPath,
		Command:      []string{"go", "build", "./cmd/app"},
		Execute:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.WorktreeVCS.GitDirKind != "gitfile_linked_worktree" {
		t.Fatalf("expected gitfile_linked_worktree, got %q", receipt.WorktreeVCS.GitDirKind)
	}
	if !strings.Contains(receipt.WorktreeVCS.GoVCSStampNote, "linked-worktree") {
		t.Fatalf("missing linked-worktree limitation note: %q", receipt.WorktreeVCS.GoVCSStampNote)
	}

	dirRoot := newReceiptModuleFixture(t)
	if err := os.Mkdir(filepath.Join(dirRoot, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	dirReceipt, err := captureBuildReceipt(buildReceiptRequest{
		Root:         dirRoot,
		InputPaths:   []string{"go.mod"},
		OutputBinary: "bin/app",
		ReceiptPath:  filepath.Join(t.TempDir(), "dir.json"),
		Command:      []string{"go", "build", "./cmd/app"},
		Execute:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dirReceipt.WorktreeVCS.GitDirKind != "directory" {
		t.Fatalf("expected directory, got %q", dirReceipt.WorktreeVCS.GitDirKind)
	}
}

func TestBuildReceiptRejectsOverwriteSymlinkAndEscapingInput(t *testing.T) {
	root := newReceiptModuleFixture(t)
	existing := filepath.Join(t.TempDir(), "existing.json")
	if err := os.WriteFile(existing, []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ranMarker := filepath.Join(root, "ran.marker")
	_, err := captureBuildReceipt(buildReceiptRequest{
		Root:         root,
		InputPaths:   []string{"go.mod"},
		OutputBinary: "bin/app",
		ReceiptPath:  existing,
		Command:      []string{"sh", "-c", "touch ran.marker"},
		Execute:      true,
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected ErrExist on existing receipt, got %v", err)
	}
	if _, statErr := os.Lstat(ranMarker); !os.IsNotExist(statErr) {
		t.Fatal("command executed despite pre-existing receipt path")
	}

	if err := os.Symlink(filepath.Join(root, "go.mod"), filepath.Join(root, "sym.mod")); err != nil {
		t.Fatal(err)
	}
	for _, badInput := range []string{"../outside", "/etc/passwd", "sym.mod", "a\\b"} {
		_, err := captureBuildReceipt(buildReceiptRequest{
			Root:         root,
			InputPaths:   []string{badInput},
			OutputBinary: "bin/app",
			ReceiptPath:  filepath.Join(t.TempDir(), "bad-"+filepath.Base(badInput)+".json"),
			Command:      []string{"sh", "-c", "touch ran.marker"},
			Execute:      true,
		})
		if err == nil {
			t.Fatalf("admitted invalid input path %q", badInput)
		}
		if _, statErr := os.Lstat(ranMarker); !os.IsNotExist(statErr) {
			t.Fatalf("command executed for invalid input path %q", badInput)
		}
	}
}
