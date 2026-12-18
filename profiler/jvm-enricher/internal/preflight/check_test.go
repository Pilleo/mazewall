package preflight

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"io.mazewall/jvm-enricher/internal/allowlist"
)

func TestVerifyKallsymsReaderAndContent(t *testing.T) {
	valid := "" +
		"ffffffff81234560 T __x64_sys_openat\n" +
		"ffffffff81234780 T __x64_sys_openat2\n"
	if err := VerifyKallsymsContent(valid, []string{"__x64_sys_openat", "__x64_sys_openat2"}); err != nil {
		t.Fatalf("unexpected kallsyms error: %v", err)
	}

	ksPath := filepath.Join(t.TempDir(), "kallsyms")
	if err := os.WriteFile(ksPath, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(ksPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := VerifyKallsymsReader(f, []string{"__x64_sys_openat", "__x64_sys_openat2"}); err != nil {
		t.Fatalf("VerifyKallsymsReader failed: %v", err)
	}

	zeroed := "0000000000000000 T __x64_sys_openat\n"
	if err := VerifyKallsymsContent(zeroed, []string{"__x64_sys_openat"}); err == nil || !strings.Contains(err.Error(), "zeroed") {
		t.Fatalf("expected zeroed address failure, got %v", err)
	}

	if err := VerifyKallsymsContent(valid, []string{"__x64_sys_nonexistent"}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected missing symbol failure, got %v", err)
	}
}

func TestCheckTargetContainerIsolation(t *testing.T) {
	host := HostInfo{
		RootCgroupID:   1,
		SelfPID:        500,
		SelfCgroupPath: "/system.slice/mw-enricher.scope",
		SelfCgroupID:   200,
	}

	if err := CheckTargetContainerIsolation(host, 500, 1000, "/user.slice/foo", 300); err == nil {
		t.Fatal("self PID should be rejected")
	}
	if err := CheckTargetContainerIsolation(host, 501, 1000, host.SelfCgroupPath, 200); err == nil {
		t.Fatal("shared collector cgroup should be rejected")
	}
	if err := CheckTargetContainerIsolation(host, 501, 0, "/", 1); !errors.Is(err, allowlist.ErrUnpinnedJVM) {
		t.Fatalf("UID-0 target in root cgroup must be rejected, got %v", err)
	}
	if err := CheckTargetContainerIsolation(host, 501, 0, "/system.slice/docker-abc.scope", 301); err != nil {
		t.Fatalf("UID-0 target inside container cgroup should be admitted, got %v", err)
	}
	if err := CheckTargetContainerIsolation(host, 501, 1000, "/user.slice/java.scope", 302); err != nil {
		t.Fatalf("non-root target should be admitted, got %v", err)
	}
}
