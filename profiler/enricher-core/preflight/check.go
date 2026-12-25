package preflight

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"io.mazewall/enricher-core/allowlist"
)

const btfPath = "/sys/kernel/btf/vmlinux"

// HostInfo records verified host kernel and self-isolation coordinates.
type HostInfo struct {
	RootCgroupID   uint64
	SelfPID        uint32
	SelfCgroupPath string
	SelfCgroupID   uint64
}

// Check verifies host architecture, BTF, unified cgroup v2, and kallsyms visibility.
// Callers with eBPF privileges should prefer CheckWithProbe to verify BPF program loading.
func Check(hookedSymbols []string) (HostInfo, error) {
	return CheckWithProbe(hookedSymbols, nil)
}

// CheckWithProbe verifies host architecture, BTF, unified cgroup v2, kallsyms visibility
// (non-zero addresses for hooked symbols), and runs an optional caller-supplied BPF load probe.
func CheckWithProbe(hookedSymbols []string, bpfProbe func() error) (HostInfo, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return HostInfo{}, fmt.Errorf("unsupported platform %s/%s (requires linux/amd64)", runtime.GOOS, runtime.GOARCH)
	}
	if err := checkBTF(btfPath); err != nil {
		return HostInfo{}, err
	}
	rootCgID, err := checkCgroupV2("/sys/fs/cgroup")
	if err != nil {
		return HostInfo{}, err
	}
	if err := checkKallsyms("/proc/kallsyms", hookedSymbols); err != nil {
		return HostInfo{}, err
	}
	if bpfProbe != nil {
		if err := bpfProbe(); err != nil {
			return HostInfo{}, err
		}
	}

	selfPID := uint32(os.Getpid())
	cgRaw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return HostInfo{}, fmt.Errorf("read /proc/self/cgroup: %w", err)
	}
	selfCgPath, err := allowlist.ParseUnifiedCgroupPath(string(cgRaw))
	if err != nil {
		return HostInfo{}, fmt.Errorf("parse self cgroup: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join("/sys/fs/cgroup", filepath.FromSlash(selfCgPath)), &st); err != nil {
		return HostInfo{}, fmt.Errorf("stat self cgroup %s: %w", selfCgPath, err)
	}

	return HostInfo{
		RootCgroupID:   rootCgID,
		SelfPID:        selfPID,
		SelfCgroupPath: selfCgPath,
		SelfCgroupID:   st.Ino,
	}, nil
}

// CheckCgroupIDIsolation rejects zero, root, or collector-self cgroup v2 IDs fail-closed.
func CheckCgroupIDIsolation(host HostInfo, targetCgroupID uint64) error {
	if targetCgroupID == 0 {
		return fmt.Errorf("%w: target cgroup_id must be non-zero", allowlist.ErrUnpinnedJVM)
	}
	if host.RootCgroupID != 0 && targetCgroupID == host.RootCgroupID {
		return fmt.Errorf("%w: rejecting root host cgroup %d", allowlist.ErrUnpinnedJVM, targetCgroupID)
	}
	if host.SelfCgroupID != 0 && targetCgroupID == host.SelfCgroupID {
		return fmt.Errorf("%w: rejecting collector self cgroup %d", allowlist.ErrUnpinnedJVM, targetCgroupID)
	}
	return nil
}

// CheckTargetContainerIsolation enforces self-exclusion and requires UID-0 JVMs
// to reside inside a non-root, non-self cgroup.
func CheckTargetContainerIsolation(host HostInfo, pid uint32, uid uint32, cgroupPath string, cgroupID uint64) error {
	if pid == 0 || pid == host.SelfPID {
		return fmt.Errorf("rejecting self/invalid pid %d", pid)
	}
	if cgroupID != 0 && host.SelfCgroupID != 0 && cgroupID == host.SelfCgroupID {
		return fmt.Errorf("rejecting target pid %d sharing collector cgroup %d", pid, cgroupID)
	}
	if uid == 0 {
		if cgroupPath == "" || cgroupPath == "/" || cgroupID == 0 || cgroupID == host.RootCgroupID {
			return fmt.Errorf("%w: UID-0 JVM pid %d is in root host cgroup (%q, ino=%d)", allowlist.ErrUnpinnedJVM, pid, cgroupPath, cgroupID)
		}
	}
	return nil
}

func checkBTF(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	var hdr [16]byte
	if _, err := f.Read(hdr[:]); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

func checkCgroupV2(root string) (uint64, error) {
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", root, err)
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return 0, fmt.Errorf("%s is not unified cgroup v2 (fs_type=0x%x)", root, fs.Type)
	}
	var st unix.Stat_t
	if err := unix.Stat(root, &st); err != nil {
		return 0, fmt.Errorf("stat %s: %w", root, err)
	}
	return st.Ino, nil
}

func checkKallsyms(path string, hookedSymbols []string) error {
	if len(hookedSymbols) == 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	return VerifyKallsymsReader(f, hookedSymbols)
}

// VerifyKallsymsReader streams `/proc/kallsyms` line by line and ensures every required
// symbol is present with a non-zero kernel address.
func VerifyKallsymsReader(f *os.File, hookedSymbols []string) error {
	return verifyKallsyms(f, hookedSymbols)
}

// VerifyKallsymsContent validates symbol presence and non-zero address visibility.
func VerifyKallsymsContent(content string, hookedSymbols []string) error {
	return verifyKallsyms(strings.NewReader(content), hookedSymbols)
}

func verifyKallsyms(r io.Reader, hookedSymbols []string) error {
	if len(hookedSymbols) == 0 {
		return nil
	}
	want := make(map[string]uint64, len(hookedSymbols))
	for _, s := range hookedSymbols {
		want[s] = 0
	}
	seen := make(map[string]bool, len(hookedSymbols))

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		sym := fields[2]
		if _, ok := want[sym]; !ok {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil {
			continue
		}
		seen[sym] = true
		if addr != 0 {
			want[sym] = addr
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan kallsyms: %w", err)
	}

	var missing []string
	var zeroed []string
	for _, s := range hookedSymbols {
		if !seen[s] {
			missing = append(missing, s)
			continue
		}
		if want[s] == 0 {
			zeroed = append(zeroed, s)
		}
	}
	if len(zeroed) > 0 {
		return fmt.Errorf("kallsyms addresses are zeroed (check CAP_SYSLOG / kptr_restrict) for symbols: %s", strings.Join(zeroed, ", "))
	}
	if len(missing) > 0 {
		return fmt.Errorf("required kernel symbols missing from kallsyms: %s", strings.Join(missing, ", "))
	}
	return nil
}
