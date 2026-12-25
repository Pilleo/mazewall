package allowlist

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	MaxAllowlistBytes   = 1 << 20 // 1 MiB
	Temurin25Label      = "temurin-25.0.4.1+1-lts-linux-amd64"
	Temurin25BuildID    = "e4dad22744e32e4d71755f4a58c5cf1f1d336f87"
	Temurin25JVMSHA256  = "5e0fb6e83a5676090f28ff0b453e9199df06af1ff90d473c1b9837e41096114c"
	gnuBuildIDNoteType  = 3
)

var (
	ErrNotJVM      = errors.New("target process does not map libjvm.so")
	ErrUnpinnedJVM = errors.New("target JVM libjvm.so is not in pinned allowlist")

	buildIDRegex = regexp.MustCompile(`^[a-f0-9]{40}$`)
	sha256Regex  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// Entry describes one pinned JVM runtime binary identity.
type Entry struct {
	Label      string `json:"label"`
	JVMBuildID string `json:"jvm_build_id"`
	JVMSHA256  string `json:"jvm_sha256"`
}

// Config is the validated allowlist JSON schema (schema_version 1).
type Config struct {
	SchemaVersion int     `json:"schema_version"`
	Entries       []Entry `json:"entries"`
}

// AdmittedTarget captures a verified target JVM process and its pinned metadata.
type AdmittedTarget struct {
	PID        uint32
	UID        uint32
	StartTicks uint64
	CgroupPath string
	CgroupID   uint64
	Label      string
	JVMBuildID string
	JVMSHA256  string
}

type elfCacheKey struct {
	dev       uint64
	ino       uint64
	size      int64
	mtimeSec  int64
	mtimeNsec int64
}

type elfCacheVal struct {
	buildID   string
	sha256Hex string
}

// Allowlist verifies candidate processes against pinned libjvm.so digests.
type Allowlist struct {
	entries    []Entry
	byKey      map[[2]string]Entry
	procRoot   string
	cgroupRoot string
	cacheMu    sync.Mutex
	elfCache   map[elfCacheKey]elfCacheVal
}

// DefaultConfig returns the built-in pinned Temurin 25.0.4.1+1-LTS allowlist.
func DefaultConfig() Config {
	return Config{
		SchemaVersion: 1,
		Entries: []Entry{
			{
				Label:      Temurin25Label,
				JVMBuildID: Temurin25BuildID,
				JVMSHA256:  Temurin25JVMSHA256,
			},
		},
	}
}

// New validates and compiles a Config into an immutable Allowlist.
func New(cfg Config) (*Allowlist, error) {
	if cfg.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported allowlist schema_version %d (expected 1)", cfg.SchemaVersion)
	}
	if len(cfg.Entries) == 0 {
		return nil, errors.New("allowlist contains zero entries")
	}
	byKey := make(map[[2]string]Entry, len(cfg.Entries))
	entries := make([]Entry, len(cfg.Entries))
	for i, e := range cfg.Entries {
		if strings.TrimSpace(e.Label) == "" {
			return nil, fmt.Errorf("allowlist entry %d has empty label", i)
		}
		if !buildIDRegex.MatchString(e.JVMBuildID) {
			return nil, fmt.Errorf("allowlist entry %q has invalid jvm_build_id %q", e.Label, e.JVMBuildID)
		}
		if !sha256Regex.MatchString(e.JVMSHA256) {
			return nil, fmt.Errorf("allowlist entry %q has invalid jvm_sha256 %q", e.Label, e.JVMSHA256)
		}
		key := [2]string{e.JVMBuildID, e.JVMSHA256}
		if prev, dup := byKey[key]; dup {
			return nil, fmt.Errorf("duplicate allowlist identity between %q and %q", prev.Label, e.Label)
		}
		byKey[key] = e
		entries[i] = e
	}
	return &Allowlist{
		entries:    entries,
		byKey:      byKey,
		procRoot:   "/proc",
		cgroupRoot: "/sys/fs/cgroup",
	}, nil
}

// NewWithRoots constructs an Allowlist configured against custom proc/cgroup roots for testing.
func NewWithRoots(cfg Config, procRoot, cgroupRoot string) (*Allowlist, error) {
	al, err := New(cfg)
	if err != nil {
		return nil, err
	}
	if procRoot != "" {
		al.procRoot = procRoot
	}
	if cgroupRoot != "" {
		al.cgroupRoot = cgroupRoot
	}
	return al, nil
}

// LoadFile parses and validates a JSON allowlist file. If path is empty, DefaultConfig is used.
func LoadFile(path string) (*Allowlist, error) {
	if path == "" {
		return New(DefaultConfig())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open allowlist %s: %w", path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, MaxAllowlistBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read allowlist %s: %w", path, err)
	}
	if len(raw) > MaxAllowlistBytes {
		return nil, fmt.Errorf("allowlist %s exceeds %d byte limit", path, MaxAllowlistBytes)
	}

	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode allowlist %s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("decode allowlist %s: trailing JSON tokens", path)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("decode allowlist %s: unexpected trailing content", path)
	}
	return New(cfg)
}

// Entries returns a copy of configured allowlist entries.
func (a *Allowlist) Entries() []Entry {
	out := make([]Entry, len(a.entries))
	copy(out, a.entries)
	return out
}

// Match returns the matching allowlist entry if (buildID, sha256Hex) is pinned.
func (a *Allowlist) Match(buildID, sha256Hex string) (Entry, bool) {
	e, ok := a.byKey[[2]string{buildID, sha256Hex}]
	return e, ok
}

// VerifyTarget validates a live PID's mapped libjvm.so directly via /proc/<pid>/map_files.
// Using /proc/<pid>/map_files/<start>-<end> bypasses mount-namespace and OverlayFS/Btrfs
// path/stat discrepancies because the kernel resolves directly to the mapped inode.
func (a *Allowlist) VerifyTarget(pid uint32, expectedStartTicks uint64) (AdmittedTarget, error) {
	if pid == 0 {
		return AdmittedTarget{}, errors.New("invalid zero pid")
	}
	startTicks, err := a.readStartTicks(pid)
	if err != nil {
		return AdmittedTarget{}, err
	}
	if expectedStartTicks != 0 && startTicks != expectedStartTicks {
		return AdmittedTarget{}, fmt.Errorf("pid %d start_ticks changed before verify (%d != %d)", pid, startTicks, expectedStartTicks)
	}

	buildID, sumHex, mapFilePath, err := a.inspectProcMapFilesCached(a.procRoot, pid)
	if err != nil {
		if errors.Is(err, ErrNotJVM) || errors.Is(err, ErrUnpinnedJVM) {
			return AdmittedTarget{}, err
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			return AdmittedTarget{}, err
		}
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return AdmittedTarget{}, err
		}
		return AdmittedTarget{}, fmt.Errorf("%w: inspect %s: %v", ErrUnpinnedJVM, mapFilePath, err)
	}

	uid, err := a.readUID(pid)
	if err != nil {
		return AdmittedTarget{}, err
	}
	cgPath, cgID, err := a.readCgroup(pid)
	if err != nil {
		return AdmittedTarget{}, err
	}

	entry, ok := a.Match(buildID, sumHex)
	if !ok {
		return AdmittedTarget{}, fmt.Errorf("%w: build_id=%s sha256=%s", ErrUnpinnedJVM, buildID, sumHex)
	}

	endTicks, err := a.readStartTicks(pid)
	if err != nil {
		return AdmittedTarget{}, err
	}
	if endTicks != startTicks {
		return AdmittedTarget{}, fmt.Errorf("pid %d exited or reused during verification (%d != %d)", pid, endTicks, startTicks)
	}

	return AdmittedTarget{
		PID:        pid,
		UID:        uid,
		StartTicks: startTicks,
		CgroupPath: cgPath,
		CgroupID:   cgID,
		Label:      entry.Label,
		JVMBuildID: entry.JVMBuildID,
		JVMSHA256:  entry.JVMSHA256,
	}, nil
}

// ResolveLibJVMPath accepts a path to libjvm.so or a JAVA_HOME directory and returns the resolved libjvm.so path.
func ResolveLibJVMPath(inputPath string) (string, error) {
	trimmed := strings.TrimSpace(inputPath)
	if trimmed == "" {
		return "", errors.New("libjvm.so or JAVA_HOME path must not be empty")
	}
	cleaned := filepath.Clean(trimmed)
	info, err := os.Stat(cleaned)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", cleaned, err)
	}
	candidate := cleaned
	if info.IsDir() {
		candidate = filepath.Join(cleaned, "lib", "server", "libjvm.so")
		info, err = os.Stat(candidate)
		if err != nil {
			return "", fmt.Errorf("stat %s: %w", candidate, err)
		}
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", candidate)
	}
	return candidate, nil
}

// InspectPath validates an x86_64 ELF libjvm.so (or JAVA_HOME directory) and extracts its GNU Build-ID and SHA-256.
func InspectPath(inputPath string) (resolvedPath, buildID, sha256Hex string, err error) {
	resolvedPath, err = ResolveLibJVMPath(inputPath)
	if err != nil {
		return "", "", "", err
	}
	fd, err := unix.Open(resolvedPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", "", "", fmt.Errorf("open %s: %w", resolvedPath, err)
	}
	f := os.NewFile(uintptr(fd), resolvedPath)
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return "", "", "", fmt.Errorf("stat %s: %w", resolvedPath, err)
	}
	if !st.Mode().IsRegular() {
		return "", "", "", fmt.Errorf("%s is not a regular file", resolvedPath)
	}
	buildID, sha256Hex, err = InspectMappedELF(f)
	if err != nil {
		return "", "", "", fmt.Errorf("inspect %s: %w", resolvedPath, err)
	}
	if !buildIDRegex.MatchString(buildID) {
		return "", "", "", fmt.Errorf("%s has invalid jvm_build_id %q", resolvedPath, buildID)
	}
	if !sha256Regex.MatchString(sha256Hex) {
		return "", "", "", fmt.Errorf("%s has invalid jvm_sha256 %q", resolvedPath, sha256Hex)
	}
	return resolvedPath, buildID, sha256Hex, nil
}

// InspectPID inspects the libjvm.so mapped by a running process via /proc/<pid>/map_files.
func InspectPID(pid uint32, procRoot string) (buildID, sha256Hex string, err error) {
	if pid == 0 {
		return "", "", errors.New("invalid zero pid")
	}
	if strings.TrimSpace(procRoot) == "" {
		procRoot = "/proc"
	}
	buildID, sha256Hex, _, err = inspectProcMapFiles(procRoot, pid)
	if err != nil {
		return "", "", err
	}
	if !buildIDRegex.MatchString(buildID) {
		return "", "", fmt.Errorf("pid %d has invalid jvm_build_id %q", pid, buildID)
	}
	if !sha256Regex.MatchString(sha256Hex) {
		return "", "", fmt.Errorf("pid %d has invalid jvm_sha256 %q", pid, sha256Hex)
	}
	return buildID, sha256Hex, nil
}

// VerifyCgroupTargets enumerates live process leaders belonging to cgroupID and verifies
// every JVM inside that cgroup against the allowlist. Fails closed if zero pinned JVMs
// reside in cgroupID or if any unpinned JVM is present.
func (a *Allowlist) VerifyCgroupTargets(cgroupID uint64, procRoot, cgroupRoot string) ([]AdmittedTarget, error) {
	if cgroupID == 0 {
		return nil, errors.New("invalid zero target cgroup_id")
	}
	if strings.TrimSpace(procRoot) == "" {
		procRoot = a.procRoot
	}
	if strings.TrimSpace(cgroupRoot) == "" {
		cgroupRoot = a.cgroupRoot
	}
	origProc, origCg := a.procRoot, a.cgroupRoot
	a.procRoot, a.cgroupRoot = procRoot, cgroupRoot
	defer func() {
		a.procRoot, a.cgroupRoot = origProc, origCg
	}()

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", procRoot, err)
	}
	var admitted []AdmittedTarget
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pidVal, perr := strconv.ParseUint(entry.Name(), 10, 32)
		if perr != nil || pidVal == 0 {
			continue
		}
		pid := uint32(pidVal)
		_, cid, cerr := a.readCgroup(pid)
		if cerr != nil || cid != cgroupID {
			continue
		}
		target, verr := a.VerifyTarget(pid, 0)
		if verr != nil {
			if errors.Is(verr, ErrNotJVM) || errors.Is(verr, os.ErrNotExist) || errors.Is(verr, unix.ESRCH) {
				continue
			}
			return nil, fmt.Errorf("cgroup %d failed JVM allowlist verification on pid %d: %w", cgroupID, pid, verr)
		}
		admitted = append(admitted, target)
	}
	if len(admitted) == 0 {
		return nil, fmt.Errorf("%w: no pinned JVM found in cgroup %d", ErrNotJVM, cgroupID)
	}
	return admitted, nil
}

func (a *Allowlist) inspectProcMapFilesCached(procRoot string, pid uint32) (buildID, sha256Hex, mapFilePath string, err error) {
	mapsRaw, err := os.ReadFile(filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "maps"))
	if err != nil {
		return "", "", "", fmt.Errorf("read /proc/%d/maps: %w", pid, err)
	}
	addrRange, err := FindLibJVMRange(string(mapsRaw))
	if err != nil {
		return "", "", "", err
	}

	mapFilePath = filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "map_files", addrRange)
	fd, err := unix.Open(mapFilePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", "", mapFilePath, fmt.Errorf("open %s: %w", mapFilePath, err)
	}
	f := os.NewFile(uintptr(fd), mapFilePath)
	defer f.Close()

	var st unix.Stat_t
	hasStat := unix.Fstat(fd, &st) == nil
	var key elfCacheKey
	if hasStat {
		key = elfCacheKey{
			dev:       st.Dev,
			ino:       st.Ino,
			size:      st.Size,
			mtimeSec:  st.Mtim.Sec,
			mtimeNsec: st.Mtim.Nsec,
		}
		a.cacheMu.Lock()
		cached, ok := a.elfCache[key]
		a.cacheMu.Unlock()
		if ok {
			return cached.buildID, cached.sha256Hex, mapFilePath, nil
		}
	}

	buildID, sha256Hex, err = InspectMappedELF(f)
	if err != nil {
		return "", "", mapFilePath, fmt.Errorf("inspect %s: %w", mapFilePath, err)
	}
	if hasStat {
		a.cacheMu.Lock()
		if a.elfCache == nil {
			a.elfCache = make(map[elfCacheKey]elfCacheVal)
		}
		a.elfCache[key] = elfCacheVal{buildID: buildID, sha256Hex: sha256Hex}
		a.cacheMu.Unlock()
	}
	return buildID, sha256Hex, mapFilePath, nil
}

func inspectProcMapFiles(procRoot string, pid uint32) (buildID, sha256Hex, mapFilePath string, err error) {
	mapsRaw, err := os.ReadFile(filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "maps"))
	if err != nil {
		return "", "", "", fmt.Errorf("read /proc/%d/maps: %w", pid, err)
	}
	addrRange, err := FindLibJVMRange(string(mapsRaw))
	if err != nil {
		return "", "", "", err
	}

	mapFilePath = filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10), "map_files", addrRange)
	fd, err := unix.Open(mapFilePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", "", mapFilePath, fmt.Errorf("open %s: %w", mapFilePath, err)
	}
	f := os.NewFile(uintptr(fd), mapFilePath)
	defer f.Close()

	buildID, sha256Hex, err = InspectMappedELF(f)
	if err != nil {
		return "", "", mapFilePath, fmt.Errorf("inspect %s: %w", mapFilePath, err)
	}
	return buildID, sha256Hex, mapFilePath, nil
}

// InferLabelFromJavaHome derives a normalized allowlist label from `<JAVA_HOME>/release`.
func InferLabelFromJavaHome(dir string) (string, bool) {
	if strings.TrimSpace(dir) == "" {
		return "", false
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(dir, "release"))
	if err != nil {
		return "", false
	}
	kv := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		kv[strings.TrimSpace(k)] = v
	}

	var base string
	if implVer := sanitizeLabelPart(kv["IMPLEMENTOR_VERSION"]); implVer != "" {
		base = implVer
	} else {
		impl := sanitizeLabelPart(kv["IMPLEMENTOR"])
		ver := sanitizeLabelPart(kv["JAVA_VERSION"])
		switch {
		case impl != "" && ver != "":
			base = impl + "-" + ver
		case ver != "":
			base = "jvm-" + ver
		default:
			return "", false
		}
	}
	if !strings.HasSuffix(base, "-linux-amd64") {
		base += "-linux-amd64"
	}
	return base, true
}

func sanitizeLabelPart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '+' || c == '-'
		if !valid {
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		if c == '-' {
			if prevDash || b.Len() == 0 {
				continue
			}
			prevDash = true
		} else {
			prevDash = false
		}
		b.WriteByte(c)
	}
	return strings.TrimRight(b.String(), "-")
}

// MergeConfig merges new allowlist entries into base fail-closed, rejecting conflicting labels or keys.
func MergeConfig(base Config, additions ...Entry) (Config, error) {
	if base.SchemaVersion == 0 && len(base.Entries) == 0 {
		base.SchemaVersion = 1
	} else if base.SchemaVersion != 1 {
		return Config{}, fmt.Errorf("unsupported allowlist schema_version %d (expected 1)", base.SchemaVersion)
	}

	merged := Config{
		SchemaVersion: 1,
		Entries:       make([]Entry, 0, len(base.Entries)+len(additions)),
	}
	byLabel := make(map[string]Entry, len(base.Entries)+len(additions))
	byKey := make(map[[2]string]Entry, len(base.Entries)+len(additions))

	addOne := func(e Entry) error {
		key := [2]string{e.JVMBuildID, e.JVMSHA256}
		if prev, exists := byKey[key]; exists {
			if prev.Label == e.Label {
				return nil // idempotent re-pin
			}
			return fmt.Errorf("duplicate allowlist identity between %q and %q", prev.Label, e.Label)
		}
		if prev, exists := byLabel[e.Label]; exists {
			return fmt.Errorf("conflicting entry for label %q (existing build_id=%s, new build_id=%s)", e.Label, prev.JVMBuildID, e.JVMBuildID)
		}
		byKey[key] = e
		byLabel[e.Label] = e
		merged.Entries = append(merged.Entries, e)
		return nil
	}

	for _, e := range base.Entries {
		if err := addOne(e); err != nil {
			return Config{}, err
		}
	}
	for _, e := range additions {
		if err := addOne(e); err != nil {
			return Config{}, err
		}
	}
	if _, err := New(merged); err != nil {
		return Config{}, err
	}
	return merged, nil
}

// MarshalConfig validates cfg and encodes it as canonical indented JSON with trailing newline.
func MarshalConfig(cfg Config) ([]byte, error) {
	if _, err := New(cfg); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode allowlist json: %w", err)
	}
	return append(raw, '\n'), nil
}

func (a *Allowlist) readStartTicks(pid uint32) (uint64, error) {
	raw, err := os.ReadFile(filepath.Join(a.procRoot, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		return 0, fmt.Errorf("read /proc/%d/stat: %w", pid, err)
	}
	return ParseStartTicks(string(raw))
}

func (a *Allowlist) readUID(pid uint32) (uint32, error) {
	raw, err := os.ReadFile(filepath.Join(a.procRoot, strconv.FormatUint(uint64(pid), 10), "status"))
	if err != nil {
		return 0, fmt.Errorf("read /proc/%d/status: %w", pid, err)
	}
	return ParseEffectiveUID(string(raw))
}

func (a *Allowlist) readCgroup(pid uint32) (string, uint64, error) {
	raw, err := os.ReadFile(filepath.Join(a.procRoot, strconv.FormatUint(uint64(pid), 10), "cgroup"))
	if err != nil {
		return "", 0, fmt.Errorf("read /proc/%d/cgroup: %w", pid, err)
	}
	cgPath, err := ParseUnifiedCgroupPath(string(raw))
	if err != nil {
		return "", 0, fmt.Errorf("pid %d: %w", pid, err)
	}
	full := filepath.Join(a.cgroupRoot, filepath.FromSlash(cgPath))
	var st unix.Stat_t
	if err := unix.Stat(full, &st); err != nil {
		return "", 0, fmt.Errorf("stat %s: %w", full, err)
	}
	return cgPath, st.Ino, nil
}

// ParseStartTicks parses field 22 (starttime) from /proc/<pid>/stat.
func ParseStartTicks(stat string) (uint64, error) {
	idx := strings.LastIndexByte(stat, ')')
	if idx < 0 {
		return 0, errors.New("malformed /proc stat: missing closing ')'")
	}
	fields := strings.Fields(stat[idx+1:])
	// Field 3 (state) is fields[0]; field 22 (starttime) is fields[19].
	if len(fields) <= 19 {
		return 0, fmt.Errorf("malformed /proc stat: expected >= 20 trailing fields, got %d", len(fields))
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse starttime %q: %w", fields[19], err)
	}
	return ticks, nil
}

// ParseEffectiveUID parses the effective UID (second column of "Uid:") from /proc/<pid>/status.
func ParseEffectiveUID(status string) (uint32, error) {
	for _, line := range strings.Split(status, "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(rest)
			if len(fields) < 2 {
				return 0, fmt.Errorf("malformed Uid line in /proc status: %q", line)
			}
			v, err := strconv.ParseUint(fields[1], 10, 32)
			if err != nil {
				return 0, fmt.Errorf("parse effective uid %q: %w", fields[1], err)
			}
			return uint32(v), nil
		}
	}
	return 0, errors.New("missing Uid line in /proc status")
}

// ParseUnifiedCgroupPath extracts the unified cgroup v2 path (`0::<path>`) from /proc/<pid>/cgroup.
func ParseUnifiedCgroupPath(cgroupRaw string) (string, error) {
	var found string
	for _, line := range strings.Split(strings.TrimSpace(cgroupRaw), "\n") {
		if line == "" {
			continue
		}
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			cleaned := filepath.ToSlash(filepath.Clean(p))
			if found != "" || !strings.HasPrefix(cleaned, "/") || cleaned != p {
				return "", fmt.Errorf("ambiguous or uncleaned cgroup v2 path %q", p)
			}
			found = cleaned
		}
	}
	if found == "" {
		return "", errors.New("no unified cgroup v2 entry found")
	}
	return found, nil
}

// FindLibJVMRange scans /proc/<pid>/maps content and returns the unique offset-0
// mapping address range (`<start>-<end>`) for libjvm.so.
func FindLibJVMRange(mapsContent string) (string, error) {
	var foundRange string
	for _, line := range strings.Split(mapsContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		off, err := strconv.ParseUint(fields[2], 16, 64)
		if err != nil || off != 0 {
			continue
		}
		// Reconstruct path field starting at index 5 (preserving spaces and optional "(deleted)").
		pathStart := findSixthFieldOffset(line)
		if pathStart < 0 {
			continue
		}
		mappedPath := strings.TrimSpace(line[pathStart:])
		deleted := false
		if trimmed, ok := strings.CutSuffix(mappedPath, " (deleted)"); ok {
			deleted = true
			mappedPath = trimmed
		}
		if mappedPath == "libjvm.so" || strings.HasSuffix(mappedPath, "/libjvm.so") {
			if deleted {
				return "", fmt.Errorf("%w: mapped libjvm.so is unlinked (deleted)", ErrUnpinnedJVM)
			}
			if foundRange != "" {
				return "", fmt.Errorf("%w: multiple offset-0 libjvm.so mappings present", ErrUnpinnedJVM)
			}
			if !strings.Contains(fields[0], "-") {
				return "", fmt.Errorf("malformed address range %q in /proc/maps", fields[0])
			}
			foundRange = fields[0]
		}
	}
	if foundRange == "" {
		return "", ErrNotJVM
	}
	return foundRange, nil
}

func findSixthFieldOffset(line string) int {
	inSpace := true
	fields := 0
	for i := 0; i < len(line); i++ {
		isSpace := line[i] == ' ' || line[i] == '\t'
		if !isSpace && inSpace {
			fields++
			if fields == 6 {
				return i
			}
		}
		inSpace = isSpace
	}
	return -1
}

// InspectMappedELF computes the SHA-256 digest and GNU Build-ID from an open ELF64 x86-64 file.
func InspectMappedELF(f *os.File) (buildID string, sha256Hex string, err error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", "", fmt.Errorf("seek start: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", "", fmt.Errorf("hash ELF: %w", err)
	}
	sumHex := hex.EncodeToString(h.Sum(nil))

	ef, err := elf.NewFile(f)
	if err != nil {
		return "", "", fmt.Errorf("parse ELF: %w", err)
	}
	defer ef.Close()

	if ef.Class != elf.ELFCLASS64 || ef.Data != elf.ELFDATA2LSB || ef.Machine != elf.EM_X86_64 {
		return "", "", fmt.Errorf("unexpected ELF architecture/class: class=%s data=%s machine=%s", ef.Class, ef.Data, ef.Machine)
	}

	for _, sec := range ef.Sections {
		if sec.Type != elf.SHT_NOTE || sec.Size > 1<<20 {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		if id, ok := extractGNUBuildIDNote(data); ok {
			return id, sumHex, nil
		}
	}
	for _, prog := range ef.Progs {
		if prog.Type != elf.PT_NOTE || prog.Filesz > 1<<20 {
			continue
		}
		buf := make([]byte, prog.Filesz)
		if _, err := prog.ReadAt(buf, 0); err != nil && !errors.Is(err, io.EOF) {
			continue
		}
		if id, ok := extractGNUBuildIDNote(buf); ok {
			return id, sumHex, nil
		}
	}
	return "", "", errors.New("missing .note.gnu.build-id ELF note")
}

func extractGNUBuildIDNote(data []byte) (string, bool) {
	off := 0
	for off+12 <= len(data) {
		namesz := int(binary.LittleEndian.Uint32(data[off : off+4]))
		descsz := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		noteType := binary.LittleEndian.Uint32(data[off+8 : off+12])
		off += 12
		if namesz < 0 || descsz < 0 || off+namesz > len(data) {
			break
		}
		name := data[off : off+namesz]
		off += align4(namesz)
		if off+descsz > len(data) {
			break
		}
		desc := data[off : off+descsz]
		off += align4(descsz)
		if noteType == gnuBuildIDNoteType && string(name) == "GNU\x00" && len(desc) > 0 {
			return hex.EncodeToString(desc), true
		}
	}
	return "", false
}

func align4(n int) int {
	return (n + 3) &^ 3
}
