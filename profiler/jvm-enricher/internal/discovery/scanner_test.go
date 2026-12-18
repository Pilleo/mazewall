package discovery

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/preflight"
)

type fakeRegistrar struct {
	mu       sync.Mutex
	enrolled []allowlist.AdmittedTarget
	removed  []uint32
}

func (f *fakeRegistrar) EnrollTarget(t allowlist.AdmittedTarget) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enrolled = append(f.enrolled, t)
	return nil
}

func (f *fakeRegistrar) RemoveTarget(pid uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, pid)
	return nil
}

func (f *fakeRegistrar) snapshot() ([]allowlist.AdmittedTarget, []uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := append([]allowlist.AdmittedTarget(nil), f.enrolled...)
	r := append([]uint32(nil), f.removed...)
	return e, r
}

func buildTestELF(buildIDHex string) []byte {
	bid, _ := hex.DecodeString(buildIDHex)
	note := make([]byte, 12+4+len(bid))
	binary.LittleEndian.PutUint32(note[0:4], 4)
	binary.LittleEndian.PutUint32(note[4:8], uint32(len(bid)))
	binary.LittleEndian.PutUint32(note[8:12], 3)
	copy(note[12:16], "GNU\x00")
	copy(note[16:], bid)

	noteOff := uint64(64 + 56)
	buf := make([]byte, int(noteOff)+len(note))
	copy(buf[0:4], "\x7fELF")
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[32:40], 64)
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	binary.LittleEndian.PutUint16(buf[54:56], 56)
	binary.LittleEndian.PutUint16(buf[56:58], 1)

	ph := buf[64:120]
	binary.LittleEndian.PutUint32(ph[0:4], uint32(elf.PT_NOTE))
	binary.LittleEndian.PutUint32(ph[4:8], uint32(elf.PF_R))
	binary.LittleEndian.PutUint64(ph[8:16], noteOff)
	binary.LittleEndian.PutUint64(ph[32:40], uint64(len(note)))
	binary.LittleEndian.PutUint64(ph[40:48], uint64(len(note)))
	binary.LittleEndian.PutUint64(ph[48:56], 4)
	copy(buf[noteOff:], note)
	return buf
}

func writeFakeProcProcess(t *testing.T, procRoot, cgRoot string, pid uint32, uid uint32, startTicks uint64, cgRel string, libjvmBytes []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(cgRoot, filepath.FromSlash(cgRel)), 0755); err != nil {
		t.Fatal(err)
	}
	pidDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
	if err := os.MkdirAll(filepath.Join(pidDir, "map_files"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(fmt.Sprintf("%d (java) S 1 %d %d 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0", pid, pid, pid, startTicks)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte(fmt.Sprintf("Name:\tjava\nUid:\t%d\t%d\t%d\t%d\n", uid, uid, uid, uid)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::"+cgRel+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if libjvmBytes != nil {
		rng := "7f0000000000-7f0000001000"
		if err := os.WriteFile(filepath.Join(pidDir, "maps"), []byte(rng+" r--p 00000000 00:01 1 /opt/java/lib/server/libjvm.so\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "map_files", rng), libjvmBytes, 0644); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(filepath.Join(pidDir, "maps"), []byte("7f0000000000-7f0000001000 r-xp 00000000 00:01 2 /usr/lib/libc.so.6\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseCgroupContainerMeta(t *testing.T) {
	podUID := "12345678-1234-1234-1234-1234567890ab"
	cid := strings.Repeat("a", 64)

	cases := []struct {
		name        string
		path        string
		wantPod     string
		wantCid     string
		wantRuntime string
	}{
		{
			name:        "k8s_systemd_containerd",
			path:        "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_1234567890ab.slice/cri-containerd-" + cid + ".scope",
			wantPod:     podUID,
			wantCid:     cid,
			wantRuntime: "containerd",
		},
		{
			name:        "k8s_systemd_crio",
			path:        "/kubepods.slice/kubepods-pod" + strings.ReplaceAll(podUID, "-", "_") + ".slice/crio-" + cid + ".scope",
			wantPod:     podUID,
			wantCid:     cid,
			wantRuntime: "crio",
		},
		{
			name:        "k8s_cgroupfs",
			path:        "/kubepods/besteffort/pod" + podUID + "/" + cid,
			wantPod:     podUID,
			wantCid:     cid,
			wantRuntime: "cgroupfs",
		},
		{
			name:        "docker_systemd",
			path:        "/system.slice/docker-" + cid + ".scope",
			wantCid:     cid,
			wantRuntime: "docker",
		},
		{
			name:        "docker_cgroupfs",
			path:        "/docker/" + cid,
			wantCid:     cid,
			wantRuntime: "docker",
		},
		{
			name: "root_host",
			path: "/",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta := ParseCgroupContainerMeta(tc.path, 42)
			if meta.PodUID != tc.wantPod || meta.ContainerID != tc.wantCid || meta.Runtime != tc.wantRuntime {
				t.Fatalf("unexpected meta: %+v (want pod=%q cid=%q runtime=%q)", meta, tc.wantPod, tc.wantCid, tc.wantRuntime)
			}
		})
	}
}

func TestScannerDiscoveryRetryRejectionAndExitCleanup(t *testing.T) {
	procRoot := t.TempDir()
	cgRoot := t.TempDir()

	pinnedELF := buildTestELF(allowlist.Temurin25BuildID)
	pinnedSum := sha256.Sum256(pinnedELF)
	unpinnedELF := buildTestELF(strings.Repeat("b", 40))

	cfg := allowlist.Config{
		SchemaVersion: 1,
		Entries: []allowlist.Entry{{
			Label:      "test-temurin-25",
			JVMBuildID: allowlist.Temurin25BuildID,
			JVMSHA256:  hex.EncodeToString(pinnedSum[:]),
		}},
	}
	al, err := allowlist.NewWithRoots(cfg, procRoot, cgRoot)
	if err != nil {
		t.Fatal(err)
	}

	host := preflight.HostInfo{
		RootCgroupID: 1,
		SelfPID:      999,
		SelfCgroupID: 2,
	}

	pinnedCg := "/system.slice/docker-" + strings.Repeat("1", 64) + ".scope"
	unpinnedCg := "/system.slice/docker-" + strings.Repeat("2", 64) + ".scope"

	// pid 101: pinned JVM present on initial scan
	writeFakeProcProcess(t, procRoot, cgRoot, 101, 1000, 500, pinnedCg, pinnedELF)
	// pid 102: unpinned JVM rejected without failing scanner
	writeFakeProcProcess(t, procRoot, cgRoot, 102, 1000, 600, unpinnedCg, unpinnedELF)
	// pid 103: non-JVM on initial scan (will mmap libjvm.so after NotifyExec delay)
	writeFakeProcProcess(t, procRoot, cgRoot, 103, 0, 700, pinnedCg, nil)

	reg := &fakeRegistrar{}
	s := NewScanner(al, host, reg, nil)
	s.procRoot = procRoot
	s.retryDelays = []time.Duration{5 * time.Millisecond, 20 * time.Millisecond, 50 * time.Millisecond}

	if err := s.ScanOnce(); err != nil {
		t.Fatalf("initial ScanOnce failed: %v", err)
	}
	act, rej := s.Snapshot()
	if len(act) != 1 || act[0].Target.PID != 101 || act[0].Meta.Runtime != "docker" {
		t.Fatalf("expected only pid 101 admitted initially, got act=%+v", act)
	}
	if len(rej) != 1 || rej[0].PID != 102 || rej[0].Reason != "unpinned_jvm" {
		t.Fatalf("expected deduplicated unpinned rejection for pid 102, got rej=%+v", rej)
	}

	// Simulate pid 103 loading libjvm.so asynchronously after exec notification.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.NotifyExec(ctx, 103, 700)
	time.Sleep(12 * time.Millisecond)
	writeFakeProcProcess(t, procRoot, cgRoot, 103, 0, 700, pinnedCg, pinnedELF)

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		act, _ = s.Snapshot()
		if len(act) == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(act) != 2 {
		t.Fatalf("expected delayed UID-0 containerized pid 103 to be admitted on retry, got act=%+v", act)
	}

	// Remove pid 101 and run ScanOnce -> verify removal callback.
	if err := os.RemoveAll(filepath.Join(procRoot, "101")); err != nil {
		t.Fatal(err)
	}
	if err := s.ScanOnce(); err != nil {
		t.Fatal(err)
	}
	enrolled, removed := reg.snapshot()
	if len(enrolled) != 2 || len(removed) != 1 || removed[0] != 101 {
		t.Fatalf("unexpected registrar state enrolled=%d removed=%v", len(enrolled), removed)
	}
	cancel()
	s.Wait()
}

func TestScannerCachesRejectedPIDUntilStartTicksChanges(t *testing.T) {
	procRoot := t.TempDir()
	cgRoot := t.TempDir()

	pinnedELF := buildTestELF(allowlist.Temurin25BuildID)
	pinnedSum := sha256.Sum256(pinnedELF)
	unpinnedELF := buildTestELF(strings.Repeat("c", 40))

	al, err := allowlist.NewWithRoots(allowlist.Config{
		SchemaVersion: 1,
		Entries: []allowlist.Entry{{
			Label:      "test-temurin-25",
			JVMBuildID: allowlist.Temurin25BuildID,
			JVMSHA256:  hex.EncodeToString(pinnedSum[:]),
		}},
	}, procRoot, cgRoot)
	if err != nil {
		t.Fatal(err)
	}

	host := preflight.HostInfo{RootCgroupID: 1, SelfPID: 999, SelfCgroupID: 2}
	cgPath := "/system.slice/docker-" + strings.Repeat("3", 64) + ".scope"
	writeFakeProcProcess(t, procRoot, cgRoot, 102, 1000, 600, cgPath, unpinnedELF)

	reg := &fakeRegistrar{}
	s := NewScanner(al, host, reg, nil)
	s.procRoot = procRoot
	if err := s.ScanOnce(); err != nil {
		t.Fatalf("initial ScanOnce failed: %v", err)
	}
	_, rej := s.Snapshot()
	if len(rej) != 1 || rej[0].StartTicks != 600 {
		t.Fatalf("expected unpinned rejection for pid 102, got %+v", rej)
	}

	// Corrupt map_files while keeping StartTicks=600: cached rejection prevents re-hashing libjvm.so.
	mapFile := filepath.Join(procRoot, "102", "map_files", "7f0000000000-7f0000001000")
	if err := os.WriteFile(mapFile, []byte("not-elf"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := s.ScanOnce(); err != nil {
		t.Fatalf("second ScanOnce failed: %v", err)
	}
	_, rej2 := s.Snapshot()
	if len(rej2) != 1 || rej2[0].Error != rej[0].Error {
		t.Fatalf("expected cached rejection preserved without re-inspecting, got %+v", rej2)
	}

	// PID reuse with StartTicks=601 + pinned ELF invalidates the rejection cache and admits the target.
	writeFakeProcProcess(t, procRoot, cgRoot, 102, 1000, 601, cgPath, pinnedELF)
	if err := s.ScanOnce(); err != nil {
		t.Fatalf("ScanOnce after PID reuse failed: %v", err)
	}
	act, rej3 := s.Snapshot()
	if len(act) != 1 || act[0].Target.PID != 102 || act[0].Target.StartTicks != 601 || len(rej3) != 0 {
		t.Fatalf("expected reused pid 102 admitted and rejection cleared: act=%+v rej=%+v", act, rej3)
	}
}

func TestScannerCachesSameCgroupIsolationRejection(t *testing.T) {
	procRoot := t.TempDir()
	cgRoot := t.TempDir()

	pinnedELF := buildTestELF(allowlist.Temurin25BuildID)
	pinnedSum := sha256.Sum256(pinnedELF)
	al, err := allowlist.NewWithRoots(allowlist.Config{
		SchemaVersion: 1,
		Entries: []allowlist.Entry{{
			Label:      "test-temurin-25",
			JVMBuildID: allowlist.Temurin25BuildID,
			JVMSHA256:  hex.EncodeToString(pinnedSum[:]),
		}},
	}, procRoot, cgRoot)
	if err != nil {
		t.Fatal(err)
	}

	selfCg := "/system.slice/collector.service"
	writeFakeProcProcess(t, procRoot, cgRoot, 205, 1000, 800, selfCg, pinnedELF)
	resolvedMeta, err := al.VerifyTarget(205, 800)
	if err != nil {
		t.Fatalf("VerifyTarget setup failed: %v", err)
	}

	host := preflight.HostInfo{
		RootCgroupID: 1,
		SelfPID:      999,
		SelfCgroupID: resolvedMeta.CgroupID,
	}

	reg := &fakeRegistrar{}
	s := NewScanner(al, host, reg, nil)
	s.procRoot = procRoot
	if err := s.ScanOnce(); err != nil {
		t.Fatalf("initial ScanOnce failed: %v", err)
	}
	act, rej := s.Snapshot()
	if len(act) != 0 || len(rej) != 1 || rej[0].Reason != "isolation_rejected" || rej[0].PID != 205 {
		t.Fatalf("expected isolation_rejected for pid 205 sharing SelfCgroupID, got act=%+v rej=%+v", act, rej)
	}

	// Corrupt map_files while keeping StartTicks=800: cached isolation rejection prevents re-hashing libjvm.so.
	mapFile := filepath.Join(procRoot, "205", "map_files", "7f0000000000-7f0000001000")
	if err := os.WriteFile(mapFile, []byte("corrupted"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := s.ScanOnce(); err != nil {
		t.Fatalf("second ScanOnce failed: %v", err)
	}
	_, rej2 := s.Snapshot()
	if len(rej2) != 1 || rej2[0].Reason != "isolation_rejected" || rej2[0].Error != rej[0].Error {
		t.Fatalf("expected cached isolation_rejected preserved across scans, got %+v", rej2)
	}
}
