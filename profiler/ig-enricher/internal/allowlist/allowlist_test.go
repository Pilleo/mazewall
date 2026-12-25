package allowlist

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigValidatesCleanly(t *testing.T) {
	al, err := LoadFile("")
	if err != nil {
		t.Fatalf("LoadFile default failed: %v", err)
	}
	if _, ok := al.Match(Temurin25BuildID, Temurin25JVMSHA256); !ok {
		t.Fatal("default Temurin 25 identity did not match")
	}
	if _, ok := al.Match(strings.Repeat("0", 40), Temurin25JVMSHA256); ok {
		t.Fatal("wrong build_id matched")
	}
}

func TestLoadFileRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"wrong_schema", `{"schema_version":2,"entries":[{"label":"a","jvm_build_id":"` + Temurin25BuildID + `","jvm_sha256":"` + Temurin25JVMSHA256 + `"}]}`},
		{"unknown_field", `{"schema_version":1,"extra":true,"entries":[{"label":"a","jvm_build_id":"` + Temurin25BuildID + `","jvm_sha256":"` + Temurin25JVMSHA256 + `"}]}`},
		{"empty_entries", `{"schema_version":1,"entries":[]}`},
		{"bad_build_id", `{"schema_version":1,"entries":[{"label":"a","jvm_build_id":"xyz","jvm_sha256":"` + Temurin25JVMSHA256 + `"}]}`},
		{"bad_sha256", `{"schema_version":1,"entries":[{"label":"a","jvm_build_id":"` + Temurin25BuildID + `","jvm_sha256":"1234"}]}`},
		{"trailing_tokens", `{"schema_version":1,"entries":[{"label":"a","jvm_build_id":"` + Temurin25BuildID + `","jvm_sha256":"` + Temurin25JVMSHA256 + `"}]}{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "allowlist.json")
			if err := os.WriteFile(p, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadFile(p); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestFindLibJVMRange(t *testing.T) {
	mapsNonJVM := "7f1000000000-7f1000010000 r-xp 00000000 08:01 123 /usr/lib/libc.so.6\n"
	if _, err := FindLibJVMRange(mapsNonJVM); !errors.Is(err, ErrNotJVM) {
		t.Fatalf("expected ErrNotJVM, got %v", err)
	}

	mapsDeleted := "7f2000000000-7f2001000000 r--p 00000000 08:01 456 /opt/java/lib/server/libjvm.so (deleted)\n"
	if _, err := FindLibJVMRange(mapsDeleted); !errors.Is(err, ErrUnpinnedJVM) {
		t.Fatalf("expected ErrUnpinnedJVM for deleted mapping, got %v", err)
	}

	mapsDuplicate := "" +
		"7f2000000000-7f2001000000 r--p 00000000 08:01 456 /opt/java/lib/server/libjvm.so\n" +
		"7f3000000000-7f3001000000 r--p 00000000 08:01 457 /opt/other/lib/server/libjvm.so\n"
	if _, err := FindLibJVMRange(mapsDuplicate); !errors.Is(err, ErrUnpinnedJVM) {
		t.Fatalf("expected ErrUnpinnedJVM for duplicate offset-0 libjvm.so, got %v", err)
	}

	mapsValid := "" +
		"7f2000000000-7f2000100000 r--p 00000000 00:40 99 /opt/java/openjdk/lib/server/libjvm.so\n" +
		"7f2000100000-7f2000f00000 r-xp 00100000 00:40 99 /opt/java/openjdk/lib/server/libjvm.so\n"
	rng, err := FindLibJVMRange(mapsValid)
	if err != nil || rng != "7f2000000000-7f2000100000" {
		t.Fatalf("unexpected range/err: %q, %v", rng, err)
	}
}

func TestParseStartTicksWithParensInComm(t *testing.T) {
	stat := "4210 (java (worker 1)) S 1 4210 4210 0 -1 4194560 123 0 0 0 10 5 0 0 20 0 18 0 987654 1000 500"
	ticks, err := ParseStartTicks(stat)
	if err != nil || ticks != 987654 {
		t.Fatalf("expected 987654, got %d (err=%v)", ticks, err)
	}
}

func buildSyntheticELF64WithBuildID(t *testing.T, buildID []byte, machine elf.Machine) []byte {
	t.Helper()
	// Minimal ELF64 LE: Ehdr (64B) + Phdr (56B) + PT_NOTE payload + Shdr table (null + .note.gnu.build-id + .shstrtab)
	note := make([]byte, 12+4+len(buildID))
	binary.LittleEndian.PutUint32(note[0:4], 4)
	binary.LittleEndian.PutUint32(note[4:8], uint32(len(buildID)))
	binary.LittleEndian.PutUint32(note[8:12], gnuBuildIDNoteType)
	copy(note[12:16], "GNU\x00")
	copy(note[16:], buildID)

	shstrtab := []byte("\x00.note.gnu.build-id\x00.shstrtab\x00")
	noteOff := uint64(64 + 56)
	shstrOff := noteOff + uint64(len(note))
	shoff := (shstrOff + uint64(len(shstrtab)) + 7) &^ 7
	total := int(shoff) + 3*64
	buf := make([]byte, total)

	// ELF Header
	copy(buf[0:4], "\x7fELF")
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[32:40], 64)    // phoff
	binary.LittleEndian.PutUint64(buf[40:48], shoff) // shoff
	binary.LittleEndian.PutUint16(buf[52:54], 64)    // ehsize
	binary.LittleEndian.PutUint16(buf[54:56], 56)    // phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 1)     // phnum
	binary.LittleEndian.PutUint16(buf[58:60], 64)    // shentsize
	binary.LittleEndian.PutUint16(buf[60:62], 3)     // shnum
	binary.LittleEndian.PutUint16(buf[62:64], 2)     // shstrndx

	// PT_NOTE
	ph := buf[64:120]
	binary.LittleEndian.PutUint32(ph[0:4], uint32(elf.PT_NOTE))
	binary.LittleEndian.PutUint32(ph[4:8], uint32(elf.PF_R))
	binary.LittleEndian.PutUint64(ph[8:16], noteOff)
	binary.LittleEndian.PutUint64(ph[32:40], uint64(len(note)))
	binary.LittleEndian.PutUint64(ph[40:48], uint64(len(note)))
	binary.LittleEndian.PutUint64(ph[48:56], 4)

	copy(buf[noteOff:], note)
	copy(buf[shstrOff:], shstrtab)

	// Section 1: .note.gnu.build-id
	sh1 := buf[shoff+64 : shoff+128]
	binary.LittleEndian.PutUint32(sh1[0:4], 1)
	binary.LittleEndian.PutUint32(sh1[4:8], uint32(elf.SHT_NOTE))
	binary.LittleEndian.PutUint64(sh1[24:32], noteOff)
	binary.LittleEndian.PutUint64(sh1[32:40], uint64(len(note)))
	binary.LittleEndian.PutUint64(sh1[48:56], 4)

	// Section 2: .shstrtab
	sh2 := buf[shoff+128 : shoff+192]
	binary.LittleEndian.PutUint32(sh2[0:4], uint32(bytes.Index(shstrtab, []byte(".shstrtab"))))
	binary.LittleEndian.PutUint32(sh2[4:8], uint32(elf.SHT_STRTAB))
	binary.LittleEndian.PutUint64(sh2[24:32], shstrOff)
	binary.LittleEndian.PutUint64(sh2[32:40], uint64(len(shstrtab)))
	binary.LittleEndian.PutUint64(sh2[48:56], 1)

	return buf
}

func TestInspectMappedELF(t *testing.T) {
	bidBytes, _ := hex.DecodeString(Temurin25BuildID)
	raw := buildSyntheticELF64WithBuildID(t, bidBytes, elf.EM_X86_64)
	p := filepath.Join(t.TempDir(), "libjvm.so")
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	gotID, gotSum, err := InspectMappedELF(f)
	if err != nil {
		t.Fatalf("InspectMappedELF failed: %v", err)
	}
	wantSumBytes := sha256.Sum256(raw)
	wantSum := hex.EncodeToString(wantSumBytes[:])
	if gotID != Temurin25BuildID || gotSum != wantSum {
		t.Fatalf("mismatch buildID=%s sum=%s", gotID, gotSum)
	}

	armRaw := buildSyntheticELF64WithBuildID(t, bidBytes, elf.EM_AARCH64)
	armPath := filepath.Join(t.TempDir(), "libjvm-arm.so")
	if err := os.WriteFile(armPath, armRaw, 0600); err != nil {
		t.Fatal(err)
	}
	af, err := os.Open(armPath)
	if err != nil {
		t.Fatal(err)
	}
	defer af.Close()
	if _, _, err := InspectMappedELF(af); err == nil {
		t.Fatal("expected non-x86_64 ELF to fail inspection")
	}
}

func TestResolveInspectAndMergeConfigHelpers(t *testing.T) {
	bidBytes, _ := hex.DecodeString("0123456789abcdef0123456789abcdef01234567")
	raw := buildSyntheticELF64WithBuildID(t, bidBytes, elf.EM_X86_64)
	wantSumBytes := sha256.Sum256(raw)
	wantSum := hex.EncodeToString(wantSumBytes[:])
	wantID := "0123456789abcdef0123456789abcdef01234567"

	javaHome := filepath.Join(t.TempDir(), "jdk-25")
	libDir := filepath.Join(javaHome, "lib", "server")
	if err := os.MkdirAll(libDir, 0755); err != nil {
		t.Fatal(err)
	}
	libPath := filepath.Join(libDir, "libjvm.so")
	if err := os.WriteFile(libPath, raw, 0644); err != nil {
		t.Fatal(err)
	}
	releaseBody := "IMPLEMENTOR=\"Eclipse Adoptium\"\nIMPLEMENTOR_VERSION=\"Temurin-25.0.5+10-LTS\"\nJAVA_VERSION=\"25.0.5\"\n"
	if err := os.WriteFile(filepath.Join(javaHome, "release"), []byte(releaseBody), 0644); err != nil {
		t.Fatal(err)
	}

	resolved, gotID, gotSum, err := InspectPath(javaHome)
	if err != nil {
		t.Fatalf("InspectPath(javaHome) failed: %v", err)
	}
	if resolved != libPath || gotID != wantID || gotSum != wantSum {
		t.Fatalf("InspectPath mismatch: resolved=%q id=%q sum=%q", resolved, gotID, gotSum)
	}

	label, ok := InferLabelFromJavaHome(javaHome)
	if !ok || label != "temurin-25.0.5+10-lts-linux-amd64" {
		t.Fatalf("InferLabelFromJavaHome = (%q, %v)", label, ok)
	}

	// Non-ELF file must fail InspectPath
	badFile := filepath.Join(t.TempDir(), "not-elf.so")
	if err := os.WriteFile(badFile, []byte("plain-text"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InspectPath(badFile); err == nil {
		t.Fatal("expected non-ELF file to fail InspectPath")
	}

	// Synthetic /proc/<pid> inspection
	procRoot := filepath.Join(t.TempDir(), "proc")
	pidDir := filepath.Join(procRoot, "4242")
	mapFilesDir := filepath.Join(pidDir, "map_files")
	if err := os.MkdirAll(mapFilesDir, 0755); err != nil {
		t.Fatal(err)
	}
	mapsLine := "7f2000000000-7f2000100000 r--p 00000000 00:40 99 /opt/java/lib/server/libjvm.so\n"
	if err := os.WriteFile(filepath.Join(pidDir, "maps"), []byte(mapsLine), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mapFilesDir, "7f2000000000-7f2000100000"), raw, 0644); err != nil {
		t.Fatal(err)
	}
	pidID, pidSum, err := InspectPID(4242, procRoot)
	if err != nil {
		t.Fatalf("InspectPID failed: %v", err)
	}
	if pidID != wantID || pidSum != wantSum {
		t.Fatalf("InspectPID mismatch: id=%q sum=%q", pidID, pidSum)
	}

	// MergeConfig idempotency, conflict rejection, and MarshalConfig -> LoadFile round-trip
	newEntry := Entry{Label: label, JVMBuildID: wantID, JVMSHA256: wantSum}
	merged, err := MergeConfig(DefaultConfig(), newEntry, newEntry)
	if err != nil {
		t.Fatalf("MergeConfig failed: %v", err)
	}
	if len(merged.Entries) != 2 {
		t.Fatalf("expected 2 entries after idempotent merge, got %d", len(merged.Entries))
	}
	if _, err := MergeConfig(merged, Entry{Label: "conflicting-label", JVMBuildID: wantID, JVMSHA256: wantSum}); err == nil {
		t.Fatal("expected duplicate build_id+sha256 under different label to fail")
	}
	if _, err := MergeConfig(merged, Entry{Label: label, JVMBuildID: Temurin25BuildID, JVMSHA256: wantSum}); err == nil {
		t.Fatal("expected conflicting identity under same label to fail")
	}

	outBytes, err := MarshalConfig(merged)
	if err != nil {
		t.Fatalf("MarshalConfig failed: %v", err)
	}
	outFile := filepath.Join(t.TempDir(), "allowlist.json")
	if err := os.WriteFile(outFile, outBytes, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFile(outFile)
	if err != nil {
		t.Fatalf("LoadFile round-trip failed: %v", err)
	}
	if _, ok := loaded.Match(wantID, wantSum); !ok {
		t.Fatal("loaded allowlist missing new entry")
	}
	if _, ok := loaded.Match(Temurin25BuildID, Temurin25JVMSHA256); !ok {
		t.Fatal("loaded allowlist missing default entry")
	}
}
