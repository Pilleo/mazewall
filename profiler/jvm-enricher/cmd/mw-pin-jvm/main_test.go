package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"io.mazewall/jvm-enricher/internal/allowlist"
)

func buildTestELF(t *testing.T, buildID []byte, machine elf.Machine) []byte {
	t.Helper()
	note := make([]byte, 12+4+len(buildID))
	binary.LittleEndian.PutUint32(note[0:4], 4)
	binary.LittleEndian.PutUint32(note[4:8], uint32(len(buildID)))
	binary.LittleEndian.PutUint32(note[8:12], 3) // NT_GNU_BUILD_ID
	copy(note[12:16], "GNU\x00")
	copy(note[16:], buildID)

	shstrtab := []byte("\x00.note.gnu.build-id\x00.shstrtab\x00")
	noteOff := uint64(64 + 56)
	shstrOff := noteOff + uint64(len(note))
	shoff := (shstrOff + uint64(len(shstrtab)) + 7) &^ 7
	total := int(shoff) + 3*64
	buf := make([]byte, total)

	copy(buf[0:4], "\x7fELF")
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[32:40], 64)
	binary.LittleEndian.PutUint64(buf[40:48], shoff)
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	binary.LittleEndian.PutUint16(buf[54:56], 56)
	binary.LittleEndian.PutUint16(buf[56:58], 1)
	binary.LittleEndian.PutUint16(buf[58:60], 64)
	binary.LittleEndian.PutUint16(buf[60:62], 3)
	binary.LittleEndian.PutUint16(buf[62:64], 2)

	ph := buf[64:120]
	binary.LittleEndian.PutUint32(ph[0:4], uint32(elf.PT_NOTE))
	binary.LittleEndian.PutUint32(ph[4:8], uint32(elf.PF_R))
	binary.LittleEndian.PutUint64(ph[8:16], noteOff)
	binary.LittleEndian.PutUint64(ph[32:40], uint64(len(note)))
	binary.LittleEndian.PutUint64(ph[40:48], uint64(len(note)))
	binary.LittleEndian.PutUint64(ph[48:56], 4)

	copy(buf[noteOff:], note)
	copy(buf[shstrOff:], shstrtab)

	sh1 := buf[shoff+64 : shoff+128]
	binary.LittleEndian.PutUint32(sh1[0:4], 1)
	binary.LittleEndian.PutUint32(sh1[4:8], uint32(elf.SHT_NOTE))
	binary.LittleEndian.PutUint64(sh1[24:32], noteOff)
	binary.LittleEndian.PutUint64(sh1[32:40], uint64(len(note)))
	binary.LittleEndian.PutUint64(sh1[48:56], 4)

	sh2 := buf[shoff+128 : shoff+192]
	binary.LittleEndian.PutUint32(sh2[0:4], uint32(bytes.Index(shstrtab, []byte(".shstrtab"))))
	binary.LittleEndian.PutUint32(sh2[4:8], uint32(elf.SHT_STRTAB))
	binary.LittleEndian.PutUint64(sh2[24:32], shstrOff)
	binary.LittleEndian.PutUint64(sh2[32:40], uint64(len(shstrtab)))
	binary.LittleEndian.PutUint64(sh2[48:56], 1)

	return buf
}

func TestGenerateAndVerifyWorkflows(t *testing.T) {
	bid1, _ := hex.DecodeString("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	raw1 := buildTestELF(t, bid1, elf.EM_X86_64)
	bid2, _ := hex.DecodeString("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	raw2 := buildTestELF(t, bid2, elf.EM_X86_64)

	tmpDir := t.TempDir()
	javaHome := filepath.Join(tmpDir, "temurin-25")
	if err := os.MkdirAll(filepath.Join(javaHome, "lib", "server"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(javaHome, "lib", "server", "libjvm.so"), raw1, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(javaHome, "release"), []byte("IMPLEMENTOR=\"Eclipse Adoptium\"\nIMPLEMENTOR_VERSION=\"Temurin-25.0.5+10-LTS\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	alPath := filepath.Join(tmpDir, "out", "allowlist.json")
	var out bytes.Buffer
	if err := run([]string{"generate", "--include-default", "--path", javaHome, "--output", alPath}, &out); err != nil {
		t.Fatalf("generate failed: %v", err)
	}
	if _, err := os.Stat(alPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("leftover temp file after atomic write")
	}

	al, err := allowlist.LoadFile(alPath)
	if err != nil {
		t.Fatalf("LoadFile generated allowlist failed: %v", err)
	}
	if len(al.Entries()) != 2 {
		t.Fatalf("expected 2 entries (default + javaHome), got %d", len(al.Entries()))
	}

	out.Reset()
	if err := run([]string{"verify", "--allowlist", alPath, "--path", javaHome}, &out); err != nil {
		t.Fatalf("verify matching javaHome failed: %v", err)
	}
	if !strings.Contains(out.String(), "matched label=temurin-25.0.5+10-lts-linux-amd64") {
		t.Fatalf("unexpected verify output: %s", out.String())
	}

	// Verify schema-only verify works too
	out.Reset()
	if err := run([]string{"verify", "--allowlist", alPath}, &out); err != nil {
		t.Fatalf("verify allowlist-only failed: %v", err)
	}
	if !strings.Contains(out.String(), "allowlist valid: 2 entries") {
		t.Fatalf("unexpected allowlist-only output: %s", out.String())
	}

	// Extend base with raw2 via --pid using synthetic proc root
	procRoot := filepath.Join(tmpDir, "proc")
	mapFiles := filepath.Join(procRoot, "777", "map_files")
	if err := os.MkdirAll(mapFiles, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "777", "maps"), []byte("7f10-7f20 r--p 00000000 00:10 1 /opt/jvm2/lib/server/libjvm.so\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mapFiles, "7f10-7f20"), raw2, 0644); err != nil {
		t.Fatal(err)
	}

	var stdoutCfg bytes.Buffer
	if err := run([]string{"generate", "--base", alPath, "--pid", "777", "--proc-root", procRoot, "--label", "custom-jdk-25.0.6"}, &stdoutCfg); err != nil {
		t.Fatalf("generate --base --pid stdout failed: %v", err)
	}
	mergedPath := filepath.Join(tmpDir, "merged.json")
	if err := os.WriteFile(mergedPath, stdoutCfg.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if err := run([]string{"verify", "--allowlist", mergedPath, "--pid", "777", "--proc-root", procRoot}, &out); err != nil {
		t.Fatalf("verify --pid failed: %v", err)
	}
	if !strings.Contains(out.String(), "matched label=custom-jdk-25.0.6") {
		t.Fatalf("unexpected pid verify output: %s", out.String())
	}

	// Mismatched binary must fail with diagnostic containing build_id and sha256
	err = run([]string{"verify", "--allowlist", alPath, "--pid", "777", "--proc-root", procRoot}, &out)
	sum2 := sha256.Sum256(raw2)
	if err == nil || !strings.Contains(err.Error(), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") || !strings.Contains(err.Error(), hex.EncodeToString(sum2[:])) {
		t.Fatalf("expected unpinned error with build_id and sha256, got: %v", err)
	}
}

func TestInvalidCLIInvocationsFailClosed(t *testing.T) {
	libPath := filepath.Join(t.TempDir(), "libjvm.so")
	bid, _ := hex.DecodeString("cccccccccccccccccccccccccccccccccccccccc")
	if err := os.WriteFile(libPath, buildTestELF(t, bid, elf.EM_X86_64), 0644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{"no_subcommand", nil},
		{"bad_subcommand", []string{"unknown"}},
		{"generate_no_inputs", []string{"generate"}},
		{"generate_both_path_and_pid", []string{"generate", "--path", libPath, "--pid", "12", "--label", "x"}},
		{"generate_raw_lib_without_label", []string{"generate", "--path", libPath}},
		{"generate_pid_without_label", []string{"generate", "--pid", "12"}},
		{"verify_both_path_and_pid", []string{"verify", "--path", libPath, "--pid", "12"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := run(tc.args, &out); err == nil {
				t.Fatalf("expected error for %v, got nil", tc.args)
			}
		})
	}
}
