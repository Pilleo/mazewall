package tooling

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"fmt"
	"os"
	"strings"

	"io.mazewall/experiments/hotspot-agentless/internal/bridge/wire"
)

const (
	collectorModulePath = "io.mazewall/experiments/hotspot-agentless"
	collectorBuildPath  = collectorModulePath + "/cmd/mw-hotspot-collector"
	gadgetModulePath    = "github.com/inspektor-gadget/inspektor-gadget"
	profilerModulePath  = "go.opentelemetry.io/ebpf-profiler"
	retiredBridgeModule = "github.com/Pilleo/mazewall/hotspot-bridge"
)

type footprintReport struct {
	BaselineBytes   int64  `json:"baseline_bytes"`
	CandidateBytes  int64  `json:"candidate_bytes"`
	CandidateSHA256 string `json:"candidate_sha256"`
	BuildInfo       string `json:"build_info"`
}

func verifyCollectorBinaryIdentity(candidate, identity string) (*buildinfo.BuildInfo, []byte, error) {
	if !shaPattern.MatchString(identity) {
		return nil, nil, fmt.Errorf("invalid verified preparation identity")
	}
	binary, err := elf.Open(candidate)
	if err != nil {
		return nil, nil, err
	}
	defer binary.Close()
	if binary.Class != elf.ELFCLASS64 || binary.Machine != elf.EM_X86_64 {
		return nil, nil, fmt.Errorf("unexpected collector ELF architecture: %s/%s", binary.Class, binary.Machine)
	}
	for _, segment := range binary.Progs {
		if segment.Type == elf.PT_INTERP {
			return nil, nil, fmt.Errorf("collector is no longer static")
		}
	}
	info, err := buildinfo.ReadFile(candidate)
	if err != nil {
		return nil, nil, err
	}
	if info.Path != collectorBuildPath {
		return nil, nil, fmt.Errorf("unexpected collector build path: %s", info.Path)
	}
	if info.Main.Path != collectorModulePath || info.Main.Replace != nil {
		return nil, nil, fmt.Errorf("unexpected collector main module: %s", info.Main.Path)
	}
	settings := map[string]string{}
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	for key, expected := range map[string]string{
		"CGO_ENABLED": "0",
		"GOARCH":      "amd64",
		"GOOS":        "linux",
		"-trimpath":   "true",
		"-buildmode":  "exe",
	} {
		if settings[key] != expected {
			return nil, nil, fmt.Errorf("missing release provenance: %s=%s", key, expected)
		}
	}
	if _, hasOverlay := settings["-overlay"]; hasOverlay {
		return nil, nil, fmt.Errorf("unexpected build overlay in collector provenance")
	}
	data, err := os.ReadFile(candidate)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Contains(data, []byte(identity)) {
		return nil, nil, fmt.Errorf("missing linked preparation identity")
	}
	return info, data, nil
}

func verifyCollectorAsset(candidate string, profile wire.Profile, expectedGadgetRev, expectedProfilerRev, expectedPatch string) (*buildinfo.BuildInfo, []byte, error) {
	if profile != wire.Strict25 && profile != wire.Observed25 {
		return nil, nil, fmt.Errorf("unsupported bundle profile: %s", profile)
	}
	if expectedGadgetRev == "" || expectedProfilerRev == "" {
		return nil, nil, fmt.Errorf("expected upstream revisions required")
	}
	info, data, err := verifyCollectorBinaryIdentity(candidate, expectedPatch)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Contains(data, []byte(expectedGadgetRev)) {
		return nil, nil, fmt.Errorf("collector missing expected gadget revision")
	}
	if !bytes.Contains(data, []byte(expectedProfilerRev)) {
		return nil, nil, fmt.Errorf("collector missing expected profiler revision")
	}
	if !bytes.Contains(data, []byte(profile)) {
		return nil, nil, fmt.Errorf("collector missing expected runtime profile: %s", profile)
	}
	seenGadget := false
	seenProfiler := false
	for _, dep := range info.Deps {
		if dep == nil || dep.Path == "" {
			return nil, nil, fmt.Errorf("collector has incomplete module dependency entry")
		}
		if dep.Path == retiredBridgeModule {
			return nil, nil, fmt.Errorf("collector still links the retired external bridge module")
		}
		switch dep.Path {
		case gadgetModulePath:
			expectedPath := "./build/deps/gadget-" + expectedPatch
			if dep.Replace == nil || dep.Replace.Replace != nil || dep.Replace.Path != expectedPath || dep.Replace.Version != "(devel)" || dep.Replace.Sum != "" {
				return nil, nil, fmt.Errorf("collector gadget replacement mismatch")
			}
			seenGadget = true
		case profilerModulePath:
			expectedPath := "./build/deps/profiler-" + expectedPatch
			if dep.Replace == nil || dep.Replace.Replace != nil || dep.Replace.Path != expectedPath || dep.Replace.Version != "(devel)" || dep.Replace.Sum != "" {
				return nil, nil, fmt.Errorf("collector profiler replacement mismatch")
			}
			seenProfiler = true
		default:
			if dep.Replace != nil && dep.Replace.Sum == "" && (dep.Replace.Version == "" || dep.Replace.Version == "(devel)") {
				return nil, nil, fmt.Errorf("unverified local module replacement: %s => %s", dep.Path, dep.Replace.Path)
			}
		}
	}
	if !seenGadget {
		return nil, nil, fmt.Errorf("collector missing prepared dependency: %s", gadgetModulePath)
	}
	if !seenProfiler {
		return nil, nil, fmt.Errorf("collector missing prepared dependency: %s", profilerModulePath)
	}
	return info, data, nil
}

func verifyReleaseFootprint(baseline, candidate, identity string) (footprintReport, error) {
	var report footprintReport
	if !shaPattern.MatchString(identity) {
		return report, fmt.Errorf("invalid verified preparation identity")
	}
	base, err := os.Stat(baseline)
	if err != nil {
		return report, err
	}
	selected, err := os.Stat(candidate)
	if err != nil {
		return report, err
	}
	if selected.Size() >= base.Size() {
		return report, fmt.Errorf("candidate has no collector byte reduction")
	}
	binary, err := elf.Open(candidate)
	if err != nil {
		return report, err
	}
	for _, section := range binary.Sections {
		if section.Name == ".symtab" || strings.HasPrefix(section.Name, ".debug_") || strings.HasPrefix(section.Name, ".zdebug_") {
			_ = binary.Close()
			return report, fmt.Errorf("release retains debug/symbol section: %s", section.Name)
		}
	}
	_ = binary.Close()
	info, _, err := verifyCollectorBinaryIdentity(candidate, identity)
	if err != nil {
		return report, err
	}
	hash, err := fileHash(candidate)
	if err != nil {
		return report, err
	}
	return footprintReport{BaselineBytes: base.Size(), CandidateBytes: selected.Size(), CandidateSHA256: hash, BuildInfo: info.String()}, nil
}
