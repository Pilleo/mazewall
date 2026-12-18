package main

import (
	"slices"
	"strings"
	"testing"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/discovery"
	"io.mazewall/jvm-enricher/internal/otelwire"
	"io.mazewall/jvm-enricher/internal/preflight"
)

func TestParsePIDCSVAndFlagValidation(t *testing.T) {
	pids, err := parsePIDCSV(" 101, 202 , 101, ,303 ")
	if err != nil {
		t.Fatalf("parsePIDCSV failed: %v", err)
	}
	if !slices.Equal(pids, []uint32{101, 202, 303}) {
		t.Fatalf("unexpected parsed PIDs: %v", pids)
	}

	for _, bad := range []string{"", " , ", "0", "-5", "abc", "12,0"} {
		if _, err := parsePIDCSV(bad); err == nil {
			t.Fatalf("expected parsePIDCSV(%q) to fail", bad)
		}
	}

	if err := run(nil); err == nil || !strings.Contains(err.Error(), "--pid or --discover") {
		t.Fatalf("expected missing --pid/--discover error, got: %v", err)
	}
	if err := run([]string{"--discover", "--output-dir", t.TempDir(), "--flush-interval", "0s"}); err == nil || !strings.Contains(err.Error(), "--flush-interval") {
		t.Fatalf("expected non-positive --flush-interval error, got: %v", err)
	}
	if err := run([]string{"--discover", "--cooldown-ms", "-1"}); err == nil || !strings.Contains(err.Error(), "cooldown-ms") {
		t.Fatalf("expected negative --cooldown-ms error, got: %v", err)
	}
}

func TestLegacyCollectorSeparatesExecveAndExecveat(t *testing.T) {
	c := newLegacyCollector()
	frames := []otelwire.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Runner.exec"}}

	baseEv := func(nr uint32) otelwire.EnrichedEvent {
		return otelwire.EnrichedEvent{
			Status:           otelwire.StatusResolved,
			CanonicalStackID: "stack-1",
			Frames:           frames,
			Event: otelwire.Event{
				TGID:          42,
				CgroupID:      99,
				SyscallNR:     nr,
				Kind:          otelwire.EventExec,
				Path:          "/bin/echo",
				CaptureBootNS: 1000,
			},
		}
	}

	c.record(baseEv(59))  // execve
	c.record(baseEv(322)) // execveat
	c.record(otelwire.EnrichedEvent{Status: otelwire.StatusColdUnready})

	obs, qual := c.snapshot()
	if qual.Resolved != 2 || qual.ColdUnready != 1 {
		t.Fatalf("unexpected quality counts: %+v", qual)
	}
	if len(obs) != 2 {
		t.Fatalf("expected distinct observations for execve and execveat, got %d: %+v", len(obs), obs)
	}
	seen := map[string]bool{}
	for _, o := range obs {
		seen[o.Syscall] = true
	}
	if !seen["execve"] || !seen["execveat"] {
		t.Fatalf("expected both execve and execveat syscalls, got %+v", seen)
	}
}

func TestCollectSchemaRejections(t *testing.T) {
	explicit := []rejectionRecord{{PID: 10, Reason: "unpinned_jvm", Error: "mismatch"}}
	sc := discovery.NewScanner(&allowlist.Allowlist{}, preflight.HostInfo{SelfPID: 1}, nil, nil)
	got := collectSchemaRejections(explicit, sc)
	if len(got) != 1 || got[0].PID != 10 || got[0].Reason != "unpinned_jvm" {
		t.Fatalf("unexpected schema rejections: %+v", got)
	}
}
