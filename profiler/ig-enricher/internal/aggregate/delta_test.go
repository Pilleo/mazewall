package aggregate

import (
	"testing"

	"io.mazewall/ig-enricher/internal/allowlist"
	"io.mazewall/ig-enricher/internal/discovery"
	"io.mazewall/ig-enricher/internal/schema"
)

func testTarget() discovery.ActiveTarget {
	return discovery.ActiveTarget{
		Target: allowlist.AdmittedTarget{
			PID:        1234,
			CgroupID:   42,
			Label:      allowlist.Temurin25Label,
			JVMBuildID: allowlist.Temurin25BuildID,
			JVMSHA256:  allowlist.Temurin25JVMSHA256,
		},
		Meta: discovery.LocalContainerMeta{
			CgroupID:    42,
			CgroupPath:  "/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope",
			ContainerID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Runtime:     "docker",
		},
	}
}

func TestAggregatorDedupsAndNormalizes(t *testing.T) {
	agg := NewAggregator(Options{Node: "node-a", WindowStartNS: 100})
	tgt := testTarget()
	ev1 := schema.ObservedEvent{
		CaptureBootNS: 110,
		TGID:          1234,
		SyscallNR:     schema.SysNrOpenat,
		EventKind:     schema.EventOpenat,
		OpenFlags:     0x80000, // O_RDONLY | O_CLOEXEC
		Path:          "/tmp/12345678/data.txt",
		Status:        "resolved",
		Frames: []schema.StackFrame{
			{FrameType: "hotspot", FunctionName: "void App.read()"},
		},
	}
	ev2 := ev1
	ev2.CaptureBootNS = 150
	ev2.Path = "/tmp/98765432/data.txt"

	agg.Record(tgt, ev1)
	agg.Record(tgt, ev2)

	doc := agg.Flush(200)
	if doc.Node != "node-a" || doc.Seq != 1 || !doc.CoverageComplete {
		t.Fatalf("unexpected doc header: %+v", doc)
	}
	if len(doc.Containers) != 1 {
		t.Fatalf("expected 1 container, got %d", len(doc.Containers))
	}
	cd := doc.Containers[0]
	if cd.QualityCounts.Resolved != 2 {
		t.Fatalf("expected 2 resolved, got %d", cd.QualityCounts.Resolved)
	}
	if len(cd.Observations) != 1 {
		t.Fatalf("expected deduped 1 observation, got %d", len(cd.Observations))
	}
	obs := cd.Observations[0]
	if obs.Count != 2 || obs.Path != "/tmp/<num>/data.txt" {
		t.Fatalf("unexpected obs: %+v", obs)
	}
	if obs.FirstSeenNS != 110 || obs.LastSeenNS != 150 {
		t.Fatalf("unexpected timestamps: %d..%d", obs.FirstSeenNS, obs.LastSeenNS)
	}
}

func TestAggregatorQuotaMarksIncomplete(t *testing.T) {
	agg := NewAggregator(Options{Node: "node-a", MaxOpen: 1, WindowStartNS: 100})
	tgt := testTarget()
	for _, p := range []string{"/var/a", "/var/b"} {
		agg.Record(tgt, schema.ObservedEvent{
			CaptureBootNS: 120,
			TGID:          1234,
			SyscallNR:     schema.SysNrOpenat,
			EventKind:     schema.EventOpenat,
			Path:          p,
			Status:        "resolved",
			Frames:        []schema.StackFrame{{FrameType: "hotspot", FunctionName: "App.main"}},
		})
	}
	doc := agg.Flush(200)
	if doc.CoverageComplete {
		t.Fatal("expected CoverageComplete=false when quota truncated")
	}
	if len(doc.Containers[0].Observations) != 1 || doc.Containers[0].QualityCounts.Dropped != 1 {
		t.Fatalf("unexpected quota state: %+v", doc.Containers[0])
	}
}

func TestDecodeOpenFlags(t *testing.T) {
	got := DecodeOpenFlags(0x80241) // O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC
	want := []string{"O_CLOEXEC", "O_CREAT", "O_TRUNC", "O_WRONLY"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
