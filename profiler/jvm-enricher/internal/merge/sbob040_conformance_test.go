package merge

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/k8sstormcenter/sbob-go/match"
	"github.com/k8sstormcenter/sbob-go/profile"
	"go.yaml.in/yaml/v3"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/schema"
)

var updateGolden = flag.Bool("update-golden", false, "update golden SBOB 0.4.0 YAML fixtures in testdata/")

func TestBuildSBOB040ConformanceAndGoldenFixtures(t *testing.T) {
	workloads := conformanceTestWorkloads()

	for _, tc := range []struct {
		subject    string
		goldenFile string
	}{
		{subject: "container", goldenFile: "golden-runtime-profile-container.sbob040.yaml"},
		{subject: "host", goldenFile: "golden-runtime-profile-host.sbob040.yaml"},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			yamlBytes, err := BuildSBOB040("orders", tc.subject, workloads)
			if err != nil {
				t.Fatalf("BuildSBOB040(%q) failed: %v", tc.subject, err)
			}

			goldenPath := filepath.Join("testdata", tc.goldenFile)
			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(goldenPath), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(goldenPath, yamlBytes, 0644); err != nil {
					t.Fatal(err)
				}
			}
			wantGolden, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("read golden %s: %v (run with -update-golden to regenerate)", goldenPath, err)
			}
			if !bytes.Equal(yamlBytes, wantGolden) {
				t.Fatalf("SBOB YAML drifted from %s:\n--- got ---\n%s\n--- want ---\n%s", goldenPath, string(yamlBytes), string(wantGolden))
			}

			rp := decodeSBOBViaJSON(t, yamlBytes)
			if errs := profile.Validate(&rp); len(errs) > 0 {
				t.Fatalf("sbob-go profile.Validate failed: %v", errs)
			}
			assertZeroExtraFields(t, &rp)

			if string(rp.Subject) != tc.subject {
				t.Fatalf("rp.Subject = %q, want %q", rp.Subject, tc.subject)
			}
			if rp.Metadata.Labels["sbob/subject-type"] != tc.subject {
				t.Fatalf("sbob/subject-type label = %q, want %q", rp.Metadata.Labels["sbob/subject-type"], tc.subject)
			}
			if _, hasManagedBy := rp.Metadata.Annotations["sbob/managed-by"]; hasManagedBy {
				t.Fatal("learned SBOB must NEVER carry sbob/managed-by")
			}
			if rp.Metadata.Annotations["sbob/spec-version"] != "0.4.0" ||
				rp.Metadata.Annotations["sbob/status"] != "incomplete" ||
				rp.Metadata.Annotations["sbob/completion"] != "partial" {
				t.Fatalf("unexpected annotations: %+v", rp.Metadata.Annotations)
			}

			if err := verifySyscallsAndPlaceholders(rp); err != nil {
				t.Fatal(err)
			}
			assertSBOBPatternsCompileAndMatch(t, &rp)
		})
	}

	for _, bad := range []string{"pod", "bogus", "CONTAINER"} {
		if _, err := BuildSBOB040("orders", bad, workloads); err == nil {
			t.Fatalf("expected invalid subject %q to fail", bad)
		}
	}
}

func TestSBOBExecArgsMultiRunTokenFallback(t *testing.T) {
	got := sbobExecArgs([]string{"/bin/tool", "/tmp/⋯⋯/a/⋯⋯"}, false)
	want := []string{sbobExecRunToken}
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("sbobExecArgs embedded double run-token = %v, want %v", got, want)
	}
}

func TestBuildSBOB040TruncatedArgvConformance(t *testing.T) {
	frame := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.Runner.exec"}}
	longArg := strings.Repeat("x", 127)
	workloads := []WorkloadEnrichment{{
		PartitionKey: "p-trunc",
		JVMLabel:     allowlist.Temurin25Label,
		JVMBuildID:   allowlist.Temurin25BuildID,
		JVMSHA256:    allowlist.Temurin25JVMSHA256,
		UnmatchedObservations: []schema.DeltaObservation{
			{
				Class:             "exec",
				Syscall:           "execve",
				BehaviorKey:       "exec:/usr/bin/env:argv=many",
				Path:              "/usr/bin/env",
				ExecArgs:          []string{"env", "A=1", "B=2", "C=3", "D=4", "E=5", "F=6", "G=7"},
				ExecArgsTruncated: true,
				CanonicalStackID:  "s-many",
				NormalizedStackID: "ns-many",
				Frames:            frame,
				Count:             1,
			},
			{
				Class:             "exec",
				Syscall:           "execve",
				BehaviorKey:       "exec:/usr/bin/python3:argv=long",
				Path:              "/usr/bin/python3",
				ExecArgs:          []string{"/usr/bin/python3", "-c", longArg},
				ExecArgsTruncated: true,
				CanonicalStackID:  "s-long",
				NormalizedStackID: "ns-long",
				Frames:            frame,
				Count:             1,
			},
		},
	}}

	yamlBytes, err := BuildSBOB040("trunc-test", "container", workloads)
	if err != nil {
		t.Fatalf("BuildSBOB040 truncated failed: %v", err)
	}
	rp := decodeSBOBViaJSON(t, yamlBytes)
	if errs := profile.Validate(&rp); len(errs) > 0 {
		t.Fatalf("sbob-go profile.Validate failed on truncated argv: %v\n%s", errs, string(yamlBytes))
	}
	assertZeroExtraFields(t, &rp)

	var allowExecs []match.Entry
	for _, ex := range rp.Spec.Execs {
		for _, a := range ex.Args {
			if match.UnmatchableArg(a) {
				t.Fatalf("unmatchable truncated arg %q in %v", a, ex.Args)
			}
		}
		if _, err := regexp.Compile(match.ArgvRegexp(ex.Args, "\x00")); err != nil {
			t.Fatalf("ArgvRegexp(%v) failed: %v", ex.Args, err)
		}
		allowExecs = append(allowExecs, match.Entry{Path: ex.Path, Args: ex.Args})
	}

	// Trailing "⋯⋯" matches 8 args + extra trailing arguments, and replaced long slot ("⋯") matches the full untruncated arg.
	for _, allowed := range []match.Entry{
		{Path: "/usr/bin/env", Args: []string{"env", "A=1", "B=2", "C=3", "D=4", "E=5", "F=6", "G=7", "H=8", "I=9"}},
		{Path: "/usr/bin/python3", Args: []string{"/usr/bin/python3", "-c", longArg + "-tail", "--verbose"}},
	} {
		ok, err := match.Allowed(match.SurfaceExec, allowExecs, nil, allowed)
		if err != nil || !ok {
			t.Fatalf("expected ALLOWED truncated exec %+v, got ok=%v err=%v", allowed, ok, err)
		}
	}
	if ok, err := match.Allowed(match.SurfaceExec, allowExecs, nil, match.Entry{
		Path: "/usr/bin/env",
		Args: []string{"env", "EVIL=1"},
	}); err != nil || ok {
		t.Fatalf("expected DENIED mismatched exec, got ok=%v err=%v", ok, err)
	}
}

func conformanceTestWorkloads() []WorkloadEnrichment {
	frame := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.OrdersApp.run"}}
	return []WorkloadEnrichment{
		{
			PartitionKey: "p1",
			JVMLabel:     allowlist.Temurin25Label,
			JVMBuildID:   allowlist.Temurin25BuildID,
			JVMSHA256:    allowlist.Temurin25JVMSHA256,
			MatchedObservations: []JoinedObservation{
				{
					KubescapeSection: "opens",
					KubescapeTarget:  "/etc/hosts",
					Observation: schema.DeltaObservation{
						Class:             "open",
						Syscall:           "openat2",
						BehaviorKey:       "open:/etc/hosts:O_RDONLY",
						Path:              "/etc/hosts",
						OpenFlags:         []string{"O_RDONLY"},
						CanonicalStackID:  "s1",
						NormalizedStackID: "ns1",
						Frames:            frame,
						Count:             2,
					},
				},
			},
			UnmatchedObservations: []schema.DeltaObservation{
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/tmp/soak-work/<uuid>/<num>/item.dat:O_RDONLY",
					Path:              "/tmp/soak-work/<uuid>/<num>/item.dat",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s2",
					NormalizedStackID: "ns2",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/tmp/work/req-<uuid>.tmp:O_WRONLY,O_CREAT",
					Path:              "/tmp/work/req-<uuid>.tmp",
					OpenFlags:         []string{"O_WRONLY", "O_CREAT"},
					CanonicalStackID:  "s3",
					NormalizedStackID: "ns3",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/tmp/work/blob-<hex>.bin:O_RDONLY",
					Path:              "/tmp/work/blob-<hex>.bin",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s4",
					NormalizedStackID: "ns4",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/tmp/work/<uuid><hex>/a.dat:O_RDONLY",
					Path:              "/tmp/work/<uuid><hex>/a.dat",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s5",
					NormalizedStackID: "ns5",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:/tmp/cache/*:O_RDONLY",
					Path:              "/tmp/cache/*",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s6",
					NormalizedStackID: "ns6",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:relative:var/config/app.yml:O_RDONLY",
					Path:              "relative:var/config/app.yml",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s7",
					NormalizedStackID: "ns7",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "open",
					Syscall:           "openat",
					BehaviorKey:       "open:config/local.properties:O_RDONLY",
					Path:              "config/local.properties",
					OpenFlags:         []string{"O_RDONLY"},
					CanonicalStackID:  "s8",
					NormalizedStackID: "ns8",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "exec",
					Syscall:           "exec", // legacy delta string must normalize to "execve"
					BehaviorKey:       "exec:/bin/echo",
					Path:              "/bin/echo",
					CanonicalStackID:  "s9",
					NormalizedStackID: "ns9",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "exec",
					Syscall:           "execveat",
					BehaviorKey:       "exec:/usr/bin/git",
					Path:              "/usr/bin/git",
					ExecArgs:          []string{"/usr/bin/git", "status"},
					CanonicalStackID:  "s10",
					NormalizedStackID: "ns10",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "exec",
					Syscall:           "execveat",
					BehaviorKey:       "exec:/usr/bin/git",
					Path:              "/usr/bin/git",
					ExecArgs:          []string{"/usr/bin/git", "fetch", "--token", "[REDACTED]"},
					CanonicalStackID:  "s11",
					NormalizedStackID: "ns11",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "net",
					Syscall:           "connect",
					BehaviorKey:       "net:egress:tcp:10.96.1.10:5432",
					NetProto:          "tcp",
					NetAddr:           "10.96.1.10",
					NetPort:           uint16Ptr(5432),
					CanonicalStackID:  "s12",
					NormalizedStackID: "ns12",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "net",
					Syscall:           "connect",
					BehaviorKey:       "net:egress:udp:10.96.0.10:53",
					NetProto:          "udp",
					NetAddr:           "10.96.0.10",
					NetPort:           uint16Ptr(53),
					CanonicalStackID:  "s13",
					NormalizedStackID: "ns13",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "net",
					Syscall:           "connect",
					BehaviorKey:       "net:egress:tcp:api.example.com:443",
					NetProto:          "tcp",
					NetAddr:           "api.example.com",
					NetPort:           uint16Ptr(443),
					CanonicalStackID:  "s14",
					NormalizedStackID: "ns14",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "net",
					Syscall:           "bind",
					BehaviorKey:       "net:ingress:tcp:0.0.0.0:0",
					NetProto:          "tcp",
					NetAddr:           "0.0.0.0",
					NetPort:           uint16Ptr(0),
					CanonicalStackID:  "s15",
					NormalizedStackID: "ns15",
					Frames:            frame,
					Count:             1,
				},
				{
					Class:             "net",
					Syscall:           "connect",
					BehaviorKey:       "net:egress:unix:/var/run/docker.sock",
					NetProto:          "unix",
					NetAddr:           "/var/run/docker.sock",
					CanonicalStackID:  "s16",
					NormalizedStackID: "ns16",
					Frames:            frame,
					Count:             1,
				},
			},
		},
	}
}

func decodeSBOBViaJSON(t *testing.T, yamlBytes []byte) profile.RuntimeProfile {
	t.Helper()
	var generic any
	if err := yaml.Unmarshal(yamlBytes, &generic); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v", err)
	}
	jsonBytes, err := json.Marshal(generic)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var rp profile.RuntimeProfile
	if err := json.Unmarshal(jsonBytes, &rp); err != nil {
		t.Fatalf("unmarshal profile.RuntimeProfile failed: %v", err)
	}
	return rp
}

func assertZeroExtraFields(t *testing.T, rp *profile.RuntimeProfile) {
	t.Helper()
	if len(rp.Extra) != 0 || len(rp.Metadata.Extra) != 0 || len(rp.Spec.Extra) != 0 {
		t.Fatalf("unexpected Extra fields: root=%v meta=%v spec=%v", rp.Extra, rp.Metadata.Extra, rp.Spec.Extra)
	}
	for i, op := range rp.Spec.Opens {
		if len(op.Extra) != 0 {
			t.Fatalf("unexpected Extra on spec.opens[%d]: %v", i, op.Extra)
		}
	}
	for i, ex := range rp.Spec.Execs {
		if len(ex.Extra) != 0 {
			t.Fatalf("unexpected Extra on spec.execs[%d]: %v", i, ex.Extra)
		}
	}
	for _, list := range [][]profile.NetworkNeighbor{rp.Spec.Egress, rp.Spec.Ingress} {
		for i, nb := range list {
			if len(nb.Extra) != 0 {
				t.Fatalf("unexpected Extra on neighbor[%d]: %v", i, nb.Extra)
			}
			for j, pt := range nb.Ports {
				if len(pt.Extra) != 0 {
					t.Fatalf("unexpected Extra on neighbor[%d].ports[%d]: %v", i, j, pt.Extra)
				}
			}
		}
	}
}

func verifySyscallsAndPlaceholders(rp profile.RuntimeProfile) error {
	wantSyscalls := []string{"bind", "connect", "openat", "openat2", "execve", "execveat"}
	seen := make(map[string]bool, len(rp.Spec.Syscalls))
	for _, sc := range rp.Spec.Syscalls {
		if sc == "exec" {
			return os.ErrInvalid
		}
		seen[sc] = true
	}
	for _, w := range wantSyscalls {
		if !seen[w] {
			return os.ErrNotExist
		}
	}
	for _, op := range rp.Spec.Opens {
		for _, bad := range []string{"<uuid>", "<num>", "<hex>", "relative:", sbobExecRunToken} {
			if strings.Contains(op.Path, bad) {
				return os.ErrInvalid
			}
		}
		if !strings.HasPrefix(op.Path, "/") {
			return os.ErrInvalid
		}
	}
	return nil
}

func assertSBOBPatternsCompileAndMatch(t *testing.T, rp *profile.RuntimeProfile) {
	t.Helper()
	var allowOpens []match.Entry
	for _, op := range rp.Spec.Opens {
		if match.UnmatchablePath(op.Path) {
			t.Fatalf("unmatchable open path: %q", op.Path)
		}
		if _, err := regexp.Compile(match.PathRegexp(op.Path)); err != nil {
			t.Fatalf("open PathRegexp(%q) failed: %v", op.Path, err)
		}
		allowOpens = append(allowOpens, match.Entry{Path: op.Path})
	}

	var allowExecs []match.Entry
	for _, ex := range rp.Spec.Execs {
		if match.UnmatchablePath(ex.Path) {
			t.Fatalf("unmatchable exec path: %q", ex.Path)
		}
		if _, err := regexp.Compile(match.PathRegexp(ex.Path)); err != nil {
			t.Fatalf("exec PathRegexp(%q) failed: %v", ex.Path, err)
		}
		for _, arg := range ex.Args {
			if match.UnmatchableArg(arg) {
				t.Fatalf("unmatchable exec arg %q in %q", arg, ex.Path)
			}
		}
		if _, err := regexp.Compile(match.ArgvRegexp(ex.Args, "\x00")); err != nil {
			t.Fatalf("ArgvRegexp(%v) failed: %v", ex.Args, err)
		}
		allowExecs = append(allowExecs, match.Entry{Path: ex.Path, Args: ex.Args})
	}

	for _, allowedOpen := range []string{
		"/etc/hosts",
		"/tmp/soak-work/550e8400-e29b-41d4-a716-446655440000/100042/item.dat",
		"/tmp/work/req-550e8400-e29b-41d4-a716-446655440000.tmp",
		"/tmp/work/blob-abcdef123456.bin",
		"/tmp/work/550e8400-e29b-41d4-a716-446655440000abcdef123456/a.dat",
		"/tmp/cache/shard-a",
	} {
		ok, err := match.Allowed(match.SurfaceOpen, allowOpens, nil, match.Entry{Path: allowedOpen})
		if err != nil || !ok {
			t.Fatalf("expected ALLOWED open %s, got ok=%v err=%v", allowedOpen, ok, err)
		}
	}
	if ok, err := match.Allowed(match.SurfaceOpen, allowOpens, nil, match.Entry{Path: "/etc/shadow"}); err != nil || ok {
		t.Fatalf("expected DENIED open /etc/shadow, got ok=%v err=%v", ok, err)
	}

	for _, allowedExec := range []match.Entry{
		{Path: "/bin/echo", Args: []string{"/bin/echo", "hi"}},
		{Path: "/usr/bin/git", Args: []string{"/usr/bin/git", "status"}},
		{Path: "/usr/bin/git", Args: []string{"/usr/bin/git", "fetch", "--token", "secret123"}},
	} {
		ok, err := match.Allowed(match.SurfaceExec, allowExecs, nil, allowedExec)
		if err != nil || !ok {
			t.Fatalf("expected ALLOWED exec %+v, got ok=%v err=%v", allowedExec, ok, err)
		}
	}
	if ok, err := match.Allowed(match.SurfaceExec, allowExecs, nil, match.Entry{Path: "/bin/sh", Args: []string{"/bin/sh"}}); err != nil || ok {
		t.Fatalf("expected DENIED exec /bin/sh, got ok=%v err=%v", ok, err)
	}
}

func TestBuildSBOB040CollapsedEphemeralPortConformance(t *testing.T) {
	frame := []schema.StackFrame{{FrameType: "hotspot", FunctionName: "io.grpc.Client.connect"}}
	port4317 := uint16(4317)
	workloads := []WorkloadEnrichment{{
		PartitionKey: "p-ephemeral",
		JVMLabel:     allowlist.Temurin25Label,
		JVMBuildID:   allowlist.Temurin25BuildID,
		JVMSHA256:    allowlist.Temurin25JVMSHA256,
		UnmatchedObservations: []schema.DeltaObservation{
			{
				Class:             "net",
				Syscall:           "connect",
				BehaviorKey:       "net:egress:tcp:10.96.0.10:<ephemeral>",
				NetProto:          "tcp",
				NetAddr:           "10.96.0.10",
				NetPort:           nil,
				CanonicalStackID:  "s-eph",
				NormalizedStackID: "ns-eph",
				Frames:            frame,
				Count:             42,
			},
			{
				Class:             "net",
				Syscall:           "connect",
				BehaviorKey:       "net:egress:tcp:10.96.0.10:4317",
				NetProto:          "tcp",
				NetAddr:           "10.96.0.10",
				NetPort:           &port4317,
				CanonicalStackID:  "s-4317",
				NormalizedStackID: "ns-4317",
				Frames:            frame,
				Count:             5,
			},
		},
	}}

	yamlBytes, err := BuildSBOB040("ephemeral-svc", "container", workloads)
	if err != nil {
		t.Fatalf("BuildSBOB040 collapsed ephemeral failed: %v", err)
	}

	var rawDoc sbobRuntimeProfile
	if err := yaml.Unmarshal(yamlBytes, &rawDoc); err != nil {
		t.Fatalf("yaml.Unmarshal sbobRuntimeProfile failed: %v", err)
	}

	rp := decodeSBOBViaJSON(t, yamlBytes)
	if errs := profile.Validate(&rp); len(errs) > 0 {
		t.Fatalf("sbob-go profile.Validate failed on collapsed ephemeral port: %v\n%s", errs, string(yamlBytes))
	}
	assertZeroExtraFields(t, &rp)

	if len(rawDoc.Spec.Egress) != 1 {
		t.Fatalf("expected 1 merged egress neighbor for 10.96.0.10, got %d", len(rawDoc.Spec.Egress))
	}
	var sawPortlessTCP, saw4317 bool
	for _, pt := range rawDoc.Spec.Egress[0].Ports {
		if pt.Port == nil && pt.Protocol == "TCP" {
			sawPortlessTCP = true
		}
		if pt.Port != nil && *pt.Port == 4317 && pt.Protocol == "TCP" {
			saw4317 = true
		}
	}
	if !sawPortlessTCP || !saw4317 {
		t.Fatalf("expected both {protocol: TCP} (port omitted) and {port: 4317, protocol: TCP}, got %+v", rawDoc.Spec.Egress[0].Ports)
	}
}
