package conformance

import (
	"encoding/json"
	"os"
	"regexp"
	"testing"

	"github.com/k8sstormcenter/sbob-go/match"
	"github.com/k8sstormcenter/sbob-go/profile"
)

type execVector struct {
	Path string   `json:"path"`
	Args []string `json:"args"`
}

type openVector struct {
	Path string `json:"path"`
}

type conformanceCase struct {
	Name            string       `json:"name"`
	ProfileJSON     string       `json:"profileJson"`
	AllowedExecs    []execVector `json:"allowedExecs"`
	DeniedExecs     []execVector `json:"deniedExecs"`
	DeniedExecPaths []execVector `json:"deniedExecPaths"`
	AllowedOpens    []openVector `json:"allowedOpens"`
	DeniedOpens     []openVector `json:"deniedOpens"`
}

func TestSBoBGoConformance(t *testing.T) {
	cases := loadConformanceCases(t)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var rp profile.RuntimeProfile
			if err := json.Unmarshal([]byte(tc.ProfileJSON), &rp); err != nil {
				t.Fatalf("unmarshal RuntimeProfile: %v", err)
			}
			if errs := profile.Validate(&rp); len(errs) > 0 {
				t.Fatalf("profile.Validate failed: %v", errs)
			}
			assertNoExtraFields(t, &rp)
			assertRegexpsCompile(t, &rp)

			allowExecs := toMatchExecEntries(t, rp.Spec.Execs)
			var subExecs, subOpens []match.Entry
			if rp.Spec.Subtract != nil {
				subExecs = toMatchExecEntries(t, rp.Spec.Subtract.Execs)
				subOpens = toMatchOpenEntries(rp.Spec.Subtract.Opens)
			}
			allowOpens := toMatchOpenEntries(rp.Spec.Opens)

			verifyExecVectors(t, allowExecs, subExecs, tc)
			verifyOpenVectors(t, allowOpens, subOpens, tc)
		})
	}
}

func loadConformanceCases(t *testing.T) []conformanceCase {
	t.Helper()
	path := os.Getenv("SBOB_CONFORMANCE_CASES")
	if path == "" {
		return []conformanceCase{
			{
				Name: "built-in-sanity",
				ProfileJSON: `{"apiVersion":"profiles.sbob/v1beta1","kind":"RuntimeProfile","subject":"container",` +
					`"metadata":{"name":"sanity","labels":{"sbob/subject-type":"container","sbob/fragment-class":"base"}},` +
					`"spec":{"architectures":["amd64"],"capabilities":[],"execs":[{"path":"/*/bin/java","args":["⋯⋯","-jar","/app/app.jar","⋯⋯"]}],` +
					`"subtract":{"execs":[{"path":"/*/sh"},{"path":"/*/sh","args":["⋯⋯"]}],"opens":[{"path":"/etc/shadow","flags":["O_RDONLY"]}]}}}`,
				AllowedExecs:    []execVector{{Path: "/opt/java/bin/java", Args: []string{"-Xmx256m", "-jar", "/app/app.jar"}}},
				DeniedExecs:     []execVector{{Path: "/bin/sh", Args: []string{"-c", "id"}}},
				DeniedExecPaths: []execVector{{Path: "/bin/sh"}},
				DeniedOpens:     []openVector{{Path: "/etc/shadow"}},
			},
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read SBOB_CONFORMANCE_CASES %s: %v", path, err)
	}
	var cases []conformanceCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("parse conformance cases: %v", err)
	}
	if len(cases) == 0 {
		t.Fatal("SBOB_CONFORMANCE_CASES contained 0 cases")
	}
	return cases
}

func assertNoExtraFields(t *testing.T, rp *profile.RuntimeProfile) {
	t.Helper()
	if len(rp.Extra) != 0 || len(rp.Metadata.Extra) != 0 || len(rp.Spec.Extra) != 0 {
		t.Fatalf("unexpected non-empty Extra fields: root=%v meta=%v spec=%v", rp.Extra, rp.Metadata.Extra, rp.Spec.Extra)
	}
	for i, ep := range rp.Spec.Endpoints {
		if len(ep.Extra) != 0 {
			t.Fatalf("unexpected extra on spec.endpoints[%d]: %v", i, ep.Extra)
		}
	}
	for i, ex := range rp.Spec.Execs {
		if len(ex.Extra) != 0 {
			t.Fatalf("unexpected extra on spec.execs[%d]: %v", i, ex.Extra)
		}
	}
	if rp.Spec.Subtract != nil {
		if len(rp.Spec.Subtract.Extra) != 0 {
			t.Fatalf("unexpected extra on spec.subtract: %v", rp.Spec.Subtract.Extra)
		}
		for i, ex := range rp.Spec.Subtract.Execs {
			if len(ex.Extra) != 0 {
				t.Fatalf("unexpected extra on spec.subtract.execs[%d]: %v", i, ex.Extra)
			}
		}
		for i, op := range rp.Spec.Subtract.Opens {
			if len(op.Extra) != 0 {
				t.Fatalf("unexpected extra on spec.subtract.opens[%d]: %v", i, op.Extra)
			}
		}
	}
}

func assertRegexpsCompile(t *testing.T, rp *profile.RuntimeProfile) {
	t.Helper()
	checkExecList := func(calls []profile.ExecCall) {
		for _, c := range calls {
			if match.UnmatchablePath(c.Path) {
				t.Fatalf("unmatchable exec path: %q", c.Path)
			}
			if _, err := regexp.Compile(match.PathRegexp(c.Path)); err != nil {
				t.Fatalf("PathRegexp(%q) failed to compile: %v", c.Path, err)
			}
			if c.ArgsRegex != "" {
				if _, err := match.CompileExecRegexp(c.ArgsRegex); err != nil {
					t.Fatalf("CompileExecRegexp(%q) failed: %v", c.ArgsRegex, err)
				}
			}
			for _, arg := range c.Args {
				if match.UnmatchableArg(arg) {
					t.Fatalf("unmatchable exec arg %q in %q", arg, c.Path)
				}
			}
			if _, err := regexp.Compile(match.ArgvRegexp(c.Args, "\x00")); err != nil {
				t.Fatalf("ArgvRegexp(%v) failed to compile: %v", c.Args, err)
			}
		}
	}
	checkOpenList := func(calls []profile.OpenCall) {
		for _, c := range calls {
			if match.UnmatchablePath(c.Path) {
				t.Fatalf("unmatchable open path: %q", c.Path)
			}
			if _, err := regexp.Compile(match.PathRegexp(c.Path)); err != nil {
				t.Fatalf("open PathRegexp(%q) failed to compile: %v", c.Path, err)
			}
		}
	}
	checkExecList(rp.Spec.Execs)
	checkOpenList(rp.Spec.Opens)
	if rp.Spec.Subtract != nil {
		checkExecList(rp.Spec.Subtract.Execs)
		checkOpenList(rp.Spec.Subtract.Opens)
	}
}

func toMatchExecEntries(t *testing.T, calls []profile.ExecCall) []match.Entry {
	t.Helper()
	out := make([]match.Entry, 0, len(calls))
	for _, c := range calls {
		entry := match.Entry{Path: c.Path, Args: c.Args}
		if c.ArgsRegex != "" {
			re, err := match.CompileExecRegexp(c.ArgsRegex)
			if err != nil {
				t.Fatalf("compile argsRegex: %v", err)
			}
			entry.ArgsRegex = re
		}
		out = append(out, entry)
	}
	return out
}

func toMatchOpenEntries(calls []profile.OpenCall) []match.Entry {
	out := make([]match.Entry, 0, len(calls))
	for _, c := range calls {
		out = append(out, match.Entry{Path: c.Path})
	}
	return out
}

func verifyExecVectors(t *testing.T, allow, sub []match.Entry, tc conformanceCase) {
	t.Helper()
	for _, vec := range tc.AllowedExecs {
		ok, err := match.Allowed(match.SurfaceExec, allow, sub, match.Entry{Path: vec.Path, Args: vec.Args})
		if err != nil || !ok {
			t.Fatalf("expected ALLOWED exec %s %v, got ok=%v err=%v", vec.Path, vec.Args, ok, err)
		}
	}
	for _, vec := range tc.DeniedExecs {
		rt := match.Entry{Path: vec.Path, Args: vec.Args}
		ok, err := match.Allowed(match.SurfaceExec, allow, sub, rt)
		if err != nil || ok || !match.ExecVectorDenied(sub, rt) {
			t.Fatalf("expected DENIED exec %s %v in subtract, got allowed=%v deniedBySub=%v err=%v",
				vec.Path, vec.Args, ok, match.ExecVectorDenied(sub, rt), err)
		}
	}
	for _, vec := range tc.DeniedExecPaths {
		rt := match.Entry{Path: vec.Path, Args: vec.Args}
		if !match.ExecPathDenied(sub, rt) {
			t.Fatalf("expected ExecPathDenied=true for %s", vec.Path)
		}
	}
}

func verifyOpenVectors(t *testing.T, allow, sub []match.Entry, tc conformanceCase) {
	t.Helper()
	for _, vec := range tc.AllowedOpens {
		ok, err := match.Allowed(match.SurfaceOpen, allow, sub, match.Entry{Path: vec.Path})
		if err != nil || !ok {
			t.Fatalf("expected ALLOWED open %s, got ok=%v err=%v", vec.Path, ok, err)
		}
	}
	for _, vec := range tc.DeniedOpens {
		rt := match.Entry{Path: vec.Path}
		if !match.OpenPathDenied(sub, rt) {
			t.Fatalf("expected OpenPathDenied=true for %s", vec.Path)
		}
	}
}
