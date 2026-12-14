package tooling

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"io.mazewall/experiments/hotspot-agentless/internal/bridge/wire"
)

func releaseFixture(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "release")
	if err := os.MkdirAll(filepath.Join(root, "licenses"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "operator.txt"), []byte("verified fixture"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "licenses/Apache-2.0.txt"), []byte("license fixture"), 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestDistributionIndexRoundtripAndNoticeTamper(t *testing.T) {
	root := releaseFixture(t)
	if err := writeDistributionChecksums(root); err != nil {
		t.Fatal(err)
	}
	if err := checkDistributionChecksums(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "licenses/Apache-2.0.txt"), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := checkDistributionChecksums(root); err == nil {
		t.Fatal("tampered notice accepted")
	}
}

func TestDistributionMissingAndUnlistedIncludingNestedChecksumNames(t *testing.T) {
	for _, name := range []string{"surprise", "licenses/SHA256SUMS"} {
		root := releaseFixture(t)
		if err := writeDistributionChecksums(root); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte("unlisted"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := checkDistributionChecksums(root); err == nil {
			t.Fatalf("unlisted file accepted: %s", name)
		}
	}
	root := releaseFixture(t)
	if err := writeDistributionChecksums(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "operator.txt")); err != nil {
		t.Fatal(err)
	}
	if err := checkDistributionChecksums(root); err == nil {
		t.Fatal("missing distribution file accepted")
	}
}

func TestDistributionRejectsSymbolicTraversingAndDuplicatePaths(t *testing.T) {
	root := releaseFixture(t)
	if err := os.Symlink(filepath.Join(root, "operator.txt"), filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := writeDistributionChecksums(root); err == nil {
		t.Fatal("symbolic distribution member admitted")
	}
	if err := os.Remove(filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "SHA256SUMS"), []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  ../outside\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := checkDistributionChecksums(root); err == nil || !strings.Contains(err.Error(), "invalid asset path") {
		t.Fatalf("escaping path was not rejected at admission: %v", err)
	}
	if err := writeDistributionChecksums(root); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(filepath.Join(root, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	index = append(index, []byte("f9adb7d924ed98c558040c910600d7363d749e7d20e8d355626edd53b4fb929f  operator.txt\n")...)
	if err := os.WriteFile(filepath.Join(root, "SHA256SUMS"), index, 0644); err != nil {
		t.Fatal(err)
	}
	if err := checkDistributionChecksums(root); err == nil || !strings.Contains(err.Error(), "invalid distribution checksum index") {
		t.Fatalf("duplicate index entry admitted: %v", err)
	}
}

func TestDistributionArchivesAreReproducibleAndNeverOverwrite(t *testing.T) {
	root := releaseFixture(t)
	if err := writeDistributionChecksums(root); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(filepath.Dir(root), "one.tar.gz")
	second := filepath.Join(filepath.Dir(root), "two.tar.gz")
	if err := archiveDistribution(root, first); err != nil {
		t.Fatal(err)
	}
	if err := archiveDistribution(root, second); err != nil {
		t.Fatal(err)
	}
	a, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("identical distribution trees produced different archive bytes")
	}
	if err := archiveDistribution(root, first); err == nil {
		t.Fatal("existing archive overwritten")
	}
}

func TestModuleGraphUsesExplicitDevelopmentWorkspace(t *testing.T) {
	root := t.TempDir()
	module := filepath.Join(root, "sdk")
	if err := os.Mkdir(module, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(module, "go.mod"), []byte("module example.test/local-sdk\n\ngo 1.26.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "go.work")
	if err := os.WriteFile(work, []byte("go 1.26.0\n\nuse ./sdk\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOWORK", work)
	graph, err := moduleGraph(root)
	if err != nil {
		t.Fatal(err)
	}
	if graph["example.test/local-sdk"].Dir != module {
		t.Fatal("explicit workspace module absent from release provenance")
	}
}

func writeProxyModule(t *testing.T, proxyDir, modulePath, version, body string) {
	t.Helper()
	vDir := filepath.Join(proxyDir, filepath.FromSlash(modulePath), "@v")
	if err := os.MkdirAll(vDir, 0755); err != nil {
		t.Fatal(err)
	}
	listPath := filepath.Join(vDir, "list")
	var versions []string
	if existing, err := os.ReadFile(listPath); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(existing)), "\n") {
			if line != "" {
				versions = append(versions, line)
			}
		}
	}
	versions = append(versions, version)
	if err := os.WriteFile(listPath, []byte(strings.Join(versions, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	infoJSON := `{"Version":"` + version + `","Time":"2026-10-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(vDir, version+".info"), []byte(infoJSON), 0644); err != nil {
		t.Fatal(err)
	}
	goMod := "module " + modulePath + "\n\ngo 1.26\n"
	if err := os.WriteFile(filepath.Join(vDir, version+".mod"), []byte(goMod), 0644); err != nil {
		t.Fatal(err)
	}
	zipFile, err := os.Create(filepath.Join(vDir, version+".zip"))
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zipFile)
	prefix := modulePath + "@" + version + "/"
	files := map[string]string{
		prefix + "go.mod":  goMod,
		prefix + "LICENSE": "Apache-2.0 " + modulePath + " " + version + "\n",
		prefix + "lib.go":  body,
	}
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipFile.Close(); err != nil {
		t.Fatal(err)
	}
}

func makeTempModCacheWritable(t *testing.T, modCache string) {
	t.Helper()
	t.Cleanup(func() {
		_ = filepath.WalkDir(modCache, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if entry.IsDir() {
				_ = os.Chmod(path, 0700)
			} else {
				_ = os.Chmod(path, 0600)
			}
			return nil
		})
	})
}

func readArchiveProvenance(t *testing.T, archivePath string) map[string]any {
	t.Helper()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name == "provenance.json" {
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			return decoded
		}
	}
	t.Fatal("provenance.json missing from release archive")
	return nil
}

func TestReleaseDistributionBindsProvenanceAndRejectsMismatchesBeforePublication(t *testing.T) {
	const (
		relGadgetRev   = "1111111111111111111111111111111111111111"
		relProfilerRev = "2222222222222222222222222222222222222222"
	)

	root := t.TempDir()
	proxyDir := filepath.Join(root, "proxy")
	modCache := filepath.Join(root, "gomodcache")
	if err := os.MkdirAll(modCache, 0755); err != nil {
		t.Fatal(err)
	}
	makeTempModCacheWritable(t, modCache)

	writeProxyModule(t, proxyDir, "example.test/dep", "v1.0.0", "package dep\nfunc Value() string { return \"dep-1.0.0\" }\n")
	writeProxyModule(t, proxyDir, "example.test/dep", "v1.1.0", "package dep\nfunc Value() string { return \"dep-1.1.0\" }\n")
	writeProxyModule(t, proxyDir, "example.test/orig", "v1.0.0", "package orig\nfunc Name() string { return \"orig-1.0.0\" }\n")
	writeProxyModule(t, proxyDir, "example.test/fork", "v1.0.0", "package orig\nfunc Name() string { return \"fork-1.0.0\" }\n")
	writeProxyModule(t, proxyDir, "example.test/fork2", "v1.0.0", "package orig\nfunc Name() string { return \"fork2-1.0.0\" }\n")

	t.Setenv("GOWORK", "off")
	t.Setenv("GOPROXY", "file://"+filepath.ToSlash(proxyDir))
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOMODCACHE", modCache)

	setupEngine := func(name string, extraReplace bool) (engine string, store string, digest string, patchIDVal string, ebpfPath string, collectorPath string) {
		t.Helper()
		base := filepath.Join(root, name)
		engine = filepath.Join(base, "hotspot-agentless")
		if err := os.MkdirAll(filepath.Join(engine, "patches/gadget-additions"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(engine, "patches/profiler-additions"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(engine, "scripts/rebuild-profiler-ebpf"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(engine, "internal/bridge"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(engine, "build"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "HOTSPOT_AGENTLESS.md"), []byte("# docs\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(engine, "internal/bridge/LICENSE"), []byte("Apache-2.0 bridge\n"), 0644); err != nil {
			t.Fatal(err)
		}
		for _, p := range gadgetPatches {
			if err := os.WriteFile(filepath.Join(engine, "patches", p), []byte("# "+p+"\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range profilerPatches {
			if err := os.WriteFile(filepath.Join(engine, "patches", p), []byte("# "+p+"\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(engine, "scripts/rebuild-profiler-ebpf.sh"), []byte("#!/bin/sh\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(engine, "scripts/rebuild-profiler-ebpf/main.go"), []byte("package main\nfunc main(){}\n"), 0644); err != nil {
			t.Fatal(err)
		}
		lock := dependencyLock{
			Gadget:   modulePin{Revision: relGadgetRev, Sum: "h1:gadget"},
			Profiler: modulePin{Revision: relProfilerRev, Sum: "h1:profiler"},
			Images:   map[string]string{"gadget_builder": "ghcr.io/example/builder:v1"},
		}
		if err := writeJSON(filepath.Join(engine, "dependencies.lock.json"), lock); err != nil {
			t.Fatal(err)
		}
		var err error
		patchIDVal, err = patchID(engine, standard)
		if err != nil {
			t.Fatal(err)
		}
		expected := map[string]any{
			"base_revision":          lock.Gadget.Revision,
			"base_sum":               lock.Gadget.Sum,
			"patch_sha256":           patchIDVal,
			"submitted_upstream":     false,
			"fault_injection":        nil,
			"profiler_base_revision": lock.Profiler.Revision,
			"profiler_base_sum":      lock.Profiler.Sum,
			"capture_abi":            float64(2),
			"bpf_builder":            lock.Images["gadget_builder"],
		}
		if err := writeJSON(filepath.Join(engine, "build/patch-manifest.json"), expected); err != nil {
			t.Fatal(err)
		}

		gadgetDir := filepath.Join(engine, "build/deps/gadget-"+patchIDVal)
		if err := os.MkdirAll(filepath.Join(gadgetDir, "pkg/marker"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gadgetDir, "go.mod"), []byte("module "+gadgetModulePath+"\n\ngo 1.26\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gadgetDir, "LICENSE"), []byte("Apache-2.0 gadget\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gadgetDir, "pkg/marker/marker.go"), []byte("package marker\nfunc Gadget() string { return \"gadget-v1\" }\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := recordPreparedDependency(gadgetDir, expected); err != nil {
			t.Fatal(err)
		}

		profilerDir := filepath.Join(engine, "build/deps/profiler-"+patchIDVal)
		if err := os.MkdirAll(filepath.Join(profilerDir, "support/ebpf"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(profilerDir, "go.mod"), []byte("module "+profilerModulePath+"\n\ngo 1.26\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(profilerDir, "LICENSE"), []byte("Apache-2.0 profiler\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(profilerDir, "support/types.go"), []byte("package support\nvar TypeTag = \"v1\"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		ebpfPath = filepath.Join(profilerDir, "support/ebpf/tracer.ebpf.amd64")
		if err := os.WriteFile(ebpfPath, []byte("MW_EBPF_AMD64_OVERLAY_BYTES_V1"), 0644); err != nil {
			t.Fatal(err)
		}
		arm64Path := filepath.Join(profilerDir, "support/ebpf/tracer.ebpf.arm64")
		if err := os.WriteFile(arm64Path, []byte("MW_EBPF_ARM64_OVERLAY_BYTES_V1"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(profilerDir, "support/ebpf/embed.go"), []byte("package ebpf\nimport _ \"embed\"\n//go:embed tracer.ebpf.amd64\nvar TracerAMD64 []byte\n"), 0644); err != nil {
			t.Fatal(err)
		}
		artifacts := map[string]string{}
		for _, artifact := range []string{"support/types.go", "support/ebpf/tracer.ebpf.amd64", "support/ebpf/tracer.ebpf.arm64"} {
			h, err := fileHash(filepath.Join(profilerDir, artifact))
			if err != nil {
				t.Fatal(err)
			}
			artifacts[artifact] = h
		}
		if err := writeJSON(filepath.Join(profilerDir, ".mw-epoch-artifacts.json"), artifacts); err != nil {
			t.Fatal(err)
		}
		if err := recordPreparedDependency(profilerDir, expected); err != nil {
			t.Fatal(err)
		}

		var mod strings.Builder
		mod.WriteString("module " + collectorModulePath + "\n\ngo 1.26\n\nrequire (\n")
		mod.WriteString("\t" + gadgetModulePath + " v0.0.0\n")
		mod.WriteString("\t" + profilerModulePath + " v0.0.0\n")
		mod.WriteString("\texample.test/dep v1.0.0\n")
		mod.WriteString("\texample.test/orig v1.0.0\n")
		mod.WriteString(")\n\nreplace (\n")
		mod.WriteString("\t" + gadgetModulePath + " => ./build/deps/gadget-" + patchIDVal + "\n")
		mod.WriteString("\t" + profilerModulePath + " => ./build/deps/profiler-" + patchIDVal + "\n")
		if extraReplace {
			localDep := filepath.Join(engine, "local-dep")
			if err := os.MkdirAll(localDep, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(localDep, "go.mod"), []byte("module example.test/dep\n\ngo 1.26\n"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(localDep, "LICENSE"), []byte("Apache-2.0 local-dep\n"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(localDep, "lib.go"), []byte("package dep\nfunc Value() string { return \"local\" }\n"), 0644); err != nil {
				t.Fatal(err)
			}
			mod.WriteString("\texample.test/dep => ./local-dep\n")
		}
		mod.WriteString("\texample.test/orig => example.test/fork v1.0.0\n")
		mod.WriteString(")\n")
		if err := os.WriteFile(filepath.Join(engine, "go.mod"), []byte(mod.String()), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(engine, "build/experiment.go.mod"), []byte(mod.String()), 0644); err != nil {
			t.Fatal(err)
		}

		if err := os.MkdirAll(filepath.Join(engine, "cmd/mw-hotspot-collector"), 0755); err != nil {
			t.Fatal(err)
		}
		mainSrc := "package main\nimport (\n\t\"fmt\"\n\t\"example.test/dep\"\n\t\"example.test/orig\"\n\tgm \"" + gadgetModulePath + "/pkg/marker\"\n\tpe \"" + profilerModulePath + "/support/ebpf\"\n)\nvar patch, gadgetRev, profilerRev, profiles string\nfunc main(){ fmt.Println(patch, gadgetRev, profilerRev, profiles, dep.Value(), orig.Name(), gm.Gadget(), len(pe.TracerAMD64)) }\n"
		if err := os.WriteFile(filepath.Join(engine, "cmd/mw-hotspot-collector/main.go"), []byte(mainSrc), 0644); err != nil {
			t.Fatal(err)
		}

		tidy := exec.Command("go", "mod", "tidy", "-modfile=build/experiment.go.mod")
		tidy.Dir = engine
		if out, err := tidy.CombinedOutput(); err != nil {
			t.Fatalf("go mod tidy: %v\n%s", err, out)
		}

		collectorPath = filepath.Join(engine, "build/collector-bin")
		ldflags := "-s -w -X main.patch=" + patchIDVal +
			" -X main.gadgetRev=" + relGadgetRev +
			" -X main.profilerRev=" + relProfilerRev +
			" -X main.profiles=" + string(wire.Strict25) + "," + string(wire.Observed25)
		buildCmd := exec.Command("go", "build", "-modfile=build/experiment.go.mod", "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-o", collectorPath, "./cmd/mw-hotspot-collector")
		buildCmd.Dir = engine
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build release test collector: %v\n%s", err, out)
		}

		ociFix := newAssetFixture(t)
		store = ociFix.store
		digest = ociFix.digest
		return engine, store, digest, patchIDVal, ebpfPath, collectorPath
	}

	assertReleaseRejected := func(t *testing.T, engine, bundleDir, relPatch, name string) {
		t.Helper()
		out := filepath.Join(root, name+"-release.tar.gz")
		if err := releaseDistributionWithPolicy(engine, bundleDir, out, "0.2.0-test", relGadgetRev, relProfilerRev, relPatch); err == nil {
			t.Fatalf("releaseDistribution admitted %s", name)
		}
		if _, statErr := os.Lstat(out); !os.IsNotExist(statErr) {
			t.Fatalf("failed release %s created archive %s", name, out)
		}
		if _, statErr := os.Lstat(out + ".sha256"); !os.IsNotExist(statErr) {
			t.Fatalf("failed release %s created sidecar %s.sha256", name, out)
		}
	}

	t.Run("matching-stripped-release-succeeds", func(t *testing.T) {
		engine, store, digest, patchIDVal, _, collectorPath := setupEngine("pos", false)
		bundleDir := filepath.Join(root, "pos-bundle")
		if err := packProfileAssetsWithPolicy(collectorPath, store, gadgetImagePrefix+digest, bundleDir, wire.Strict25, relGadgetRev, relProfilerRev, patchIDVal); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(root, "pos-release.tar.gz")
		if err := releaseDistributionWithPolicy(engine, bundleDir, out, "0.2.0-test", relGadgetRev, relProfilerRev, patchIDVal); err != nil {
			t.Fatalf("matching stripped release rejected: %v", err)
		}
		prov := readArchiveProvenance(t, out)
		if prov["library"] != "io.mazewall:profiler:0.2.0-test" {
			t.Fatalf("unexpected provenance library: %v", prov["library"])
		}
	})

	t.Run("rejects-different-module-version", func(t *testing.T) {
		engine, store, digest, patchIDVal, _, collectorPath := setupEngine("ver-mismatch", false)
		bundleDir := filepath.Join(root, "ver-bundle")
		if err := packProfileAssetsWithPolicy(collectorPath, store, gadgetImagePrefix+digest, bundleDir, wire.Strict25, relGadgetRev, relProfilerRev, patchIDVal); err != nil {
			t.Fatal(err)
		}
		modPath := filepath.Join(engine, "build/experiment.go.mod")
		raw, err := os.ReadFile(modPath)
		if err != nil {
			t.Fatal(err)
		}
		updated := strings.Replace(string(raw), "example.test/dep v1.0.0", "example.test/dep v1.1.0", 1)
		if err := os.WriteFile(modPath, []byte(updated), 0644); err != nil {
			t.Fatal(err)
		}
		tidy := exec.Command("go", "mod", "tidy", "-modfile=build/experiment.go.mod")
		tidy.Dir = engine
		if out, err := tidy.CombinedOutput(); err != nil {
			t.Fatalf("tidy bumped dep: %v\n%s", err, out)
		}
		assertReleaseRejected(t, engine, bundleDir, patchIDVal, "different-module-version")
	})

	t.Run("rejects-different-module-replacement", func(t *testing.T) {
		engine, store, digest, patchIDVal, _, collectorPath := setupEngine("rep-mismatch", false)
		bundleDir := filepath.Join(root, "rep-bundle")
		if err := packProfileAssetsWithPolicy(collectorPath, store, gadgetImagePrefix+digest, bundleDir, wire.Strict25, relGadgetRev, relProfilerRev, patchIDVal); err != nil {
			t.Fatal(err)
		}
		modPath := filepath.Join(engine, "build/experiment.go.mod")
		raw, err := os.ReadFile(modPath)
		if err != nil {
			t.Fatal(err)
		}
		updated := strings.Replace(string(raw), "example.test/orig => example.test/fork v1.0.0", "example.test/orig => example.test/fork2 v1.0.0", 1)
		if err := os.WriteFile(modPath, []byte(updated), 0644); err != nil {
			t.Fatal(err)
		}
		tidy := exec.Command("go", "mod", "tidy", "-modfile=build/experiment.go.mod")
		tidy.Dir = engine
		if out, err := tidy.CombinedOutput(); err != nil {
			t.Fatalf("tidy swapped replacement: %v\n%s", err, out)
		}
		assertReleaseRejected(t, engine, bundleDir, patchIDVal, "different-module-replacement")
	})

	t.Run("rejects-differing-local-overlay-on-disk", func(t *testing.T) {
		engine, store, digest, patchIDVal, _, collectorPath := setupEngine("overlay-disk", false)
		bundleDir := filepath.Join(root, "overlay-disk-bundle")
		if err := packProfileAssetsWithPolicy(collectorPath, store, gadgetImagePrefix+digest, bundleDir, wire.Strict25, relGadgetRev, relProfilerRev, patchIDVal); err != nil {
			t.Fatal(err)
		}
		markerPath := filepath.Join(engine, "build/deps/gadget-"+patchIDVal+"/pkg/marker/marker.go")
		if err := os.WriteFile(markerPath, []byte("package marker\nfunc Gadget() string { return \"tampered\" }\n"), 0644); err != nil {
			t.Fatal(err)
		}
		assertReleaseRejected(t, engine, bundleDir, patchIDVal, "differing-local-overlay-on-disk")
	})

	t.Run("rejects-differing-embedded-local-overlay-bytes", func(t *testing.T) {
		engine, store, digest, patchIDVal, ebpfPath, _ := setupEngine("overlay-ebpf", false)
		// Rebuild a stale collector with older embedded ebpf bytes before restoring disk to verified bytes.
		staleBin := filepath.Join(root, "stale-ebpf-collector")
		if err := os.WriteFile(ebpfPath, []byte("MW_EBPF_AMD64_STALE_OVERLAY___"), 0644); err != nil {
			t.Fatal(err)
		}
		ldflags := "-s -w -X main.patch=" + patchIDVal +
			" -X main.gadgetRev=" + relGadgetRev +
			" -X main.profilerRev=" + relProfilerRev +
			" -X main.profiles=" + string(wire.Strict25) + "," + string(wire.Observed25)
		buildCmd := exec.Command("go", "build", "-modfile=build/experiment.go.mod", "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-o", staleBin, "./cmd/mw-hotspot-collector")
		buildCmd.Dir = engine
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build stale ebpf collector: %v\n%s", err, out)
		}
		if err := os.WriteFile(ebpfPath, []byte("MW_EBPF_AMD64_OVERLAY_BYTES_V1"), 0644); err != nil {
			t.Fatal(err)
		}
		bundleDir := filepath.Join(root, "overlay-ebpf-bundle")
		if err := packProfileAssetsWithPolicy(staleBin, store, gadgetImagePrefix+digest, bundleDir, wire.Strict25, relGadgetRev, relProfilerRev, patchIDVal); err != nil {
			t.Fatal(err)
		}
		assertReleaseRejected(t, engine, bundleDir, patchIDVal, "differing-embedded-local-overlay-bytes")
	})

	t.Run("rejects-unverified-local-replacement-even-with-path-equality", func(t *testing.T) {
		engine, store, digest, patchIDVal, _, collectorPath := setupEngine("unverified-local", true)
		bundleDir := filepath.Join(root, "unverified-local-bundle")
		if err := packProfileAssetsWithPolicy(collectorPath, store, gadgetImagePrefix+digest, bundleDir, wire.Strict25, relGadgetRev, relProfilerRev, patchIDVal); err == nil {
			t.Fatalf("packProfileAssetsWithPolicy admitted unverified local replacement alongside path equality; bundle=%s, engine=%s", bundleDir, engine)
		}
		if _, statErr := os.Lstat(bundleDir); !os.IsNotExist(statErr) {
			t.Fatalf("failed pack created bundle %s", bundleDir)
		}
	})
}
