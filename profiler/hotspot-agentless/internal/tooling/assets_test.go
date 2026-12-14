package tooling

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"io.mazewall/experiments/hotspot-agentless/internal/bridge/bundle"
	"io.mazewall/experiments/hotspot-agentless/internal/bridge/wire"
)

type testCollectorOptions struct {
	buildPkg       string
	patch          string
	depPatch       string
	gadgetRev      string
	profilerRev    string
	profiles       []string
	strip          bool
	trimpath       bool
	goos           string
	goarch         string
	cgo            string
	extraLocalDep  bool
	skipDepReplace bool
}

func defaultCollectorOptions() testCollectorOptions {
	return testCollectorOptions{
		buildPkg:    "cmd/mw-hotspot-collector",
		patch:       acceptedPatch,
		depPatch:    acceptedPatch,
		gadgetRev:   gadgetRevision,
		profilerRev: profilerRevision,
		profiles:    []string{string(wire.Strict25), string(wire.Observed25)},
		strip:       true,
		trimpath:    true,
		goos:        "linux",
		goarch:      "amd64",
		cgo:         "0",
	}
}

func compileTestCollector(dir string, opts testCollectorOptions) ([]byte, error) {
	depPatch := opts.depPatch
	if depPatch == "" {
		depPatch = opts.patch
	}
	gadgetDir := filepath.Join(dir, "build/deps/gadget-"+depPatch)
	profilerDir := filepath.Join(dir, "build/deps/profiler-"+depPatch)
	if err := os.MkdirAll(filepath.Join(gadgetDir, "pkg/marker"), 0755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(gadgetDir, "go.mod"), []byte("module "+gadgetModulePath+"\n\ngo 1.26\n"), 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(gadgetDir, "pkg/marker/marker.go"), []byte("package marker\nfunc Gadget() string { return \"gadget\" }\n"), 0644); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(profilerDir, "pkg/marker"), 0755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(profilerDir, "go.mod"), []byte("module "+profilerModulePath+"\n\ngo 1.26\n"), 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(profilerDir, "pkg/marker/marker.go"), []byte("package marker\nfunc Profiler() string { return \"profiler\" }\n"), 0644); err != nil {
		return nil, err
	}

	var mod strings.Builder
	mod.WriteString("module " + collectorModulePath + "\n\ngo 1.26\n\nrequire (\n")
	mod.WriteString("\t" + gadgetModulePath + " v0.0.0\n")
	mod.WriteString("\t" + profilerModulePath + " v0.0.0\n")
	if opts.extraLocalDep {
		extraDir := filepath.Join(dir, "local/extra")
		if err := os.MkdirAll(extraDir, 0755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(extraDir, "go.mod"), []byte("module example.test/extra\n\ngo 1.26\n"), 0644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(extraDir, "extra.go"), []byte("package extra\nfunc Tag() string { return \"extra\" }\n"), 0644); err != nil {
			return nil, err
		}
		mod.WriteString("\texample.test/extra v0.0.0\n")
	}
	mod.WriteString(")\n")
	if !opts.skipDepReplace {
		mod.WriteString("\nreplace (\n")
		mod.WriteString("\t" + gadgetModulePath + " => ./build/deps/gadget-" + depPatch + "\n")
		mod.WriteString("\t" + profilerModulePath + " => ./build/deps/profiler-" + depPatch + "\n")
		if opts.extraLocalDep {
			mod.WriteString("\texample.test/extra => ./local/extra\n")
		}
		mod.WriteString(")\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod.String()), 0644); err != nil {
		return nil, err
	}

	cmdDir := filepath.Join(dir, opts.buildPkg)
	if err := os.MkdirAll(cmdDir, 0755); err != nil {
		return nil, err
	}
	var src strings.Builder
	src.WriteString("package main\n\nimport (\n\t\"fmt\"\n\tgm \"" + gadgetModulePath + "/pkg/marker\"\n\tpm \"" + profilerModulePath + "/pkg/marker\"\n")
	if opts.extraLocalDep {
		src.WriteString("\t\"example.test/extra\"\n")
	}
	src.WriteString(")\n\nvar patch, gadgetRev, profilerRev, profiles string\n\nfunc main() {\n\tfmt.Println(patch, gadgetRev, profilerRev, profiles, gm.Gadget(), pm.Profiler())\n")
	if opts.extraLocalDep {
		src.WriteString("\tfmt.Println(extra.Tag())\n")
	}
	src.WriteString("}\n")
	if err := os.WriteFile(filepath.Join(cmdDir, "main.go"), []byte(src.String()), 0644); err != nil {
		return nil, err
	}

	output := filepath.Join(dir, "collector")
	args := []string{"build"}
	if opts.trimpath {
		args = append(args, "-trimpath")
	}
	ldflags := "-X main.patch=" + opts.patch +
		" -X main.gadgetRev=" + opts.gadgetRev +
		" -X main.profilerRev=" + opts.profilerRev +
		" -X main.profiles=" + strings.Join(opts.profiles, ",")
	if opts.strip {
		ldflags = "-s -w " + ldflags
	}
	args = append(args, "-buildvcs=false", "-ldflags", ldflags, "-o", output, "./"+opts.buildPkg)
	child := exec.Command("go", args...)
	child.Dir = dir
	child.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED="+opts.cgo, "GOOS="+opts.goos, "GOARCH="+opts.goarch)
	if out, err := child.CombinedOutput(); err != nil {
		return nil, errors.New(err.Error() + ": " + string(out))
	}
	return os.ReadFile(output)
}

var (
	cachedCollectorOnce sync.Once
	cachedCollectorData []byte
	cachedCollectorErr  error
)

func defaultCollectorBytes(t *testing.T) []byte {
	t.Helper()
	cachedCollectorOnce.Do(func() {
		dir, err := os.MkdirTemp("", "mw-collector-fixture-")
		if err != nil {
			cachedCollectorErr = err
			return
		}
		defer os.RemoveAll(dir)
		cachedCollectorData, cachedCollectorErr = compileTestCollector(dir, defaultCollectorOptions())
	})
	if cachedCollectorErr != nil {
		t.Fatalf("compile default test collector: %v", cachedCollectorErr)
	}
	return cachedCollectorData
}

func buildTestCollector(t *testing.T, opts testCollectorOptions) string {
	t.Helper()
	dir := t.TempDir()
	data, err := compileTestCollector(dir, opts)
	if err != nil {
		t.Fatalf("compile test collector: %v", err)
	}
	out := filepath.Join(t.TempDir(), "mw-hotspot-collector")
	if err := os.WriteFile(out, data, 0755); err != nil {
		t.Fatal(err)
	}
	return out
}

type assetFixture struct{ root, store, collector, bundle, layer, digest string }

func newAssetFixture(t *testing.T) assetFixture {
	t.Helper()
	f := assetFixture{root: t.TempDir()}
	f.store = filepath.Join(f.root, "source")
	f.collector = filepath.Join(f.root, "collector")
	f.bundle = filepath.Join(f.root, "bundle")
	if err := os.MkdirAll(filepath.Join(f.store, "blobs", "sha256"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.collector, defaultCollectorBytes(t), 0755); err != nil {
		t.Fatal(err)
	}
	push := func(data []byte, media string) map[string]any {
		sum := sha256.Sum256(data)
		hash := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(f.store, "blobs", "sha256", hash), data, 0644); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"mediaType": media, "digest": "sha256:" + hash, "size": len(data)}
	}
	encode := func(value any) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	layer := push([]byte("native BPF fixture"), "application/vnd.gadget.ebpf.program.v1+binary")
	f.layer = filepath.Join(f.store, "blobs", "sha256", layer["digest"].(string)[7:])
	config := push([]byte("{}"), "application/vnd.gadget.config.v1+json")
	manifest := push(encode(map[string]any{"schemaVersion": 2, "config": config, "layers": []any{layer}}), "application/vnd.oci.image.manifest.v1+json")
	manifest["platform"] = map[string]string{"os": "linux", "architecture": "amd64"}
	top := push(encode(map[string]any{"schemaVersion": 2, "manifests": []any{manifest}}), "application/vnd.oci.image.index.v1+json")
	f.digest = top["digest"].(string)
	if err := os.WriteFile(filepath.Join(f.store, "index.json"), encode(map[string]any{"schemaVersion": 2, "manifests": []any{top}}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.store, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0644); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f assetFixture) pack(t *testing.T) {
	t.Helper()
	if err := packAssets(f.collector, f.store, "ghcr.io/inspektor-gadget/gadget/mw-hotspot-openat@"+f.digest, f.bundle); err != nil {
		t.Fatal(err)
	}
}

func TestAssetsCompleteGraphAndExclusiveInstall(t *testing.T) {
	f := newAssetFixture(t)
	f.pack(t)
	manifest, err := verifyAssets(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.GadgetDigest != f.digest {
		t.Fatal("bundle changed selected OCI identity")
	}
	if _, err := os.Stat(filepath.Join(f.bundle, "oci", "blobs", "sha256", filepath.Base(f.layer))); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(f.root, "installed")
	if err := installAssets(f.bundle, destination); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAssets(destination); err != nil {
		t.Fatal(err)
	}
	if err := installAssets(f.bundle, destination); err == nil {
		t.Fatal("existing installation replaced")
	}
}

func TestAssetsMissingCorruptAndTamperedBytesNeverPublish(t *testing.T) {
	for _, missing := range []bool{false, true} {
		f := newAssetFixture(t)
		if missing {
			if err := os.Remove(f.layer); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.WriteFile(f.layer, []byte("corrupt"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if err := packAssets(f.collector, f.store, "ghcr.io/inspektor-gadget/gadget/mw-hotspot-openat@"+f.digest, f.bundle); err == nil {
			t.Fatal("invalid transitive BPF blob admitted")
		}
		if _, err := os.Lstat(f.bundle); !os.IsNotExist(err) {
			t.Fatal("failed package was published")
		}
	}
	f := newAssetFixture(t)
	f.pack(t)
	if err := os.WriteFile(filepath.Join(f.bundle, "mw-hotspot-collector"), []byte("tampered"), 0755); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(f.root, "installed")
	if err := installAssets(f.bundle, destination); err == nil {
		t.Fatal("tampered helper installed")
	}
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		t.Fatal("failed install was published")
	}
}

func TestAssetsRefuseWrongABIUnlistedReachableBlobAndAliases(t *testing.T) {
	f := newAssetFixture(t)
	f.pack(t)
	path := filepath.Join(f.bundle, "manifest.json")
	manifest, err := jsonFile(path)
	if err != nil {
		t.Fatal(err)
	}
	manifest["capture_abi"] = float64(1)
	if err := writeJSON(path, manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAssets(f.bundle); err == nil {
		t.Fatal("unsupported ABI admitted")
	}
	manifest["capture_abi"] = float64(2)
	delete(manifest["files"].(map[string]any), "oci/blobs/sha256/"+filepath.Base(f.layer))
	if err := writeJSON(path, manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAssets(f.bundle); err == nil {
		t.Fatal("unlisted reachable layer admitted")
	}
	f = newAssetFixture(t)
	linked := filepath.Join(f.root, "linked")
	if err := os.Symlink(f.collector, linked); err != nil {
		t.Fatal(err)
	}
	if err := packAssets(linked, f.store, "ghcr.io/inspektor-gadget/gadget/mw-hotspot-openat@"+f.digest, f.bundle); err == nil {
		t.Fatal("symbolic helper admitted")
	}
	for _, name := range []string{"../outside", "/outside", "a//b", "a/./b", "a\\b"} {
		if _, err := ownedAsset(f.store, name); err == nil {
			t.Fatalf("escaping path admitted: %s", name)
		}
	}
}

func TestAssetPublicationPreservesDestinationCreatedDuringPopulation(t *testing.T) {
	f := newAssetFixture(t)
	f.pack(t)
	destination := filepath.Join(f.root, "raced-install")
	var acquired os.FileInfo
	err := publishAssets(destination, func(staged string) error {
		manifest, err := verifyAssets(f.bundle)
		if err != nil {
			return err
		}
		for name := range manifest.Files {
			if err := copyAsset(f.bundle, staged, name); err != nil {
				return err
			}
		}
		if err := copyAsset(f.bundle, staged, "manifest.json"); err != nil {
			return err
		}
		if err := os.Mkdir(destination, 0755); err != nil {
			return err
		}
		acquired, err = os.Stat(destination)
		return err
	})
	if err == nil {
		t.Fatal("unknown raced empty directory replaced")
	}
	actual, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(acquired, actual) {
		t.Fatal("unknown destination identity changed")
	}
}

func TestNativePolicyRejectsOtherVerifiedProvenance(t *testing.T) {
	for _, field := range []string{"gadget_revision", "profiler_revision", "patch_sha256"} {
		t.Run(field, func(t *testing.T) {
			f := newAssetFixture(t)
			f.pack(t)
			path := filepath.Join(f.bundle, "manifest.json")
			manifest, err := jsonFile(path)
			if err != nil {
				t.Fatal(err)
			}
			length := 40
			if field == "patch_sha256" {
				length = 64
			}
			manifest[field] = strings.Repeat("1", length) // Synthetic, not a native acceptance pin.
			if err := writeJSON(path, manifest); err != nil {
				t.Fatal(err)
			}
			digest, err := fileHash(path)
			if err != nil {
				t.Fatal(err)
			}
			v, err := bundle.Verify(f.bundle, digest, wire.Strict25)
			if err != nil {
				t.Fatal("portable verifier rejected well-formed, test-pinned provenance", err)
			}
			var metadata assetManifest
			metadata, err = v.Manifest() // Compile-check native/SDK manifest compatibility.
			if err != nil || metadata.GadgetDigest != f.digest {
				t.Fatal("native manifest contract differs", err)
			}
			if _, err := verifyAssets(f.bundle); err == nil {
				t.Fatal("native acceptance pins widened")
			}
		})
	}
}

func TestAssetsRejectPreBootstrapPreparation(t *testing.T) {
	for _, oldPatch := range []string{
		"dfff04b46286bc9a7385d9ad945362403434a2253543c7fb8cfebbe414d748cd",
		"c39ce3f723e2a707fadf154e55c6fb39ba532f3280022bf09cb350bafdabf4f4",
		"22f66bf56bb3b9a00c47186a53bff07ab932ca48dff8b3900666348685ff5035",
		"96d1ce7879a42727bc008fb8eeadf9e38f7e575733814505bf02d6269ebc7d02",
	} {
		t.Run(oldPatch[:8], func(t *testing.T) {
			f := newAssetFixture(t)
			f.pack(t)
			path := filepath.Join(f.bundle, "manifest.json")
			manifest, err := jsonFile(path)
			if err != nil {
				t.Fatal(err)
			}
			manifest["patch_sha256"] = oldPatch
			if err := writeJSON(path, manifest); err != nil {
				t.Fatal(err)
			}
			if _, err := verifyAssets(f.bundle); err == nil {
				t.Fatal("pre-bootstrap preparation was admitted as current")
			}
		})
	}
}

func TestNativeExecuteAccessRetainsPermissionCause(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root execute access differs from unprivileged ownership")
	}
	f := newAssetFixture(t)
	f.pack(t)
	collector := filepath.Join(f.bundle, "mw-hotspot-collector")
	// Other execute bits do not grant the file owner execute access.
	if err := os.Chmod(collector, 0411); err != nil {
		t.Fatal(err)
	}
	digest, err := fileHash(filepath.Join(f.bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.Verify(f.bundle, digest, wire.Strict25); err != nil {
		t.Fatal("structural executable check rejected test control", err)
	}
	if _, err := verifyAssets(f.bundle); !errors.Is(err, unix.EACCES) {
		t.Fatal("native verification lost effective access denial", err)
	}
	if err := packAssets(collector, f.store, gadgetImagePrefix+f.digest, filepath.Join(f.root, "denied")); !errors.Is(err, unix.EACCES) {
		t.Fatal("native packing lost effective access denial", err)
	}
}

func TestNativeVerificationPreservesExecuteSyscallCauses(t *testing.T) {
	f := newAssetFixture(t)
	f.pack(t)
	for _, cause := range []error{unix.EACCES, unix.EPERM} {
		_, err := verifyAssetsWithAccess(f.bundle, func(path string, mode uint32) error {
			if path != filepath.Join(f.bundle, "mw-hotspot-collector") || mode != unix.X_OK {
				t.Fatal("wrong native execute check")
			}
			return cause
		})
		if !errors.Is(err, cause) {
			t.Fatal("native verification swallowed execute syscall cause", err)
		}
	}
}

func TestPackRejectsFixtureStaleWrongProfileAndInvalidPlatformBeforePublication(t *testing.T) {
	t.Run("positive-strict-and-observed", func(t *testing.T) {
		f := newAssetFixture(t)
		f.pack(t)
		if _, err := verifyAssets(f.bundle); err != nil {
			t.Fatalf("genuine stripped strict collector rejected: %v", err)
		}
		obs := newAssetFixture(t)
		if err := packProfileAssets(obs.collector, obs.store, gadgetImagePrefix+obs.digest, obs.bundle, wire.Observed25); err != nil {
			t.Fatalf("genuine stripped observed collector pack rejected: %v", err)
		}
		if _, err := verifyProfileAssets(obs.bundle, wire.Observed25, unix.Access); err != nil {
			t.Fatalf("genuine stripped observed collector verify rejected: %v", err)
		}
	})

	fixtureExe := filepath.Join(t.TempDir(), "fixture-elf")
	if err := os.WriteFile(fixtureExe, []byte("ELF fixture"), 0755); err != nil {
		t.Fatal(err)
	}

	staleOpts := defaultCollectorOptions()
	staleOpts.patch = strings.Repeat("a", 64)
	staleOpts.depPatch = staleOpts.patch

	wrongBuildPathOpts := defaultCollectorOptions()
	wrongBuildPathOpts.buildPkg = "cmd/other"

	strictOnlyOpts := defaultCollectorOptions()
	strictOnlyOpts.profiles = []string{string(wire.Strict25)}

	observedOnlyOpts := defaultCollectorOptions()
	observedOnlyOpts.profiles = []string{string(wire.Observed25)}

	noTrimpathOpts := defaultCollectorOptions()
	noTrimpathOpts.trimpath = false

	arm64Opts := defaultCollectorOptions()
	arm64Opts.goarch = "arm64"

	extraLocalOpts := defaultCollectorOptions()
	extraLocalOpts.extraLocalDep = true

	cases := []struct {
		name      string
		profile   wire.Profile
		collector string
	}{
		{"text-fixture", wire.Strict25, fixtureExe},
		{"wrong-build-path", wire.Strict25, buildTestCollector(t, wrongBuildPathOpts)},
		{"stale-patch", wire.Strict25, buildTestCollector(t, staleOpts)},
		{"strict-only-for-observed", wire.Observed25, buildTestCollector(t, strictOnlyOpts)},
		{"observed-only-for-strict", wire.Strict25, buildTestCollector(t, observedOnlyOpts)},
		{"missing-trimpath", wire.Strict25, buildTestCollector(t, noTrimpathOpts)},
		{"wrong-goarch", wire.Strict25, buildTestCollector(t, arm64Opts)},
		{"unverified-local-replace", wire.Strict25, buildTestCollector(t, extraLocalOpts)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAssetFixture(t)
			err := packProfileAssets(tc.collector, f.store, gadgetImagePrefix+f.digest, f.bundle, tc.profile)
			if err == nil {
				t.Fatalf("packProfileAssets admitted invalid collector %s", tc.name)
			}
			if _, statErr := os.Lstat(f.bundle); !os.IsNotExist(statErr) {
				t.Fatalf("failed pack published bundle for %s", tc.name)
			}
		})
	}
}
