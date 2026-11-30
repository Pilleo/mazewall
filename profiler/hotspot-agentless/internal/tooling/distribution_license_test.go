package tooling

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDistributionCopiesInternalBridgeSourceAndRequiresLicense(t *testing.T) {
	const bridge = "internal/bridge"
	root := t.TempDir()
	for _, member := range []string{bridge + "/LICENSE", bridge + "/wire/decoder.go", bridge + "/bundle/verify.go"} {
		content, err := os.ReadFile(filepath.Join("../..", member))
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(root, member)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, content, 0644); err != nil {
			t.Fatal(err)
		}
	}

	destination := filepath.Join(t.TempDir(), "mazewall-hotspot")
	if err := copyCollectorSourceTree(root, destination); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"LICENSE", "wire/decoder.go", "bundle/verify.go"} {
		path := filepath.Join(bridge, member)
		want, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(destination, path))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("archived bridge member %s differs: %v", member, err)
		}
	}
	if err := os.Remove(filepath.Join(root, bridge, "LICENSE")); err != nil {
		t.Fatal(err)
	}
	if err := copyCollectorSourceTree(root, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("accepted collector source without an internal bridge license")
	}
}
