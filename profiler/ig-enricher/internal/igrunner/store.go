package igrunner

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	orasoci "oras.land/oras-go/v2/content/oci"
)

const embeddedImageName = "mw-jvm-syscalls"

// embeddedStore unpacks the embedded OCI archive into a confined temporary
// directory (0700) so IG's runtime/local loads the gadget with zero runtime
// Docker or ~/.ig dependency.
type embeddedStore struct {
	dir       string
	store     *orasoci.ReadOnlyStore
	reference string
}

func openEmbeddedStore(tarBytes []byte) (*embeddedStore, error) {
	if len(tarBytes) == 0 {
		return nil, errors.New("embedded gadget OCI archive is empty")
	}
	dir, err := os.MkdirTemp("", "mw-ig-gadget-*")
	if err != nil {
		return nil, fmt.Errorf("create temp gadget store: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("chmod temp gadget store: %w", err)
	}
	if err := extractTarSafe(dir, tarBytes); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("extract embedded gadget archive: %w", err)
	}
	store, err := orasoci.NewFromFS(context.Background(), os.DirFS(dir))
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("open embedded OCI store: %w", err)
	}
	ref, err := resolveFirstManifestRef(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return &embeddedStore{
		dir:       dir,
		store:     store,
		reference: ref,
	}, nil
}

func (e *embeddedStore) Close() {
	if e != nil && e.dir != "" {
		_ = os.RemoveAll(e.dir)
	}
}

func (e *embeddedStore) Target() pinnedTarget {
	return pinnedTarget{
		ReadOnlyStore: e.store,
		reference:     e.reference,
	}
}

func (e *embeddedStore) Reference() string {
	return e.reference
}

// pinnedTarget adapts IG's full image reference ("name@sha256:...") to ORAS's
// digest-only resolution while keeping all blob fetches in the embedded store.
type pinnedTarget struct {
	*orasoci.ReadOnlyStore
	reference string
}

func (p pinnedTarget) Resolve(ctx context.Context, reference string) (ocispec.Descriptor, error) {
	if reference != p.reference && reference != "ghcr.io/inspektor-gadget/gadget/"+p.reference {
		return ocispec.Descriptor{}, fmt.Errorf("unexpected gadget image reference %q", reference)
	}
	_, hash, ok := strings.Cut(reference, "@")
	if !ok {
		return ocispec.Descriptor{}, errors.New("gadget image reference lacks digest")
	}
	d := digest.Digest(hash)
	if err := d.Validate(); err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("invalid gadget digest %q: %w", hash, err)
	}
	desc, err := p.ReadOnlyStore.Resolve(ctx, hash)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	if desc.Digest.String() != hash {
		return ocispec.Descriptor{}, errors.New("resolved gadget digest mismatch")
	}
	return desc, nil
}

func resolveFirstManifestRef(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return "", fmt.Errorf("read embedded index.json: %w", err)
	}
	var idx ocispec.Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		return "", fmt.Errorf("parse embedded index.json: %w", err)
	}
	if len(idx.Manifests) == 0 {
		return "", errors.New("embedded OCI index contains no manifests")
	}
	chosen := idx.Manifests[0]
	if len(idx.Manifests) > 1 {
		found := false
		for _, m := range idx.Manifests {
			if m.Annotations["org.opencontainers.image.title"] == embeddedImageName {
				chosen = m
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("embedded OCI index does not contain manifest titled %q", embeddedImageName)
		}
	}
	d := chosen.Digest
	if err := d.Validate(); err != nil {
		return "", fmt.Errorf("invalid embedded manifest digest: %w", err)
	}
	return embeddedImageName + "@" + d.String(), nil
}

func extractTarSafe(destDir string, tarBytes []byte) error {
	cleanRoot := filepath.Clean(destDir)
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		rel := filepath.Clean(hdr.Name)
		if rel == "." || rel == "" {
			continue
		}
		if filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
			return fmt.Errorf("refusing unsafe tar path %q", hdr.Name)
		}
		target := filepath.Join(cleanRoot, rel)
		if !strings.HasPrefix(target, cleanRoot+string(filepath.Separator)) {
			return fmt.Errorf("tar path escapes destination: %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		}
	}
}
