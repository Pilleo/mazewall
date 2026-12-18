package merge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

// ArtifactsServer serves manifest-allowlisted merger artifacts strictly over loopback HTTP (`GET`/`HEAD`).
type ArtifactsServer struct {
	ln        net.Listener
	httpSrv   *http.Server
	outputDir string
}

func validateLoopbackAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return errors.New("artifacts listen address must not be empty")
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil || strings.TrimSpace(port) == "" {
		return fmt.Errorf("invalid artifacts listen address %q (expected host:port on loopback)", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, parseErr := netip.ParseAddr(host)
	if parseErr != nil || !ip.IsLoopback() || ip.IsUnspecified() {
		return fmt.Errorf("artifacts listen address %q must bind a loopback address (e.g. 127.0.0.1:9092)", addr)
	}
	return nil
}

// StartArtifactsServer binds addr (fail-closed loopback-only) and serves read-only merger artifacts.
func StartArtifactsServer(addr, outputDir string) (*ArtifactsServer, error) {
	if err := validateLoopbackAddr(addr); err != nil {
		return nil, err
	}
	if strings.TrimSpace(outputDir) == "" {
		return nil, errors.New("artifacts server requires non-empty outputDir")
	}
	ln, err := net.Listen("tcp", strings.TrimSpace(addr))
	if err != nil {
		return nil, fmt.Errorf("listen artifacts server %s: %w", addr, err)
	}

	s := &ArtifactsServer{
		ln:        ln,
		outputDir: outputDir,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/manifest.json", s.handleManifest)
	mux.HandleFunc("/v1/enrichment.json", s.handleEnrichmentJSON)
	mux.HandleFunc("/v1/export.tar.gz", s.handleExportTarGz)
	mux.HandleFunc("/v1/files/", s.handleFile)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return s, nil
}

// Addr returns the bound loopback TCP address string.
func (s *ArtifactsServer) Addr() string {
	return s.ln.Addr().String()
}

// Shutdown gracefully stops the HTTP artifacts server within ctx.
func (s *ArtifactsServer) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func allowGetOrHead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func (s *ArtifactsServer) writeArtifactResponse(w http.ResponseWriter, r *http.Request, relPath, contentType string) {
	data, err := ReadManifestArtifact(s.outputDir, relPath)
	if err != nil {
		if errors.Is(err, ErrArtifactNotAllowed) || errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "artifact read error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (s *ArtifactsServer) handleManifest(w http.ResponseWriter, r *http.Request) {
	if !allowGetOrHead(w, r) {
		return
	}
	s.writeArtifactResponse(w, r, ArtifactManifestFileName, "application/json; charset=utf-8")
}

func (s *ArtifactsServer) handleEnrichmentJSON(w http.ResponseWriter, r *http.Request) {
	if !allowGetOrHead(w, r) {
		return
	}
	s.writeArtifactResponse(w, r, "jvm-stack-enrichment.v1.json", "application/json; charset=utf-8")
}

func (s *ArtifactsServer) handleExportTarGz(w http.ResponseWriter, r *http.Request) {
	if !allowGetOrHead(w, r) {
		return
	}
	var buf bytes.Buffer
	if err := WriteExportTarGz(s.outputDir, &buf); err != nil {
		if errors.Is(err, ErrArtifactNotAllowed) || errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "export bundle error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="mw-kubescape-artifacts.tar.gz"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(buf.Bytes())
	}
}

func (s *ArtifactsServer) handleFile(w http.ResponseWriter, r *http.Request) {
	if !allowGetOrHead(w, r) {
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/v1/files/")
	ct := "application/octet-stream"
	switch {
	case strings.HasSuffix(rel, ".json"):
		ct = "application/json; charset=utf-8"
	case strings.HasSuffix(rel, ".yaml"), strings.HasSuffix(rel, ".yml"):
		ct = "application/yaml; charset=utf-8"
	}
	s.writeArtifactResponse(w, r, rel, ct)
}
