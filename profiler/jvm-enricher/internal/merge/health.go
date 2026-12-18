package merge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// MergerMetricsSnapshot captures point-in-time counters for the unprivileged merger.
type MergerMetricsSnapshot struct {
	ReconcilesTotal          uint64
	ReconcileErrorsTotal     uint64
	ProcessedDeltaFiles      uint64
	WorkloadsActive          uint64
	SBOBProfilesEmitted      uint64
	KubescapeWorkloadsJoined uint64
}

// HealthServer serves lightweight stdlib `/healthz`, `/readyz`, and `/metrics` endpoints.
type HealthServer struct {
	ln       net.Listener
	httpSrv  *http.Server
	ready    atomic.Bool
	healthy  atomic.Bool
	snapshot func() MergerMetricsSnapshot
}

// StartHealthServer binds addr and exposes unprivileged merger health and Prometheus metrics.
func StartHealthServer(addr string, snapshot func() MergerMetricsSnapshot) (*HealthServer, error) {
	if snapshot == nil {
		snapshot = func() MergerMetricsSnapshot { return MergerMetricsSnapshot{} }
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen merger observability %s: %w", addr, err)
	}
	s := &HealthServer{
		ln:       ln,
		snapshot: snapshot,
	}
	s.healthy.Store(true)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/metrics", s.handleMetrics)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		err := s.httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.SetHealthy(false)
			s.SetReady(false)
		}
	}()
	return s, nil
}

// Addr returns the bound TCP address string (useful with `:0` in tests).
func (s *HealthServer) Addr() string {
	return s.ln.Addr().String()
}

// SetReady sets `/readyz` readiness state.
func (s *HealthServer) SetReady(v bool) {
	s.ready.Store(v)
}

// SetHealthy sets `/healthz` liveness state (also gates `/readyz`).
func (s *HealthServer) SetHealthy(v bool) {
	s.healthy.Store(v)
}

// Shutdown gracefully stops the HTTP server within ctx.
func (s *HealthServer) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func (s *HealthServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if !s.healthy.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("unhealthy\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *HealthServer) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if !s.healthy.Load() || !s.ready.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
}

func (s *HealthServer) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	snap := s.snapshot()
	var b strings.Builder

	b.WriteString("# HELP mw_merger_reconciles_total Completed merger reconciliation passes.\n")
	b.WriteString("# TYPE mw_merger_reconciles_total counter\n")
	fmt.Fprintf(&b, "mw_merger_reconciles_total %d\n", snap.ReconcilesTotal)

	b.WriteString("# HELP mw_merger_reconcile_errors_total Failed merger reconciliation passes.\n")
	b.WriteString("# TYPE mw_merger_reconcile_errors_total counter\n")
	fmt.Fprintf(&b, "mw_merger_reconcile_errors_total %d\n", snap.ReconcileErrorsTotal)

	b.WriteString("# HELP mw_merger_processed_delta_files Retained delta files processed by merger.\n")
	b.WriteString("# TYPE mw_merger_processed_delta_files gauge\n")
	fmt.Fprintf(&b, "mw_merger_processed_delta_files %d\n", snap.ProcessedDeltaFiles)

	b.WriteString("# HELP mw_merger_workloads_active Active workload partitions in latest enrichment output.\n")
	b.WriteString("# TYPE mw_merger_workloads_active gauge\n")
	fmt.Fprintf(&b, "mw_merger_workloads_active %d\n", snap.WorkloadsActive)

	b.WriteString("# HELP mw_merger_sbob_profiles_emitted Isolated SBOB 0.4.0 profiles emitted in latest pass.\n")
	b.WriteString("# TYPE mw_merger_sbob_profiles_emitted gauge\n")
	fmt.Fprintf(&b, "mw_merger_sbob_profiles_emitted %d\n", snap.SBOBProfilesEmitted)

	b.WriteString("# HELP mw_merger_kubescape_workloads_joined Active JVM workloads joined against live Kubescape storage profiles.\n")
	b.WriteString("# TYPE mw_merger_kubescape_workloads_joined gauge\n")
	fmt.Fprintf(&b, "mw_merger_kubescape_workloads_joined %d\n", snap.KubescapeWorkloadsJoined)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
