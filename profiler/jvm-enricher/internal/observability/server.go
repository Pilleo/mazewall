package observability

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

// MetricsSnapshot captures a point-in-time view of collector pipeline, BPF, and delta counters.
type MetricsSnapshot struct {
	EventsResolved          uint64
	EventsColdUnready       uint64
	EventsDefinitionTimeout uint64
	EventsTaskMismatch      uint64
	EventsErrorStack        uint64
	RingbufDrops            uint64
	EnrichmentQueueDropped  uint64
	CooldownSkipped         uint64
	TraceCacheRecoveries    uint64
	ActiveTargets           int
	UnpinnedRejections      uint64
	DeltaFlushes            uint64
	TruncatedCategories     uint64
	GCEvictedFiles          uint64
}

// Server exposes optional stdlib `/healthz`, `/readyz`, and Prometheus text `/metrics` endpoints.
type Server struct {
	ln       net.Listener
	httpSrv  *http.Server
	ready    atomic.Bool
	fatal    atomic.Bool
	snapshot func() MetricsSnapshot
}

// Start binds an explicit HTTP listener on addr and serves /healthz, /readyz, and /metrics.
func Start(addr string, snapshot func() MetricsSnapshot) (*Server, error) {
	if snapshot == nil {
		snapshot = func() MetricsSnapshot { return MetricsSnapshot{} }
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen observability %s: %w", addr, err)
	}
	s := &Server{
		ln:       ln,
		snapshot: snapshot,
	}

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
			s.SetFatal(true)
		}
	}()
	return s, nil
}

// Addr returns the bound TCP address string (useful with :0 in tests).
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// SetReady toggles /readyz readiness while no fatal error is active.
func (s *Server) SetReady(v bool) {
	s.ready.Store(v)
}

// SetFatal transitions both /healthz and /readyz to 503 Service Unavailable.
func (s *Server) SetFatal(v bool) {
	s.fatal.Store(v)
}

// Shutdown gracefully stops the HTTP server within ctx.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if s.fatal.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("fatal\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if s.fatal.Load() || !s.ready.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	snap := s.snapshot()
	var b strings.Builder

	b.WriteString("# HELP mw_jvm_events_total Total syscall enrichment events by resolution status.\n")
	b.WriteString("# TYPE mw_jvm_events_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_events_total{status=\"resolved\"} %d\n", snap.EventsResolved)
	fmt.Fprintf(&b, "mw_jvm_events_total{status=\"cold_unready\"} %d\n", snap.EventsColdUnready)
	fmt.Fprintf(&b, "mw_jvm_events_total{status=\"definition_timeout\"} %d\n", snap.EventsDefinitionTimeout)
	fmt.Fprintf(&b, "mw_jvm_events_total{status=\"task_mismatch\"} %d\n", snap.EventsTaskMismatch)
	fmt.Fprintf(&b, "mw_jvm_events_total{status=\"error_stack\"} %d\n", snap.EventsErrorStack)

	b.WriteString("# HELP mw_jvm_ringbuf_drops_total Total BPF reserve failures, ringbuf reader errors, and worker queue drops.\n")
	b.WriteString("# TYPE mw_jvm_ringbuf_drops_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_ringbuf_drops_total %d\n", snap.RingbufDrops)

	b.WriteString("# HELP mw_jvm_enrichment_queue_dropped_total Events dropped by full userspace enrichment queue.\n")
	b.WriteString("# TYPE mw_jvm_enrichment_queue_dropped_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_enrichment_queue_dropped_total %d\n", snap.EnrichmentQueueDropped)

	b.WriteString("# HELP mw_jvm_cooldown_skipped_total Events suppressed by per-(cgroup, syscall) BPF token-bucket cooldown.\n")
	b.WriteString("# TYPE mw_jvm_cooldown_skipped_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_cooldown_skipped_total %d\n", snap.CooldownSkipped)

	b.WriteString("# HELP mw_jvm_trace_cache_recoveries_total Bounded OTel StackCacheMap fallback recoveries.\n")
	b.WriteString("# TYPE mw_jvm_trace_cache_recoveries_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_trace_cache_recoveries_total %d\n", snap.TraceCacheRecoveries)

	b.WriteString("# HELP mw_jvm_active_targets Currently enrolled pinned JVM targets.\n")
	b.WriteString("# TYPE mw_jvm_active_targets gauge\n")
	fmt.Fprintf(&b, "mw_jvm_active_targets %d\n", snap.ActiveTargets)

	b.WriteString("# HELP mw_jvm_unpinned_rejections_total Discovered or requested JVMs rejected by fail-closed allowlist.\n")
	b.WriteString("# TYPE mw_jvm_unpinned_rejections_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_unpinned_rejections_total %d\n", snap.UnpinnedRejections)

	b.WriteString("# HELP mw_jvm_delta_flushes_total Completed atomic delta window flushes.\n")
	b.WriteString("# TYPE mw_jvm_delta_flushes_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_delta_flushes_total %d\n", snap.DeltaFlushes)

	b.WriteString("# HELP mw_jvm_truncated_categories_total Window category quota saturations observed across containers.\n")
	b.WriteString("# TYPE mw_jvm_truncated_categories_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_truncated_categories_total %d\n", snap.TruncatedCategories)

	b.WriteString("# HELP mw_jvm_gc_evicted_files_total Old delta files evicted due to retention caps.\n")
	b.WriteString("# TYPE mw_jvm_gc_evicted_files_total counter\n")
	fmt.Fprintf(&b, "mw_jvm_gc_evicted_files_total %d\n", snap.GCEvictedFiles)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
