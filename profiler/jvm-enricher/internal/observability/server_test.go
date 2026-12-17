package observability

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHealthzReadyzMetricsAndShutdown(t *testing.T) {
	snap := MetricsSnapshot{
		EventsResolved:          42,
		EventsColdUnready:       3,
		EventsDefinitionTimeout: 1,
		EventsTaskMismatch:      2,
		EventsErrorStack:        4,
		RingbufDrops:            5,
		EnrichmentQueueDropped:  2,
		CooldownSkipped:         19,
		TraceCacheRecoveries:    6,
		ActiveTargets:           3,
		UnpinnedRejections:      1,
		DeltaFlushes:            4,
		TruncatedCategories:     1,
		GCEvictedFiles:          7,
	}

	srv, err := Start("127.0.0.1:0", func() MetricsSnapshot { return snap })
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	baseURL := "http://" + srv.Addr()
	client := &http.Client{Timeout: 2 * time.Second}

	// Initially healthz=200 and readyz=503.
	if code, _ := mustGet(t, client, baseURL+"/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz expected 200, got %d", code)
	}
	if code, _ := mustGet(t, client, baseURL+"/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz expected 503 before ready, got %d", code)
	}

	// Flip ready -> readyz=200.
	srv.SetReady(true)
	if code, _ := mustGet(t, client, baseURL+"/readyz"); code != http.StatusOK {
		t.Fatalf("/readyz expected 200 after ready, got %d", code)
	}

	// Verify /metrics renders expected Prometheus lines.
	code, body := mustGet(t, client, baseURL+"/metrics")
	if code != http.StatusOK {
		t.Fatalf("/metrics expected 200, got %d", code)
	}
	wantLines := []string{
		`mw_jvm_events_total{status="resolved"} 42`,
		`mw_jvm_events_total{status="cold_unready"} 3`,
		`mw_jvm_events_total{status="definition_timeout"} 1`,
		`mw_jvm_events_total{status="task_mismatch"} 2`,
		`mw_jvm_events_total{status="error_stack"} 4`,
		`mw_jvm_ringbuf_drops_total 5`,
		`mw_jvm_enrichment_queue_dropped_total 2`,
		`mw_jvm_cooldown_skipped_total 19`,
		`mw_jvm_trace_cache_recoveries_total 6`,
		`mw_jvm_active_targets 3`,
		`mw_jvm_unpinned_rejections_total 1`,
		`mw_jvm_delta_flushes_total 4`,
		`mw_jvm_truncated_categories_total 1`,
		`mw_jvm_gc_evicted_files_total 7`,
	}
	for _, want := range wantLines {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics missing %q in:\n%s", want, body)
		}
	}

	// Fatal error -> both healthz and readyz become 503.
	srv.SetFatal(true)
	if code, _ := mustGet(t, client, baseURL+"/healthz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/healthz expected 503 on fatal, got %d", code)
	}
	if code, _ := mustGet(t, client, baseURL+"/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz expected 503 on fatal, got %d", code)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
}

func mustGet(t *testing.T, client *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s body failed: %v", url, err)
	}
	return resp.StatusCode, string(raw)
}
