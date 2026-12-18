package discovery

import (
	"context"
	"errors"
	"sync"
	"testing"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/preflight"
)

type noopRegistrar struct{}

func (noopRegistrar) EnrollTarget(allowlist.AdmittedTarget) error { return nil }
func (noopRegistrar) RemoveTarget(uint32) error                   { return nil }

func TestScannerStopPreventsConcurrentWaitGroupAddAndPreservesMonotonicRejections(t *testing.T) {
	s := NewScanner(&allowlist.Allowlist{}, preflight.HostInfo{}, noopRegistrar{}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Fire concurrent NotifyExec calls while calling Stop/Wait to ensure
	// sync.WaitGroup.Add never races with Wait() under -race.
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(pid uint32) {
			defer wg.Done()
			s.NotifyExec(ctx, pid, uint64(pid))
		}(uint32(100000 + i))
	}
	s.Stop()
	cancel()
	s.Wait()
	wg.Wait()

	// TotalRejections must be monotonic across record/evict cycles even as the
	// active rejection map drops exited PIDs.
	s.recordRejection(42, 10, "unpinned_jvm", errors.New("test rejection 1"))
	s.recordRejection(43, 11, "unpinned_jvm", errors.New("test rejection 2"))
	if got := s.TotalRejections(); got != 2 {
		t.Fatalf("TotalRejections after 2 rejections = %d, want 2", got)
	}
	// Duplicate identical rejection for the same (pid, ticks) does not inflate the counter.
	s.recordRejection(42, 10, "unpinned_jvm", errors.New("test rejection 1"))
	if got := s.TotalRejections(); got != 2 {
		t.Fatalf("TotalRejections after duplicate = %d, want 2", got)
	}
	// Removing pid 42 from the rejected map (e.g. via PID exit) preserves monotonic counter.
	s.mu.Lock()
	delete(s.rejected, 42)
	s.mu.Unlock()
	if got := s.TotalRejections(); got != 2 {
		t.Fatalf("TotalRejections after eviction = %d, want 2", got)
	}
}

func TestEvictPIDRespectsStartTicksGuard(t *testing.T) {
	s := NewScanner(&allowlist.Allowlist{}, preflight.HostInfo{}, noopRegistrar{}, nil)
	s.mu.Lock()
	s.active[77] = ActiveTarget{
		Target: allowlist.AdmittedTarget{PID: 77, StartTicks: 999},
	}
	s.mu.Unlock()

	// Mismatched expectedOldTicks (PID reused) must NOT evict the newer target.
	if err := s.evictPID(77, 111); err != nil {
		t.Fatalf("evictPID mismatch returned error: %v", err)
	}
	s.mu.Lock()
	_, stillActive := s.active[77]
	s.mu.Unlock()
	if !stillActive {
		t.Fatalf("expected PID 77 with newer ticks=999 to survive old ticks=111 eviction")
	}

	// Matching expectedOldTicks must evict cleanly.
	if err := s.evictPID(77, 999); err != nil {
		t.Fatalf("evictPID exact match failed: %v", err)
	}
	s.mu.Lock()
	_, stillActive = s.active[77]
	s.mu.Unlock()
	if stillActive {
		t.Fatalf("expected PID 77 to be evicted on matching ticks=999")
	}
}
