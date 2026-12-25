package otelwire

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"io.mazewall/enricher-core/schema"
)

const (
	correlationTimeout     = 800 * time.Millisecond
	recoveryTimeout        = 50 * time.Millisecond
	negativeCacheTTL       = 2 * time.Second
	maxNegativeEntries     = 1024
	maxCorrelationEntries  = 16384
	maxCorrelationWaiters  = 2048
	upstreamTraceCacheSize = 8 + 3072*8 // u32 pid + u32 tid + u64 frame_data[3072]
)

var (
	ErrTaskIdentityMismatch = errors.New("correlation task pid/tid mismatch")
	ErrWaiterBudgetExceeded = errors.New("correlation waiter capacity exceeded")
)

// ResolveStatus classifies the outcome of resolving a BPF event correlation ID.
type ResolveStatus string

const (
	StatusResolved          ResolveStatus = "resolved"
	StatusColdUnready       ResolveStatus = "cold_unready"
	StatusDefinitionTimeout ResolveStatus = "definition_timeout"
	StatusTaskMismatch      ResolveStatus = "task_mismatch"
	StatusErrorStack        ResolveStatus = "error_stack"
)

// StackFrame aliases schema.StackFrame to keep schema types dependency-free.
type StackFrame = schema.StackFrame

// JVMScope aliases schema.JVMScope.
type JVMScope = schema.JVMScope

// CanonicalStackID returns a deterministic SHA-256 over ordered typed frames and JVM identity.
func CanonicalStackID(scope JVMScope, frames []StackFrame) (string, error) {
	return schema.CanonicalStackID(scope, frames)
}

type CorrelatedEntry struct {
	PID    uint32
	TID    uint32
	Frames []StackFrame
}

type correlationWaiter struct {
	ch   chan struct{}
	refs int
}

// CacheIterator abstracts ebpf.Map.Iterate for unit testing.
type CacheIterator interface {
	Next(keyOut, valueOut interface{}) bool
	Err() error
}

// ReferenceCache abstracts OTel's stack_cache2correlation_id BPF LRU hash map.
type ReferenceCache interface {
	Type() ebpf.MapType
	KeySize() uint32
	ValueSize() uint32
	EntryLimit() uint32
	Iterator() CacheIterator
	Lookup(key []byte) (uint64, error)
	Delete(key []byte) error
}

type nativeReferenceCache struct{ m *ebpf.Map }

func (c nativeReferenceCache) Type() ebpf.MapType  { return c.m.Type() }
func (c nativeReferenceCache) KeySize() uint32     { return c.m.KeySize() }
func (c nativeReferenceCache) ValueSize() uint32   { return c.m.ValueSize() }
func (c nativeReferenceCache) EntryLimit() uint32  { return c.m.MaxEntries() }
func (c nativeReferenceCache) Iterator() CacheIterator {
	return c.m.Iterate()
}
func (c nativeReferenceCache) Lookup(key []byte) (uint64, error) {
	var id uint64
	err := c.m.Lookup(key, &id)
	return id, err
}
func (c nativeReferenceCache) Delete(key []byte) error { return c.m.Delete(key) }

// CorrelationStore stores bounded correlation_id -> stack definitions with fast
// (pid, tid) validation and 2-cycle BPF-synced pruning.
type CorrelationStore struct {
	maxEntries int
	maxWaiters int
	nowBootNS  func() (uint64, error)

	mu             sync.Mutex
	entries        map[uint64]CorrelatedEntry
	order          []uint64
	waiters        map[uint64]*correlationWaiter
	pruneCandidate map[uint64]bool
	negCache       map[uint64]time.Time
}

func NewCorrelationStore() *CorrelationStore {
	return &CorrelationStore{
		maxEntries:     maxCorrelationEntries,
		maxWaiters:     maxCorrelationWaiters,
		nowBootNS:      readClockBoottimeNS,
		entries:        make(map[uint64]CorrelatedEntry),
		waiters:        make(map[uint64]*correlationWaiter),
		pruneCandidate: make(map[uint64]bool),
		negCache:       make(map[uint64]time.Time),
	}
}

func readClockBoottimeNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec), nil
}

// Store records a stack definition from OTel's TraceReporter and wakes any waiters.
func (s *CorrelationStore) Store(correlationID uint64, pid, tid uint32, frames []StackFrame) error {
	if correlationID == 0 {
		return nil
	}
	owned := slices.Clone(frames)

	s.mu.Lock()
	defer s.mu.Unlock()

	if prev, exists := s.entries[correlationID]; exists {
		if prev.PID != pid || prev.TID != tid {
			if w, ok := s.waiters[correlationID]; ok {
				close(w.ch)
				delete(s.waiters, correlationID)
			}
			return fmt.Errorf("%w: cached (%d,%d) != incoming (%d,%d)", ErrTaskIdentityMismatch, prev.PID, prev.TID, pid, tid)
		}
		s.entries[correlationID] = CorrelatedEntry{PID: pid, TID: tid, Frames: owned}
	} else {
		for len(s.entries) >= s.maxEntries && len(s.order) > 0 {
			evict := s.order[0]
			s.order = s.order[1:]
			delete(s.entries, evict)
			delete(s.pruneCandidate, evict)
		}
		s.entries[correlationID] = CorrelatedEntry{PID: pid, TID: tid, Frames: owned}
		s.order = append(s.order, correlationID)
	}
	delete(s.negCache, correlationID)

	if w, ok := s.waiters[correlationID]; ok {
		close(w.ch)
		delete(s.waiters, correlationID)
	}
	return nil
}

// LookupOrWait resolves a correlation ID immediately or waits up to adaptive 800ms.
// If an entry arrives (or is cached) with a mismatched (pid, tid), it fails fast.
func (s *CorrelationStore) LookupOrWait(
	ctx context.Context,
	correlationID uint64,
	pid, tid uint32,
	eventBootNS uint64,
) ([]StackFrame, ResolveStatus, error) {
	if correlationID == 0 {
		return nil, StatusColdUnready, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, StatusDefinitionTimeout, err
	}

	s.mu.Lock()
	if entry, ok := s.entries[correlationID]; ok {
		s.mu.Unlock()
		return validateEntryTask(entry, pid, tid)
	}
	if exp, ok := s.negCache[correlationID]; ok {
		if time.Now().Before(exp) {
			s.mu.Unlock()
			return nil, StatusDefinitionTimeout, nil
		}
		delete(s.negCache, correlationID)
	}
	w, exists := s.waiters[correlationID]
	if !exists {
		if len(s.waiters) >= s.maxWaiters {
			s.mu.Unlock()
			return nil, StatusDefinitionTimeout, ErrWaiterBudgetExceeded
		}
		w = &correlationWaiter{ch: make(chan struct{})}
		s.waiters[correlationID] = w
	}
	w.refs++
	s.mu.Unlock()

	timeout, err := s.remainingBudget(eventBootNS)
	if err != nil {
		s.releaseWaiter(correlationID, w)
		return nil, StatusDefinitionTimeout, err
	}
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		select {
		case <-w.ch:
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
	}

	s.mu.Lock()
	if cur, ok := s.waiters[correlationID]; ok && cur == w {
		cur.refs--
		if cur.refs == 0 {
			delete(s.waiters, correlationID)
		}
	}
	entry, ok := s.entries[correlationID]
	s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, StatusDefinitionTimeout, err
	}
	if !ok {
		s.mu.Lock()
		if len(s.negCache) < maxNegativeEntries {
			s.negCache[correlationID] = time.Now().Add(negativeCacheTTL)
		}
		s.mu.Unlock()
		return nil, StatusDefinitionTimeout, nil
	}
	return validateEntryTask(entry, pid, tid)
}

func validateEntryTask(entry CorrelatedEntry, pid, tid uint32) ([]StackFrame, ResolveStatus, error) {
	if entry.PID != pid || entry.TID != tid {
		return nil, StatusTaskMismatch, fmt.Errorf("%w: entry (%d,%d) != event (%d,%d)", ErrTaskIdentityMismatch, entry.PID, entry.TID, pid, tid)
	}
	for i := range entry.Frames {
		if entry.Frames[i].ErrorFrame {
			return entry.Frames, StatusErrorStack, nil
		}
	}
	return entry.Frames, StatusResolved, nil
}

func (s *CorrelationStore) remainingBudget(eventBootNS uint64) (time.Duration, error) {
	if eventBootNS == 0 {
		return correlationTimeout, nil
	}
	nowBoot, err := s.nowBootNS()
	if err != nil {
		return 0, err
	}
	if nowBoot < eventBootNS {
		return 0, nil
	}
	elapsed := time.Duration(nowBoot - eventBootNS)
	if elapsed >= correlationTimeout {
		return 0, nil
	}
	return correlationTimeout - elapsed, nil
}

func (s *CorrelationStore) releaseWaiter(id uint64, waiter *correlationWaiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.waiters[id]; ok && cur == waiter {
		cur.refs--
		if cur.refs == 0 {
			delete(s.waiters, id)
		}
	}
}

// RecoverReference performs bounded lookup/invalidation on OTel's stack_cache2correlation_id
// map when a non-zero correlationID times out without a definition.
func (s *CorrelationStore) RecoverReference(ctx context.Context, cache ReferenceCache, correlationID uint64, pid, tid uint32) (bool, error) {
	if cache == nil || correlationID == 0 || pid == 0 || tid == 0 {
		return false, nil
	}
	if cache.Type() != ebpf.LRUHash || cache.KeySize() != upstreamTraceCacheSize || cache.ValueSize() != 8 {
		return false, fmt.Errorf("unexpected stack cache ABI: type=%s key=%d val=%d", cache.Type(), cache.KeySize(), cache.ValueSize())
	}

	rctx, cancel := context.WithTimeout(ctx, recoveryTimeout)
	defer cancel()

	// Check if definition arrived right before scan.
	s.mu.Lock()
	if entry, ok := s.entries[correlationID]; ok {
		s.mu.Unlock()
		if entry.PID != pid || entry.TID != tid {
			return false, ErrTaskIdentityMismatch
		}
		return false, nil
	}
	s.mu.Unlock()

	iter := cache.Iterator()
	var key, candidate []byte
	var id uint64
	var scanned uint32
	for iter.Next(&key, &id) {
		scanned++
		if scanned&63 == 0 {
			if err := rctx.Err(); err != nil {
				return false, err
			}
		}
		if len(key) < 8 {
			continue
		}
		kpid := binary.NativeEndian.Uint32(key[0:4])
		ktid := binary.NativeEndian.Uint32(key[4:8])
		if id == correlationID && kpid == pid && ktid == tid {
			candidate = slices.Clone(key)
			break
		}
	}
	if err := iter.Err(); err != nil {
		return false, err
	}
	if candidate == nil {
		return false, nil
	}
	current, err := cache.Lookup(candidate)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if current != correlationID {
		return false, nil
	}
	if err := cache.Delete(candidate); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Prune removes correlation entries absent from OTel's BPF LRU map for 2 consecutive cycles.
func (s *CorrelationStore) Prune(activeBPF map[uint64]bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	pruned := 0
	for id := range s.pruneCandidate {
		if activeBPF[id] {
			continue
		}
		if _, exists := s.entries[id]; exists {
			delete(s.entries, id)
			pruned++
		}
	}

	nextCandidates := make(map[uint64]bool)
	for id := range s.entries {
		if !activeBPF[id] {
			nextCandidates[id] = true
		}
	}
	s.pruneCandidate = nextCandidates
	if pruned > 0 {
		compacted := s.order[:0]
		for _, id := range s.order {
			if _, exists := s.entries[id]; exists {
				compacted = append(compacted, id)
			}
		}
		s.order = compacted
	}
	return pruned
}
