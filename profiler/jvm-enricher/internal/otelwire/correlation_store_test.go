package otelwire

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

type fakeMapIter struct {
	keys []byte
	vals []uint64
	idx  int
}

func (it *fakeMapIter) Next(keyOut, valueOut interface{}) bool {
	if it.idx >= len(it.vals) {
		return false
	}
	k := keyOut.(*[]byte)
	*k = it.keys[it.idx*upstreamTraceCacheSize : (it.idx+1)*upstreamTraceCacheSize]
	v := valueOut.(*uint64)
	*v = it.vals[it.idx]
	it.idx++
	return true
}

func (it *fakeMapIter) Err() error { return nil }

type fakeScanRefCache struct {
	keys    []byte
	vals    []uint64
	deleted bool
}

func (c *fakeScanRefCache) Type() ebpf.MapType  { return ebpf.LRUHash }
func (c *fakeScanRefCache) KeySize() uint32     { return upstreamTraceCacheSize }
func (c *fakeScanRefCache) ValueSize() uint32   { return 8 }
func (c *fakeScanRefCache) EntryLimit() uint32  { return 1024 }
func (c *fakeScanRefCache) Iterator() CacheIterator {
	return &fakeMapIter{keys: c.keys, vals: c.vals}
}
func (c *fakeScanRefCache) Lookup(_ []byte) (uint64, error) {
	return c.vals[len(c.vals)-1], nil
}
func (c *fakeScanRefCache) Delete(_ []byte) error {
	c.deleted = true
	return nil
}

func TestCorrelationStoreWakesWaiterOnMismatchAndNegCachesTimeout(t *testing.T) {
	store := NewCorrelationStore()
	if err := store.Store(42, 100, 101, []StackFrame{{FunctionName: "App.a"}}); err != nil {
		t.Fatal(err)
	}

	// Simulate an active waiter on 42 (rare race when cached entry exists) and mismatch Store waking it immediately.
	ch := make(chan struct{})
	store.mu.Lock()
	store.waiters[42] = &correlationWaiter{ch: ch, refs: 1}
	store.mu.Unlock()

	err := store.Store(42, 200, 201, []StackFrame{{FunctionName: "App.b"}})
	if !errors.Is(err, ErrTaskIdentityMismatch) {
		t.Fatalf("expected ErrTaskIdentityMismatch, got %v", err)
	}
	select {
	case <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("waiter channel was not closed on ErrTaskIdentityMismatch")
	}

	// Negative cache returns StatusDefinitionTimeout immediately on repeat hit after timeout.
	_, status1, err := store.LookupOrWait(context.Background(), 99, 10, 11, 1)
	if err != nil || status1 != StatusDefinitionTimeout {
		t.Fatalf("first lookup got status=%s err=%v", status1, err)
	}
	start := time.Now()
	_, status2, err := store.LookupOrWait(context.Background(), 99, 10, 11, 0)
	if err != nil || status2 != StatusDefinitionTimeout {
		t.Fatalf("second lookup got status=%s err=%v", status2, err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("negative cache failed to short-circuit: took %v", elapsed)
	}
}

func TestCorrelationStoreRecoverReferenceScansPast512(t *testing.T) {
	const n = 600
	keys := make([]byte, n*upstreamTraceCacheSize)
	vals := make([]uint64, n)
	for i := 0; i < n; i++ {
		off := i * upstreamTraceCacheSize
		keys[off] = 55   // pid = 55 (little endian)
		keys[off+4] = 66 // tid = 66
		vals[i] = uint64(i + 1)
	}
	cache := &fakeScanRefCache{keys: keys, vals: vals}
	store := NewCorrelationStore()
	removed, err := store.RecoverReference(context.Background(), cache, 600, 55, 66)
	if err != nil || !removed || !cache.deleted {
		t.Fatalf("expected entry 600 to be recovered and deleted: removed=%v deleted=%v err=%v", removed, cache.deleted, err)
	}
}
