package otelwire

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func TestDecodeEventExactLayout(t *testing.T) {
	if _, err := DecodeEvent(make([]byte, EventSize-1)); err == nil {
		t.Fatal("expected error for truncated ringbuf event")
	}
	buf := make([]byte, EventSize)
	le := binary.LittleEndian
	le.PutUint64(buf[0:8], 123456)
	le.PutUint64(buf[8:16], 99)
	le.PutUint64(buf[16:24], 777)
	le.PutUint64(buf[24:32], 42)
	le.PutUint32(buf[40:44], 1001)
	le.PutUint32(buf[44:48], 1002)
	le.PutUint32(buf[52:56], 437)
	le.PutUint16(buf[56:58], uint16(EventOpenat2))
	le.PutUint16(buf[58:60], FlagPathTruncated)

	// Open payload at offset 64
	le.PutUint32(buf[64:68], uint32(^uint32(99))) // -100 AT_FDCWD
	le.PutUint64(buf[72:80], 0x80000)
	le.PutUint64(buf[80:88], 0x18)
	copy(buf[88:344], "/etc/ssl/certs/ca-certificates.crt\x00")

	ev, err := DecodeEvent(buf)
	if err != nil {
		t.Fatalf("DecodeEvent failed: %v", err)
	}
	if ev.Kind != EventOpenat2 || ev.TGID != 1001 || ev.TID != 1002 || ev.CorrelationID != 42 {
		t.Fatalf("unexpected decoded header: %+v", ev)
	}
	if ev.DirFD != -100 || ev.OpenFlags != 0x80000 || ev.OpenResolve != 0x18 || ev.Path != "/etc/ssl/certs/ca-certificates.crt" {
		t.Fatalf("unexpected decoded payload: %+v", ev)
	}
}

func TestDecodeNetEventsIPv4MappedIPv6PortZeroAndAbstractUnix(t *testing.T) {
	le := binary.LittleEndian

	// 1. Bind IPv4-mapped IPv6 ::ffff:10.0.0.5 on port 0, TCP
	buf6 := make([]byte, EventSize)
	le.PutUint16(buf6[56:58], uint16(EventBind))
	p6 := buf6[64:384]
	le.PutUint16(p6[0:2], afInet6)
	le.PutUint16(p6[2:4], sockStream)
	le.PutUint16(p6[4:6], ipprotoTCP)
	binary.BigEndian.PutUint16(p6[6:8], 0)
	copy(p6[16:32], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 5})
	ev6, err := DecodeEvent(buf6)
	if err != nil {
		t.Fatalf("DecodeEvent net6 failed: %v", err)
	}
	if ev6.NetProto != "tcp" || ev6.NetAddr != "10.0.0.5" || !ev6.NetHasPort || ev6.NetPort != 0 {
		t.Fatalf("unexpected net6 decode: %+v", ev6)
	}

	// 2. Connect UDP IPv4 port 5353
	buf4 := make([]byte, EventSize)
	le.PutUint16(buf4[56:58], uint16(EventConnect))
	p4 := buf4[64:384]
	le.PutUint16(p4[0:2], afInet)
	le.PutUint16(p4[2:4], sockDgram)
	le.PutUint16(p4[4:6], 0)
	binary.BigEndian.PutUint16(p4[6:8], 5353)
	copy(p4[16:20], []byte{127, 0, 0, 1})
	ev4, err := DecodeEvent(buf4)
	if err != nil {
		t.Fatalf("DecodeEvent net4 failed: %v", err)
	}
	if ev4.NetProto != "udp" || ev4.NetAddr != "127.0.0.1" || ev4.NetPort != 5353 {
		t.Fatalf("unexpected net4 decode: %+v", ev4)
	}

	// 3. Connect abstract AF_UNIX socket
	bufU := make([]byte, EventSize)
	le.PutUint16(bufU[56:58], uint16(EventConnect))
	le.PutUint16(bufU[58:60], FlagAbstractUnix)
	pU := bufU[64:384]
	le.PutUint16(pU[0:2], afUnix)
	le.PutUint16(pU[2:4], sockStream)
	le.PutUint16(pU[32:34], 10)
	copy(pU[36:], "\x00my-sock99")
	evU, err := DecodeEvent(bufU)
	if err != nil {
		t.Fatalf("DecodeEvent unix failed: %v", err)
	}
	if evU.NetProto != "unix" || evU.NetAddr != "@my-sock99" || evU.NetHasPort {
		t.Fatalf("unexpected abstract unix decode: %+v", evU)
	}
}

func TestDecodeExecAndRedactArgv(t *testing.T) {
	le := binary.LittleEndian
	buf := make([]byte, EventSize+ExecArgvExtraSize)
	le.PutUint64(buf[32:40], 888) // parent_correlation_id
	le.PutUint16(buf[56:58], uint16(EventExec))
	le.PutUint16(buf[58:60], FlagSpawnCorrelated)
	p := buf[64:384]
	le.PutUint32(p[8:12], 500)  // parent_tgid
	le.PutUint32(p[12:16], 501) // parent_tid
	copy(p[16:272], "/usr/bin/curl\x00")
	p[274] = 5

	slots := []string{
		"/usr/bin/curl",
		"-H",
		"Bearer super-secret-jwt",
		"https://svc:myPass123@api.internal/v1",
		"--token=tok_abc",
	}
	for i, s := range slots {
		copy(buf[EventSize+i*ExecArgvSlotSize:], s+"\x00")
	}

	ev, err := DecodeEvent(buf)
	if err != nil {
		t.Fatalf("DecodeEvent exec failed: %v", err)
	}
	if ev.Path != "/usr/bin/curl" || ev.ParentCorrelationID != 888 || ev.ExecParentTGID != 500 || ev.ExecParentTID != 501 {
		t.Fatalf("unexpected exec decode: %+v", ev)
	}
	want := []string{
		"/usr/bin/curl",
		"-H",
		"Bearer [REDACTED]",
		"https://svc:[REDACTED]@api.internal/v1",
		"--token=[REDACTED]",
	}
	if !slices.Equal(ev.ExecArgs, want) {
		t.Fatalf("unexpected redacted args:\ngot:  %#v\nwant: %#v", ev.ExecArgs, want)
	}
}

func TestCompiledBPFSpecLoadsCleanly(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObjectBytes))
	if err != nil {
		t.Fatalf("LoadCollectionSpecFromReader failed: %v", err)
	}
	for _, m := range []string{
		"target_pids", "target_cgroups", "syscall_cooldown", "spawn_inflight",
		"scratch_event", "scratch_exec_argv", "events", "selected_counts",
		"otel_generic_params", "otel_tc_kprobe",
	} {
		if _, ok := spec.Maps[m]; !ok {
			t.Fatalf("missing expected BPF map %q", m)
		}
	}
	for _, p := range []string{
		"handle_openat", "handle_openat2",
		"handle_unlink", "handle_unlinkat", "handle_rmdir",
		"handle_mkdir", "handle_mkdirat",
		"handle_rename", "handle_renameat", "handle_renameat2",
		"handle_connect", "handle_bind",
		"handle_clone3", "handle_vfork", "handle_clone",
		"handle_execve", "handle_execveat", "handle_sched_process_exec",
	} {
		if _, ok := spec.Programs[p]; !ok {
			t.Fatalf("missing expected BPF program %q", p)
		}
	}
}

func TestCorrelationStoreZeroColdUnreadyAndMismatchFailFast(t *testing.T) {
	store := NewCorrelationStore()
	frames, status, err := store.LookupOrWait(context.Background(), 0, 10, 10, 1000)
	if err != nil || status != StatusColdUnready || len(frames) != 0 {
		t.Fatalf("expected immediate cold_unready, got status=%s frames=%v err=%v", status, frames, err)
	}

	if err := store.Store(7, 100, 101, []StackFrame{{FunctionName: "App.work", FrameType: "hotspot"}}); err != nil {
		t.Fatalf("store failed: %v", err)
	}
	start := time.Now()
	_, status, err = store.LookupOrWait(context.Background(), 7, 100, 999, 0)
	if !errors.Is(err, ErrTaskIdentityMismatch) || status != StatusTaskMismatch {
		t.Fatalf("expected ErrTaskIdentityMismatch, got status=%s err=%v", status, err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("mismatch blocked instead of failing fast: %v", time.Since(start))
	}
}

func TestCorrelationStoreAdaptiveWaitAndPruning(t *testing.T) {
	store := NewCorrelationStore()
	now := uint64(1_000_000_000)
	store.nowBootNS = func() (uint64, error) { return now, nil }

	start := time.Now()
	_, status, err := store.LookupOrWait(context.Background(), 99, 10, 10, now-uint64(900*time.Millisecond))
	if err != nil || status != StatusDefinitionTimeout || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("expected fast deadline timeout, got status=%s err=%v dur=%v", status, err, time.Since(start))
	}

	var wg sync.WaitGroup
	wg.Add(1)
	var got []StackFrame
	var gotStatus ResolveStatus
	var gotErr error
	go func() {
		defer wg.Done()
		got, gotStatus, gotErr = store.LookupOrWait(context.Background(), 55, 20, 21, now)
	}()
	time.Sleep(10 * time.Millisecond)
	if err := store.Store(55, 20, 21, []StackFrame{{FunctionName: "LocalProofApp.open", FrameType: "hotspot"}}); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if gotErr != nil || gotStatus != StatusResolved || len(got) != 1 {
		t.Fatalf("waiter failed: status=%s err=%v frames=%v", gotStatus, gotErr, got)
	}

	if p := store.Prune(map[uint64]bool{}); p != 0 {
		t.Fatalf("first prune cycle should only mark candidate, removed %d", p)
	}
	if p := store.Prune(map[uint64]bool{}); p != 1 {
		t.Fatalf("second prune cycle should remove stale entry, removed %d", p)
	}
}

type fakeIter struct {
	keys []byteKeyVal
	idx  int
	err  error
}

type byteKeyVal struct {
	key []byte
	val uint64
}

func (f *fakeIter) Next(keyOut, valOut interface{}) bool {
	if f.idx >= len(f.keys) {
		return false
	}
	kp := keyOut.(*[]byte)
	vp := valOut.(*uint64)
	*kp = f.keys[f.idx].key
	*vp = f.keys[f.idx].val
	f.idx++
	return true
}

func (f *fakeIter) Err() error { return f.err }

type fakeRefCache struct {
	entries []byteKeyVal
	deleted [][]byte
	iterErr error
	delErr  error
}

func (f *fakeRefCache) Type() ebpf.MapType  { return ebpf.LRUHash }
func (f *fakeRefCache) KeySize() uint32     { return upstreamTraceCacheSize }
func (f *fakeRefCache) ValueSize() uint32   { return 8 }
func (f *fakeRefCache) EntryLimit() uint32  { return 256 }
func (f *fakeRefCache) Iterator() CacheIterator {
	return &fakeIter{keys: f.entries, err: f.iterErr}
}
func (f *fakeRefCache) Lookup(key []byte) (uint64, error) {
	for _, e := range f.entries {
		if bytes.Equal(e.key, key) {
			return e.val, nil
		}
	}
	return 0, ebpf.ErrKeyNotExist
}
func (f *fakeRefCache) Delete(key []byte) error {
	if f.delErr != nil {
		return f.delErr
	}
	f.deleted = append(f.deleted, key)
	return nil
}

func TestRecoverReferenceBoundedAndPermPropagation(t *testing.T) {
	store := NewCorrelationStore()
	key := make([]byte, upstreamTraceCacheSize)
	binary.NativeEndian.PutUint32(key[0:4], 42)
	binary.NativeEndian.PutUint32(key[4:8], 43)

	fc := &fakeRefCache{
		entries: []byteKeyVal{{key: key, val: 777}},
	}
	ok, err := store.RecoverReference(context.Background(), fc, 777, 42, 43)
	if err != nil || !ok || len(fc.deleted) != 1 {
		t.Fatalf("expected recovery delete, got ok=%v deleted=%d err=%v", ok, len(fc.deleted), err)
	}

	fcPerm := &fakeRefCache{
		entries: []byteKeyVal{{key: key, val: 778}},
		delErr:  syscall.EPERM,
	}
	if _, err := store.RecoverReference(context.Background(), fcPerm, 778, 42, 43); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("expected EPERM propagation, got %v", err)
	}
}

func TestEventLinuxSyscallName(t *testing.T) {
	cases := []struct {
		name string
		ev   Event
		want string
	}{
		{name: "nr_execve", ev: Event{SyscallNR: 59, Kind: EventExec}, want: "execve"},
		{name: "nr_execveat", ev: Event{SyscallNR: 322, Kind: EventExec}, want: "execveat"},
		{name: "nr_openat", ev: Event{SyscallNR: 257, Kind: EventOpenat}, want: "openat"},
		{name: "nr_openat2", ev: Event{SyscallNR: 437, Kind: EventOpenat2}, want: "openat2"},
		{name: "nr_unlink", ev: Event{SyscallNR: 87, Kind: EventUnlink}, want: "unlink"},
		{name: "nr_unlinkat", ev: Event{SyscallNR: 263, Kind: EventUnlink}, want: "unlinkat"},
		{name: "nr_rmdir", ev: Event{SyscallNR: 84, Kind: EventUnlink}, want: "rmdir"},
		{name: "nr_mkdir", ev: Event{SyscallNR: 83, Kind: EventMkdir}, want: "mkdir"},
		{name: "nr_mkdirat", ev: Event{SyscallNR: 258, Kind: EventMkdir}, want: "mkdirat"},
		{name: "nr_rename", ev: Event{SyscallNR: 82, Kind: EventRename}, want: "rename"},
		{name: "nr_renameat", ev: Event{SyscallNR: 264, Kind: EventRename}, want: "renameat"},
		{name: "nr_renameat2", ev: Event{SyscallNR: 316, Kind: EventRename}, want: "renameat2"},
		{name: "nr_connect", ev: Event{SyscallNR: 42, Kind: EventConnect}, want: "connect"},
		{name: "nr_bind", ev: Event{SyscallNR: 49, Kind: EventBind}, want: "bind"},
		{name: "fallback_exec", ev: Event{Kind: EventExec}, want: "execve"},
		{name: "fallback_openat2", ev: Event{Kind: EventOpenat2}, want: "openat2"},
		{name: "fallback_unlink", ev: Event{Kind: EventUnlink}, want: "unlinkat"},
		{name: "fallback_rename", ev: Event{Kind: EventRename}, want: "renameat2"},
		{name: "fallback_mkdir", ev: Event{Kind: EventMkdir}, want: "mkdirat"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ev.LinuxSyscallName(); got != tc.want {
				t.Fatalf("LinuxSyscallName() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDecodeExecArgvTruncatedFlag(t *testing.T) {
	le := binary.LittleEndian

	// Case 1: With captured argv slots + FlagArgvTruncated
	bufWithArgs := make([]byte, EventSize+ExecArgvExtraSize)
	le.PutUint16(bufWithArgs[56:58], uint16(EventExec))
	le.PutUint16(bufWithArgs[58:60], FlagArgvTruncated)
	p := bufWithArgs[64:384]
	copy(p[16:272], "/usr/bin/java\x00")
	p[274] = 2
	copy(bufWithArgs[EventSize:], "/usr/bin/java\x00")
	copy(bufWithArgs[EventSize+ExecArgvSlotSize:], "-version\x00")

	ev1, err := DecodeEvent(bufWithArgs)
	if err != nil {
		t.Fatalf("DecodeEvent failed: %v", err)
	}
	if !ev1.ExecArgsTruncated || len(ev1.ExecArgs) != 2 {
		t.Fatalf("expected ExecArgsTruncated=true with 2 args, got truncated=%v args=%v", ev1.ExecArgsTruncated, ev1.ExecArgs)
	}

	// Case 2: argc == 0 + FlagArgvTruncated still sets ExecArgsTruncated
	bufNoArgs := make([]byte, EventSize)
	le.PutUint16(bufNoArgs[56:58], uint16(EventExec))
	le.PutUint16(bufNoArgs[58:60], FlagArgvTruncated)
	copy(bufNoArgs[64+16:64+272], "/usr/bin/java\x00")

	ev2, err := DecodeEvent(bufNoArgs)
	if err != nil {
		t.Fatalf("DecodeEvent no-args failed: %v", err)
	}
	if !ev2.ExecArgsTruncated || len(ev2.ExecArgs) != 0 {
		t.Fatalf("expected ExecArgsTruncated=true with 0 args, got truncated=%v args=%v", ev2.ExecArgsTruncated, ev2.ExecArgs)
	}
}

func TestDecodeFilesystemMutationEvents(t *testing.T) {
	le := binary.LittleEndian

	bufU := make([]byte, EventSize)
	le.PutUint32(bufU[52:56], 263)
	le.PutUint16(bufU[56:58], uint16(EventUnlink))
	le.PutUint32(bufU[64:68], uint32(^uint32(99)))
	le.PutUint64(bufU[72:80], 0x200)
	copy(bufU[88:344], "/tmp/work/old.tmp\x00")
	evU, err := DecodeEvent(bufU)
	if err != nil {
		t.Fatalf("DecodeEvent unlinkat failed: %v", err)
	}
	if evU.Kind != EventUnlink || evU.DirFD != -100 || evU.FSFlags != 0x200 || evU.Path != "/tmp/work/old.tmp" {
		t.Fatalf("unexpected unlink decode: %+v", evU)
	}

	bufR := make([]byte, EventSize)
	le.PutUint32(bufR[52:56], 316)
	le.PutUint16(bufR[56:58], uint16(EventRename))
	le.PutUint32(bufR[64:68], uint32(^uint32(99)))
	le.PutUint32(bufR[68:72], uint32(^uint32(99)))
	le.PutUint32(bufR[72:76], 1)
	copy(bufR[80:232], "/tmp/work/a.tmp\x00")
	copy(bufR[232:384], "/tmp/work/b.tmp\x00")
	evR, err := DecodeEvent(bufR)
	if err != nil {
		t.Fatalf("DecodeEvent renameat2 failed: %v", err)
	}
	if evR.Kind != EventRename || evR.DirFD != -100 || evR.NewDirFD != -100 || evR.FSFlags != 1 || evR.Path != "/tmp/work/a.tmp" || evR.NewPath != "/tmp/work/b.tmp" {
		t.Fatalf("unexpected rename decode: %+v", evR)
	}

	bufM := make([]byte, EventSize)
	le.PutUint32(bufM[52:56], 83)
	le.PutUint16(bufM[56:58], uint16(EventMkdir))
	le.PutUint32(bufM[64:68], uint32(^uint32(99)))
	le.PutUint64(bufM[72:80], 0755)
	copy(bufM[88:344], "/tmp/work/subdir\x00")
	evM, err := DecodeEvent(bufM)
	if err != nil {
		t.Fatalf("DecodeEvent mkdir failed: %v", err)
	}
	if evM.Kind != EventMkdir || evM.FSFlags != 0755 || evM.Path != "/tmp/work/subdir" {
		t.Fatalf("unexpected mkdir decode: %+v", evM)
	}
}
