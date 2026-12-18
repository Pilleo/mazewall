package discovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/preflight"
)

const (
	defaultReconcileInterval = 10 * time.Second
	maxPendingRetries        = 512
)

var defaultRetryDelays = []time.Duration{
	50 * time.Millisecond,
	200 * time.Millisecond,
	1000 * time.Millisecond,
}

// TargetRegistrar enrolls and removes verified JVM targets in BPF maps.
type TargetRegistrar interface {
	EnrollTarget(allowlist.AdmittedTarget) error
	RemoveTarget(pid uint32) error
}

// Rejection records a failed per-target JVM inspection without failing the node collector.
type Rejection struct {
	PID        uint32
	StartTicks uint64
	Reason     string
	Error      string
}

// ActiveTarget combines an admitted JVM target with its local cgroup metadata.
type ActiveTarget struct {
	Target allowlist.AdmittedTarget
	Meta   LocalContainerMeta
}

// Scanner performs zero-egress JVM discovery across /proc and sched_process_exec events.
type Scanner struct {
	al        *allowlist.Allowlist
	host      preflight.HostInfo
	registrar TargetRegistrar
	procRoot  string

	retryDelays       []time.Duration
	reconcileInterval time.Duration
	onFatal           func(error)

	mu              sync.Mutex
	stopped         bool
	active          map[uint32]ActiveTarget
	rejected        map[uint32]Rejection
	pending         map[uint32]struct{}
	reconcileWG     sync.WaitGroup
	totalRejections atomic.Uint64
}

func NewScanner(al *allowlist.Allowlist, host preflight.HostInfo, registrar TargetRegistrar, onFatal func(error)) *Scanner {
	return &Scanner{
		al:                al,
		host:              host,
		registrar:         registrar,
		procRoot:          "/proc",
		retryDelays:       defaultRetryDelays,
		reconcileInterval: defaultReconcileInterval,
		onFatal:           onFatal,
		active:            make(map[uint32]ActiveTarget),
		rejected:          make(map[uint32]Rejection),
		pending:           make(map[uint32]struct{}),
	}
}

// Start performs the initial /proc scan and starts 10s periodic reconciliation until ctx is canceled.
func (s *Scanner) Start(ctx context.Context) error {
	if err := s.ScanOnce(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.reconcileWG.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.reconcileWG.Done()
		t := time.NewTicker(s.reconcileInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := s.ScanOnce(); err != nil && s.onFatal != nil {
					s.onFatal(err)
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return nil
}

// Stop marks the scanner stopped under mu (preventing new NotifyExec spawns) and waits for goroutines.
func (s *Scanner) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.reconcileWG.Wait()
}

// Wait blocks until background reconciliation and retry goroutines exit after ctx cancellation.
func (s *Scanner) Wait() {
	s.reconcileWG.Wait()
}

// NotifyExec handles a sched_process_exec notification by scheduling bounded retry checks
// for ld.so libjvm.so mmap lag.
func (s *Scanner) NotifyExec(ctx context.Context, pid uint32, expectedTicks uint64) {
	if pid == 0 || pid == s.host.SelfPID {
		return
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	if cur, ok := s.active[pid]; ok && (expectedTicks == 0 || cur.Target.StartTicks == expectedTicks) {
		s.mu.Unlock()
		return
	}
	if _, already := s.pending[pid]; already || len(s.pending) >= maxPendingRetries {
		s.mu.Unlock()
		return
	}
	s.pending[pid] = struct{}{}
	s.reconcileWG.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.reconcileWG.Done()
		defer func() {
			s.mu.Lock()
			delete(s.pending, pid)
			s.mu.Unlock()
		}()

		for _, d := range s.retryDelays {
			timer := time.NewTimer(d)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
			done, err := s.inspectPID(pid, expectedTicks)
			if err != nil {
				if s.onFatal != nil {
					s.onFatal(err)
				}
				return
			}
			if done {
				return
			}
		}
	}()
}

// ScanOnce scans all live PIDs in procRoot and prunes exited or reused active targets.
func (s *Scanner) ScanOnce() error {
	entries, err := os.ReadDir(s.procRoot)
	if err != nil {
		return fmt.Errorf("read %s: %w", s.procRoot, err)
	}

	livePIDs := make(map[uint32]bool)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		v, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil || v == 0 {
			continue
		}
		pid := uint32(v)
		livePIDs[pid] = true
		if _, err := s.inspectPID(pid, 0); err != nil {
			return err
		}
	}

	type staleTarget struct {
		pid   uint32
		ticks uint64
	}
	s.mu.Lock()
	var stale []staleTarget
	for pid, cur := range s.active {
		if !livePIDs[pid] {
			stale = append(stale, staleTarget{pid: pid, ticks: cur.Target.StartTicks})
		}
	}
	for pid, rej := range s.rejected {
		if !livePIDs[pid] {
			_ = rej
			delete(s.rejected, pid)
		}
	}
	s.mu.Unlock()

	for _, st := range stale {
		if err := s.evictPID(st.pid, st.ticks); err != nil {
			return err
		}
	}
	return nil
}

// inspectPID checks one PID; returns done=true when admitted, rejected, self/exited, or mismatched.
// Returns done=false only when alive non-JVM (`ErrNotJVM`) so NotifyExec may retry for ld.so mmap lag.
func (s *Scanner) inspectPID(pid uint32, expectedTicks uint64) (bool, error) {
	if pid == 0 || pid == s.host.SelfPID {
		return true, nil
	}

	statRaw, err := os.ReadFile(filepath.Join(s.procRoot, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			_ = s.evictPID(pid, 0)
			return true, nil
		}
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return true, fmt.Errorf("read /proc/%d/stat denied: %w", pid, err)
		}
		return true, nil
	}
	ticks, err := allowlist.ParseStartTicks(string(statRaw))
	if err != nil {
		return true, nil
	}
	if expectedTicks != 0 && ticks != expectedTicks {
		return true, nil
	}

	s.mu.Lock()
	if cur, ok := s.active[pid]; ok {
		if cur.Target.StartTicks == ticks {
			s.mu.Unlock()
			return true, nil
		}
		oldTicks := cur.Target.StartTicks
		s.mu.Unlock()
		if err := s.evictPID(pid, oldTicks); err != nil {
			return true, err
		}
	} else if rej, ok := s.rejected[pid]; ok {
		if rej.StartTicks == ticks {
			s.mu.Unlock()
			return true, nil
		}
		delete(s.rejected, pid)
		s.mu.Unlock()
	} else {
		s.mu.Unlock()
	}

	target, err := s.al.VerifyTarget(pid, ticks)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			return true, nil
		}
		if errors.Is(err, allowlist.ErrNotJVM) {
			return false, nil
		}
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return true, fmt.Errorf("verify pid %d denied: %w", pid, err)
		}
		if errors.Is(err, allowlist.ErrUnpinnedJVM) {
			s.recordRejection(pid, ticks, "unpinned_jvm", err)
			return true, nil
		}
		return true, nil
	}

	if err := preflight.CheckTargetContainerIsolation(s.host, target.PID, target.UID, target.CgroupPath, target.CgroupID); err != nil {
		s.recordRejection(pid, ticks, "isolation_rejected", err)
		return true, nil
	}

	if err := s.registrar.EnrollTarget(target); err != nil {
		return true, err
	}

	meta := ParseCgroupContainerMeta(target.CgroupPath, target.CgroupID)
	s.mu.Lock()
	delete(s.rejected, pid)
	s.active[pid] = ActiveTarget{Target: target, Meta: meta}
	s.mu.Unlock()
	return true, nil
}

func (s *Scanner) evictPID(pid uint32, expectedOldTicks uint64) error {
	s.mu.Lock()
	cur, ok := s.active[pid]
	if !ok || (expectedOldTicks != 0 && cur.Target.StartTicks != expectedOldTicks) {
		s.mu.Unlock()
		return nil
	}
	delete(s.active, pid)
	s.mu.Unlock()
	return s.registrar.RemoveTarget(pid)
}

func (s *Scanner) recordRejection(pid uint32, ticks uint64, reason string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.rejected[pid]; ok && prev.StartTicks == ticks && prev.Reason == reason {
		return
	}
	s.totalRejections.Add(1)
	s.rejected[pid] = Rejection{
		PID:        pid,
		StartTicks: ticks,
		Reason:     reason,
		Error:      err.Error(),
	}
}

// TotalRejections returns the monotonically increasing count of unique rejected target instances.
func (s *Scanner) TotalRejections() uint64 {
	return s.totalRejections.Load()
}

// Snapshot returns current active targets and deterministically sorted recorded rejections.
func (s *Scanner) Snapshot() ([]ActiveTarget, []Rejection) {
	s.mu.Lock()
	defer s.mu.Unlock()
	act := make([]ActiveTarget, 0, len(s.active))
	for _, a := range s.active {
		act = append(act, a)
	}
	sort.Slice(act, func(i, j int) bool {
		return act[i].Target.PID < act[j].Target.PID
	})
	rej := make([]Rejection, 0, len(s.rejected))
	for _, r := range s.rejected {
		rej = append(rej, r)
	}
	sort.Slice(rej, func(i, j int) bool {
		if rej[i].PID != rej[j].PID {
			return rej[i].PID < rej[j].PID
		}
		if rej[i].Reason != rej[j].Reason {
			return rej[i].Reason < rej[j].Reason
		}
		return rej[i].Error < rej[j].Error
	})
	return act, rej
}
