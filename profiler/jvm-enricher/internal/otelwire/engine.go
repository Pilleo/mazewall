package otelwire

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/hotspot"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	otellog "go.opentelemetry.io/ebpf-profiler/log"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	oteltimes "go.opentelemetry.io/ebpf-profiler/times"
	oteltracer "go.opentelemetry.io/ebpf-profiler/tracer"
	"golang.org/x/sys/unix"

	"io.mazewall/enricher-core/allowlist"
	"io.mazewall/enricher-core/preflight"
)

const (
	workerCount     = 4
	workerQueueSize = 2048
	pruneInterval   = 60 * time.Second
)

var hookedKprobes = []struct {
	sym  string
	prog string
}{
	{"__x64_sys_openat", "handle_openat"},
	{"__x64_sys_openat2", "handle_openat2"},
	{"__x64_sys_unlink", "handle_unlink"},
	{"__x64_sys_unlinkat", "handle_unlinkat"},
	{"__x64_sys_rmdir", "handle_rmdir"},
	{"__x64_sys_mkdir", "handle_mkdir"},
	{"__x64_sys_mkdirat", "handle_mkdirat"},
	{"__x64_sys_rename", "handle_rename"},
	{"__x64_sys_renameat", "handle_renameat"},
	{"__x64_sys_renameat2", "handle_renameat2"},
	{"__x64_sys_connect", "handle_connect"},
	{"__x64_sys_bind", "handle_bind"},
	{"__x64_sys_clone3", "handle_clone3"},
	{"__x64_sys_vfork", "handle_vfork"},
	{"__x64_sys_clone", "handle_clone"},
	{"__x64_sys_execve", "handle_execve"},
	{"__x64_sys_execveat", "handle_execveat"},
}

// ProbeBPFLoad verifies the current process can load a minimal eBPF program.
func ProbeBPFLoad() error {
	spec := &ebpf.ProgramSpec{
		Name: "mw_preflight_probe",
		Type: ebpf.SocketFilter,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License: "Dual BSD/GPL",
	}
	prog, err := ebpf.NewProgram(spec)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return fmt.Errorf("bpf load preflight denied: %w", err)
		}
		return fmt.Errorf("bpf load preflight failed: %w", err)
	}
	return prog.Close()
}

// HookedSymbols returns all kernel symbol names attached via kprobe.
func HookedSymbols() []string {
	out := make([]string, len(hookedKprobes))
	for i, kp := range hookedKprobes {
		out[i] = kp.sym
	}
	return out
}

// Config configures the direct OTel + cilium/ebpf stack enrichment engine.
type Config struct {
	HostInfo            preflight.HostInfo
	Cooldown            time.Duration
	CooldownBurst       uint32
	CaptureArgv         bool
	IncludeJspawnhelper bool
	DiscoverEnabled     bool
	Verbose             bool
	OnEvent             func(EnrichedEvent)
	OnProcExec          func(tgid uint32, cgroupID uint64, startTicks uint64)
}

// BPFCounts aggregates per-CPU counters from BPF map selected_counts plus Go queue/ringbuf stats.
type BPFCounts struct {
	Attempted              uint64 `json:"attempted"`
	Submitted              uint64 `json:"submitted"`
	ReserveFailed          uint64 `json:"reserve_failed"`
	CooldownSkipped        uint64 `json:"cooldown_skipped"`
	Overflow               uint64 `json:"overflow"`
	EnrichmentQueueDropped uint64 `json:"enrichment_queue_dropped"`
	TraceCacheRecoveries   uint64 `json:"trace_cache_recoveries"`
	RingbufErrors          uint64 `json:"ringbuf_errors"`
}

// EnrichedEvent pairs a decoded syscall event with its resolved JVM/native stack frames.
type EnrichedEvent struct {
	Event            Event                    `json:"event"`
	Target           allowlist.AdmittedTarget `json:"-"`
	Status           ResolveStatus            `json:"status"`
	Frames           []StackFrame             `json:"frames,omitempty"`
	CanonicalStackID string                   `json:"canonical_stack_id,omitempty"`
	Error            string                   `json:"error,omitempty"`
}

type targetMetaValue struct {
	StartTicks uint64
	CgroupID   uint64
	Flags      uint32
	Pad        uint32
}

type bpfSelectedCPUCounts struct {
	Attempted       uint64
	Submitted       uint64
	ReserveFailed   uint64
	CooldownSkipped uint64
	Overflow        uint64
}

type callbackReporter struct {
	fn func(t *libpf.Trace, meta *samples.TraceEventMeta) error
}

func (r callbackReporter) ReportTraceEvent(t *libpf.Trace, meta *samples.TraceEventMeta) error {
	return r.fn(t, meta)
}

type enricherTrampolineProbe struct {
	kprobe *oteltracer.CollectTrampolineRef
}

func (p *enricherTrampolineProbe) Load(_ context.Context, _ oteltracer.ProbeRegistrar, probeCtx *oteltracer.ProbeContext) error {
	meta := &samples.TypeMetadata{
		SampleTypes: []samples.SampleType{{
			Type: "events",
			Unit: "count",
		}},
		AppendValues: samples.AppendFirstContextValue,
	}
	ref, err := probeCtx.RegisterCollectTrampoline(meta, oteltracer.ProbeKProbe)
	if err != nil {
		return fmt.Errorf("register kprobe trampoline: %w", err)
	}
	p.kprobe = ref
	return nil
}

func (p *enricherTrampolineProbe) Unload() error {
	if p.kprobe == nil {
		return nil
	}
	err := p.kprobe.Close()
	p.kprobe = nil
	return err
}

// Engine owns the OTel unwinder tracer, kprobe/tracepoint collection, ringbuf reader, and correlation workers.
type Engine struct {
	cfg Config

	otelCancel context.CancelFunc
	trc        *oteltracer.Tracer
	probe      *enricherTrampolineProbe
	prunerWG   sync.WaitGroup

	coll      *ebpf.Collection
	links     []link.Link
	rb        *ringbuf.Reader
	readerWG  sync.WaitGroup
	workerCh  chan Event
	workerWG  sync.WaitGroup
	store     *CorrelationStore

	targetsMu  sync.RWMutex
	targets    map[uint32]allowlist.AdmittedTarget
	cgroupRefs map[uint64]uint32

	queueDropped  atomic.Uint64
	recoveries    atomic.Uint64
	ringbufErrors atomic.Uint64

	fatalMu   sync.Mutex
	fatalErr  error
	fatalCh   chan struct{}
	closeOnce sync.Once
}

// NewEngine loads OTel (hotspot-only, kprobe tail-call target without CPU sampling)
// and attaches all Phase 2 kprobes + sched_process_exec tracepoint + ringbuf reader.
func NewEngine(ctx context.Context, cfg Config) (*Engine, error) {
	if cfg.Verbose {
		otellog.SetLevel(slog.LevelDebug)
	} else {
		otellog.SetLevel(slog.LevelWarn)
	}

	interpCfg := interpreterconfig.NoInterpreters()
	interpCfg.Hotspot = hotspot.Config{BaseConfig: interpreter.BaseConfig{}}

	store := NewCorrelationStore()
	e := &Engine{
		cfg:        cfg,
		store:      store,
		workerCh:   make(chan Event, workerQueueSize),
		targets:    make(map[uint32]allowlist.AdmittedTarget),
		cgroupRefs: make(map[uint64]uint32),
		fatalCh:    make(chan struct{}),
	}

	otelCtx, otelCancel := context.WithCancel(context.Background())
	e.otelCancel = otelCancel

	rep := callbackReporter{fn: func(t *libpf.Trace, meta *samples.TraceEventMeta) error {
		if t == nil || meta == nil || len(meta.ContextValues) != 1 || meta.ContextValues[0] == 0 {
			return nil
		}
		cid := meta.ContextValues[0]
		frames := convertFrames(t.Frames)
		return store.Store(cid, uint32(meta.PID), uint32(meta.TID), frames)
	}}

	trc, err := oteltracer.NewTracer(otelCtx, &oteltracer.Config{
		Intervals:          oteltimes.New(0, 2*time.Second, 0),
		InterpretersConfig: interpCfg,
		FilterErrorFrames:  true,
		SamplesPerSecond:   60,
		MapScaleFactor:     0,
		VerboseMode:        cfg.Verbose,
		TraceReporter:      rep,
	})
	if err != nil {
		otelCancel()
		return nil, fmt.Errorf("start OTel tracer: %w", err)
	}
	e.trc = trc

	probe := &enricherTrampolineProbe{}
	if err := trc.Enable(otelCtx, probe); err != nil {
		e.abortStartup()
		return nil, fmt.Errorf("enable enricher trampoline probe: %w", err)
	}
	e.probe = probe

	trc.StartPIDEventProcessor(otelCtx)
	if err := trc.AttachSchedMonitor(); err != nil {
		e.abortStartup()
		return nil, fmt.Errorf("attach OTel sched monitor: %w", err)
	}

	if err := trc.StartMapMonitors(otelCtx); err != nil {
		e.abortStartup()
		return nil, fmt.Errorf("start OTel map monitors: %w", err)
	}

	e.prunerWG.Add(1)
	go func() {
		defer e.prunerWG.Done()
		t := time.NewTicker(pruneInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				e.pruneCycle()
			case <-otelCtx.Done():
				return
			}
		}
	}()

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObjectBytes))
	if err != nil {
		e.abortStartup()
		return nil, fmt.Errorf("load enricher BPF spec: %w", err)
	}

	var u8CaptureArgv, u8IncludeJspawn, u8Discover uint8
	if cfg.CaptureArgv {
		u8CaptureArgv = 1
	}
	if cfg.IncludeJspawnhelper {
		u8IncludeJspawn = 1
	}
	if cfg.DiscoverEnabled {
		u8Discover = 1
	}

	rodata := map[string]any{
		"cooldown_ns":          uint64(cfg.Cooldown.Nanoseconds()),
		"cooldown_burst":       cfg.CooldownBurst,
		"self_tgid":            uint32(os.Getpid()),
		"root_cgroup_id":       cfg.HostInfo.RootCgroupID,
		"self_cgroup_id":       cfg.HostInfo.SelfCgroupID,
		"capture_argv":         u8CaptureArgv,
		"include_jspawnhelper": u8IncludeJspawn,
		"discover_enabled":     u8Discover,
	}
	for name, val := range rodata {
		if v, ok := spec.Variables[name]; ok {
			if err := v.Set(val); err != nil {
				e.abortStartup()
				return nil, fmt.Errorf("set %s: %w", name, err)
			}
		}
	}

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{
			"otel_generic_params": trc.GetGenericParamsEbpfMap(),
		},
	})
	if err != nil {
		e.abortStartup()
		return nil, fmt.Errorf("load enricher BPF collection: %w", err)
	}
	e.coll = coll

	tcMap := coll.Maps["otel_tc_kprobe"]
	if tcMap == nil || e.probe == nil || e.probe.kprobe == nil {
		e.abortStartup()
		return nil, errors.New("missing otel_tc_kprobe map or OTel kprobe trampoline")
	}
	if err := e.probe.kprobe.InsertInto(tcMap, 0); err != nil {
		e.abortStartup()
		return nil, fmt.Errorf("populate otel_tc_kprobe: %w", err)
	}

	rb, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		e.abortStartup()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	e.rb = rb

	for _, kp := range hookedKprobes {
		prog := coll.Programs[kp.prog]
		if prog == nil {
			e.abortStartup()
			return nil, fmt.Errorf("missing BPF program %s", kp.prog)
		}
		lk, err := link.Kprobe(kp.sym, prog, nil)
		if err != nil {
			e.abortStartup()
			return nil, fmt.Errorf("attach kprobe %s: %w", kp.sym, err)
		}
		e.links = append(e.links, lk)
	}

	if cfg.DiscoverEnabled {
		tpProg := coll.Programs["handle_sched_process_exec"]
		if tpProg == nil {
			e.abortStartup()
			return nil, errors.New("missing BPF program handle_sched_process_exec")
		}
		tpLink, err := link.Tracepoint("sched", "sched_process_exec", tpProg, nil)
		if err != nil {
			e.abortStartup()
			return nil, fmt.Errorf("attach tracepoint sched/sched_process_exec: %w", err)
		}
		e.links = append(e.links, tpLink)
	}

	for i := 0; i < workerCount; i++ {
		e.workerWG.Add(1)
		go e.workerLoop(ctx)
	}
	e.readerWG.Add(1)
	go e.ringbufLoop()

	return e, nil
}

func (e *Engine) abortStartup() {
	for _, lk := range e.links {
		_ = lk.Close()
	}
	if e.rb != nil {
		_ = e.rb.Close()
	}
	if e.probe != nil {
		_ = e.probe.Unload()
	}
	if e.coll != nil {
		e.coll.Close()
	}
	e.otelCancel()
	e.prunerWG.Wait()
	if e.trc != nil {
		e.trc.Close()
	}
}

// FatalChan closes if a global kernel/BPF permission or ringbuf failure occurs.
func (e *Engine) FatalChan() <-chan struct{} { return e.fatalCh }

// FatalErr returns any global fatal error that forced termination.
func (e *Engine) FatalErr() error {
	e.fatalMu.Lock()
	defer e.fatalMu.Unlock()
	return e.fatalErr
}

func (e *Engine) triggerFatal(err error) {
	if err == nil {
		return
	}
	e.fatalMu.Lock()
	if e.fatalErr == nil {
		e.fatalErr = err
		close(e.fatalCh)
	}
	e.fatalMu.Unlock()
}

// EnrollTarget admits a verified target PID into target_pids and increments reference-counted target_cgroups.
func (e *Engine) EnrollTarget(t allowlist.AdmittedTarget) error {
	pidMap := e.coll.Maps["target_pids"]
	cgMap := e.coll.Maps["target_cgroups"]
	if pidMap == nil || cgMap == nil {
		return errors.New("missing target_pids or target_cgroups map")
	}

	e.targetsMu.Lock()
	defer e.targetsMu.Unlock()

	prev, already := e.targets[t.PID]
	if already && prev.StartTicks == t.StartTicks && prev.CgroupID == t.CgroupID {
		return nil
	}
	sameCgroup := already && prev.CgroupID == t.CgroupID

	val := targetMetaValue{
		StartTicks: t.StartTicks,
		CgroupID:   t.CgroupID,
	}
	if err := pidMap.Put(t.PID, val); err != nil {
		return fmt.Errorf("enroll pid %d in target_pids: %w", t.PID, err)
	}
	if t.CgroupID != 0 && !sameCgroup {
		nextRef := e.cgroupRefs[t.CgroupID] + 1
		if err := cgMap.Put(t.CgroupID, nextRef); err != nil {
			_ = pidMap.Delete(t.PID)
			return fmt.Errorf("enroll cgroup %d in target_cgroups: %w", t.CgroupID, err)
		}
		e.cgroupRefs[t.CgroupID] = nextRef
	}
	if already && !sameCgroup && prev.CgroupID != 0 {
		e.decrementCgroupLocked(cgMap, prev.CgroupID)
	}
	e.targets[t.PID] = t
	return nil
}

// RemoveTarget removes an exited or rejected target PID and decrements target_cgroups refcount.
func (e *Engine) RemoveTarget(pid uint32) error {
	pidMap := e.coll.Maps["target_pids"]
	cgMap := e.coll.Maps["target_cgroups"]
	if pidMap == nil {
		return nil
	}

	e.targetsMu.Lock()
	prev, exists := e.targets[pid]
	if exists {
		delete(e.targets, pid)
		if cgMap != nil && prev.CgroupID != 0 {
			e.decrementCgroupLocked(cgMap, prev.CgroupID)
		}
	}
	e.targetsMu.Unlock()

	err := pidMap.Delete(pid)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (e *Engine) decrementCgroupLocked(cgMap *ebpf.Map, cgID uint64) {
	cur := e.cgroupRefs[cgID]
	if cur <= 1 {
		delete(e.cgroupRefs, cgID)
		_ = cgMap.Delete(cgID)
		return
	}
	next := cur - 1
	e.cgroupRefs[cgID] = next
	_ = cgMap.Put(cgID, next)
}

func (e *Engine) lookupTarget(pid uint32) (allowlist.AdmittedTarget, bool) {
	e.targetsMu.RLock()
	t, ok := e.targets[pid]
	e.targetsMu.RUnlock()
	return t, ok
}

// ActiveTargetCount returns the number of currently enrolled JVM targets.
func (e *Engine) ActiveTargetCount() int {
	e.targetsMu.RLock()
	n := len(e.targets)
	e.targetsMu.RUnlock()
	return n
}

func (e *Engine) ringbufLoop() {
	defer e.readerWG.Done()
	for {
		rec, err := e.rb.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			e.ringbufErrors.Add(1)
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				e.triggerFatal(fmt.Errorf("ringbuf read failed closed: %w", err))
				return
			}
			continue
		}
		ev, err := DecodeEvent(rec.RawSample)
		if err != nil {
			e.ringbufErrors.Add(1)
			continue
		}
		if ev.Kind == EventProcExecNotify {
			if e.cfg.OnProcExec != nil {
				e.cfg.OnProcExec(ev.TGID, ev.CgroupID, ev.ProcessStartTicks)
			}
			continue
		}
		select {
		case e.workerCh <- ev:
		default:
			e.queueDropped.Add(1)
		}
	}
}

func (e *Engine) workerLoop(ctx context.Context) {
	defer e.workerWG.Done()
	for ev := range e.workerCh {
		cid := ev.CorrelationID
		lookupPID := ev.TGID
		lookupTID := ev.TID
		targetPID := ev.TGID

		if ev.Kind == EventExec && ev.ParentCorrelationID != 0 {
			cid = ev.ParentCorrelationID
			lookupPID = ev.ExecParentTGID
			lookupTID = ev.ExecParentTID
			targetPID = ev.ExecParentTGID
		}

		lookupCtx := ctx
		var cancelDrain context.CancelFunc
		if ctx.Err() != nil {
			lookupCtx, cancelDrain = context.WithTimeout(context.WithoutCancel(ctx), 250*time.Millisecond)
		}
		target, ok := e.lookupTarget(targetPID)
		frames, status, err := e.store.LookupOrWait(lookupCtx, cid, lookupPID, lookupTID, ev.CaptureBootNS)
		if status == StatusDefinitionTimeout && cid != 0 && e.trc != nil {
			if stackMap := e.trc.GetStackCacheMap(); stackMap != nil {
				recovered, recErr := e.store.RecoverReference(lookupCtx, nativeReferenceCache{m: stackMap}, cid, lookupPID, lookupTID)
				if recErr != nil && (errors.Is(recErr, unix.EPERM) || errors.Is(recErr, unix.EACCES)) {
					if cancelDrain != nil {
						cancelDrain()
					}
					e.triggerFatal(fmt.Errorf("stack cache recovery denied: %w", recErr))
					return
				}
				if recovered {
					e.recoveries.Add(1)
				}
			}
		}
		if cancelDrain != nil {
			cancelDrain()
		}

		out := EnrichedEvent{
			Event:  ev,
			Target: target,
			Status: status,
			Frames: frames,
		}
		if err != nil {
			out.Error = err.Error()
		}
		if status == StatusResolved && ok {
			if sid, sidErr := CanonicalStackID(JVMScope{
				Label:      target.Label,
				JVMBuildID: target.JVMBuildID,
				JVMSHA256:  target.JVMSHA256,
			}, frames); sidErr == nil {
				out.CanonicalStackID = sid
			}
		}
		if e.cfg.OnEvent != nil {
			e.cfg.OnEvent(out)
		}
	}
}

func (e *Engine) pruneCycle() {
	if e.trc == nil {
		return
	}
	m := e.trc.GetStackCacheMap()
	if m == nil {
		return
	}
	activeBPF := make(map[uint64]bool)
	iter := m.Iterate()
	var key []byte
	var cid uint64
	for iter.Next(&key, &cid) {
		activeBPF[cid] = true
	}
	if err := iter.Err(); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			e.triggerFatal(fmt.Errorf("stack cache iterate denied: %w", err))
		}
		return
	}
	e.store.Prune(activeBPF)
}

// ReadBPFCounts sums per-CPU kernel counters and Go pipeline counters.
func (e *Engine) ReadBPFCounts() (BPFCounts, error) {
	out := BPFCounts{
		EnrichmentQueueDropped: e.queueDropped.Load(),
		TraceCacheRecoveries:   e.recoveries.Load(),
		RingbufErrors:          e.ringbufErrors.Load(),
	}
	m := e.coll.Maps["selected_counts"]
	if m == nil {
		return out, nil
	}
	var perCPU []bpfSelectedCPUCounts
	if err := m.Lookup(uint32(0), &perCPU); err != nil {
		return out, fmt.Errorf("read selected_counts: %w", err)
	}
	for _, c := range perCPU {
		out.Attempted += c.Attempted
		out.Submitted += c.Submitted
		out.ReserveFailed += c.ReserveFailed
		out.CooldownSkipped += c.CooldownSkipped
		out.Overflow |= c.Overflow
	}
	return out, nil
}

// Close executes ordered graceful teardown:
// 1) detach kprobes/tracepoints, 2) close & drain ringbuf reader, 3) close worker queue & join workers,
// 4) read final BPF+Go counts, 5) cancel OTel & join consumer/pruner, 6) close OTel tracer & BPF collection.
func (e *Engine) Close() (BPFCounts, error) {
	var counts BPFCounts
	var countsErr error
	e.closeOnce.Do(func() {
		for _, lk := range e.links {
			_ = lk.Close()
		}
		if e.rb != nil {
			_ = e.rb.Close()
		}
		e.readerWG.Wait()

		close(e.workerCh)
		e.workerWG.Wait()

		counts, countsErr = e.ReadBPFCounts()

		e.otelCancel()
		e.prunerWG.Wait()

		if e.probe != nil {
			_ = e.probe.Unload()
		}
		if e.trc != nil {
			e.trc.Close()
		}
		if e.coll != nil {
			e.coll.Close()
		}
	})
	return counts, countsErr
}

func convertFrames(raw libpf.Frames) []StackFrame {
	out := make([]StackFrame, 0, len(raw))
	for _, handle := range raw {
		v := handle.Value()
		if v.Type == libpf.KernelFrame {
			continue
		}
		name := v.FunctionName.String()
		var mappingFile string
		if v.Mapping.Valid() {
			mappingFile = v.Mapping.Value().File.Value().FileName.String()
			if name == "" && mappingFile != "" {
				name = fmt.Sprintf("%s+0x%x", mappingFile, uint64(v.AddressOrLineno))
			}
		}
		sf := StackFrame{
			FrameType:      v.Type.String(),
			FunctionName:   name,
			SourceFile:     v.SourceFile.String(),
			SourceLine:     uint32(v.SourceLine),
			FunctionOffset: v.FunctionOffset,
			MappingFile:    mappingFile,
			ErrorFrame:     v.Type.IsError(),
		}
		if v.Type.IsInterpType(libpf.HotSpot) {
			sf.BCI = uint32(v.AddressOrLineno)
			sf.ScopeLookup = scopeLookupString(v.HotSpotQuality.ScopeLookup)
		}
		out = append(out, sf)
	}
	return out
}

func scopeLookupString(s libpf.HotSpotScopeLookup) string {
	switch s {
	case libpf.HotSpotScopeInterpreter:
		return "interpreter"
	case libpf.HotSpotScopeExactPC:
		return "exact_pc"
	case libpf.HotSpotScopePrecedingPC:
		return "preceding_pc"
	case libpf.HotSpotScopeMethodOnly:
		return "method_only"
	case libpf.HotSpotScopeStub:
		return "stub"
	default:
		return "unknown"
	}
}
