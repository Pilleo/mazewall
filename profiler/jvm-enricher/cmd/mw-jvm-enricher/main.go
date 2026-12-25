package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"io.mazewall/enricher-core/aggregate"
	"io.mazewall/enricher-core/allowlist"
	"io.mazewall/enricher-core/discovery"
	"io.mazewall/jvm-enricher/internal/observability"
	"io.mazewall/jvm-enricher/internal/otelwire"
	"io.mazewall/enricher-core/preflight"
	"io.mazewall/enricher-core/schema"
)

type rejectionRecord struct {
	PID    uint32 `json:"pid"`
	Reason string `json:"reason"`
	Error  string `json:"error"`
}

type targetSummary struct {
	PID         uint32 `json:"pid"`
	UID         uint32 `json:"uid"`
	StartTicks  uint64 `json:"start_ticks"`
	CgroupPath  string `json:"cgroup_path"`
	CgroupID    uint64 `json:"cgroup_id"`
	PodUID      string `json:"pod_uid,omitempty"`
	ContainerID string `json:"container_id,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
	Label       string `json:"jvm_label"`
	JVMBuildID  string `json:"jvm_build_id"`
	JVMSHA256   string `json:"jvm_sha256"`
}

type qualitySummary struct {
	Resolved          uint64 `json:"resolved"`
	ColdUnready       uint64 `json:"cold_unready"`
	DefinitionTimeout uint64 `json:"definition_timeout"`
	TaskMismatch      uint64 `json:"task_mismatch"`
	ErrorStack        uint64 `json:"error_stack"`
}

type observationSummary struct {
	PID              uint32                `json:"pid"`
	CgroupID         uint64                `json:"cgroup_id"`
	Syscall          string                `json:"syscall"`
	DirFD            int32                 `json:"dirfd,omitempty"`
	OpenFlags        *uint64               `json:"open_flags,omitempty"`
	OpenResolve      uint64                `json:"open_resolve,omitempty"`
	Path             string                `json:"path,omitempty"`
	NewPath          string                `json:"new_path,omitempty"`
	NetProto         string                `json:"net_proto,omitempty"`
	NetAddr          string                `json:"net_addr,omitempty"`
	NetPort          *uint16               `json:"net_port,omitempty"`
	SpawnCorrelated   bool                  `json:"spawn_correlated,omitempty"`
	ExecArgs          []string              `json:"exec_args,omitempty"`
	ExecArgsTruncated bool                  `json:"exec_args_truncated,omitempty"`
	CanonicalStackID  string                `json:"canonical_stack_id"`
	Frames           []otelwire.StackFrame `json:"frames"`
	Count            uint64                `json:"count"`
	FirstSeenNS      uint64                `json:"first_seen_ns"`
	LastSeenNS       uint64                `json:"last_seen_ns"`
}

type reportDocument struct {
	SchemaVersion      int                  `json:"schema_version"`
	PolicyEligibility  bool                 `json:"policy_eligibility"`
	CoverageComplete   bool                 `json:"coverage_complete"`
	Targets            []targetSummary      `json:"targets"`
	UnpinnedRejections []rejectionRecord    `json:"unpinned_rejections"`
	BPFCounts          otelwire.BPFCounts   `json:"bpf_counts"`
	QualityCounts      qualitySummary       `json:"quality_counts"`
	Observations       []observationSummary `json:"observations"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "mw-jvm-enricher: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("mw-jvm-enricher", flag.ContinueOnError)
	pidCSV := fs.String("pid", "", "comma-separated explicit target JVM PIDs")
	discover := fs.Bool("discover", false, "enable zero-egress container JVM auto-discovery via /proc and sched_process_exec")
	allowlistPath := fs.String("jvm-allowlist", "", "path to pinned libjvm.so JSON allowlist (defaults to built-in Temurin 25)")
	duration := fs.Duration("duration", 15*time.Second, "capture duration")
	cooldownMS := fs.Int("cooldown-ms", 100, "per-(cgroup, syscall) token refill interval in milliseconds (0 disables)")
	cooldownBurst := fs.Uint("cooldown-burst", 8, "per-(cgroup, syscall) token bucket burst")
	captureArgv := fs.Bool("capture-argv", false, "capture and redact execve argv (default path-only)")
	includeJspawnhelper := fs.Bool("include-jspawnhelper", false, "emit intermediate jspawnhelper exec events")
	outputPath := fs.String("output", "", "write JSON report to path (stdout when empty)")
	outputDir := fs.String("output-dir", "", "directory for periodic atomic delta-*.v1.json files")
	flushInterval := fs.Duration("flush-interval", 15*time.Second, "interval between delta flushes when --output-dir is set")
	nodeName := fs.String("node-name", "", "Kubernetes node name recorded in delta files (defaults to hostname)")
	maxDeltaFiles := fs.Int("max-delta-files", aggregate.DefaultMaxDeltaFiles, "maximum retained delta files in --output-dir")
	maxDeltaBytes := fs.Int64("max-delta-bytes", aggregate.DefaultMaxDeltaBytes, "maximum retained bytes in --output-dir")
	listenAddr := fs.String("listen-addr", "", "optional HTTP address for /healthz, /readyz, and /metrics (e.g. 127.0.0.1:9090)")
	verbose := fs.Bool("verbose", false, "verbose OTel/engine logging")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outputDir != "" && *flushInterval <= 0 {
		return fmt.Errorf("--flush-interval must be positive when --output-dir is set (got %s)", *flushInterval)
	}

	if !*discover && strings.TrimSpace(*pidCSV) == "" {
		return errors.New("either --pid or --discover is required")
	}
	var pids []uint32
	if strings.TrimSpace(*pidCSV) != "" {
		var err error
		pids, err = parsePIDCSV(*pidCSV)
		if err != nil {
			return err
		}
	}
	if *cooldownMS < 0 {
		return errors.New("cooldown-ms must be >= 0")
	}

	al, err := allowlist.LoadFile(*allowlistPath)
	if err != nil {
		return err
	}

	host, err := preflight.CheckWithProbe(otelwire.HookedSymbols(), otelwire.ProbeBPFLoad)
	if err != nil {
		return fmt.Errorf("preflight check failed: %w", err)
	}

	var explicitAdmitted []allowlist.AdmittedTarget
	var explicitRejections []rejectionRecord
	for _, pid := range pids {
		target, err := al.VerifyTarget(pid, 0)
		if err != nil {
			if errors.Is(err, allowlist.ErrNotJVM) {
				explicitRejections = append(explicitRejections, rejectionRecord{PID: pid, Reason: "not_jvm", Error: err.Error()})
				continue
			}
			if errors.Is(err, allowlist.ErrUnpinnedJVM) {
				explicitRejections = append(explicitRejections, rejectionRecord{PID: pid, Reason: "unpinned_jvm", Error: err.Error()})
				continue
			}
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
				return fmt.Errorf("permission failure inspecting pid %d: %w", pid, err)
			}
			explicitRejections = append(explicitRejections, rejectionRecord{PID: pid, Reason: "inspect_error", Error: err.Error()})
			continue
		}
		if err := preflight.CheckTargetContainerIsolation(host, target.PID, target.UID, target.CgroupPath, target.CgroupID); err != nil {
			explicitRejections = append(explicitRejections, rejectionRecord{PID: pid, Reason: "isolation_rejected", Error: err.Error()})
			continue
		}
		explicitAdmitted = append(explicitAdmitted, target)
	}

	if !*discover && len(explicitAdmitted) == 0 {
		var details []string
		for _, r := range explicitRejections {
			details = append(details, fmt.Sprintf("pid=%d(%s:%s)", r.PID, r.Reason, r.Error))
		}
		return fmt.Errorf("no targets admitted (rejections=%d): %s", len(explicitRejections), strings.Join(details, "; "))
	}

	legacy := newLegacyCollector()

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	scanCtx, cancelScan := context.WithCancel(ctx)
	defer cancelScan()

	var scannerPtr atomic.Pointer[discovery.Scanner]
	var scanFatalMu sync.Mutex
	var scanFatalErr error
	scanFatalCh := make(chan struct{})
	onScanFatal := func(err error) {
		scanFatalMu.Lock()
		if scanFatalErr == nil {
			scanFatalErr = err
			close(scanFatalCh)
		}
		scanFatalMu.Unlock()
	}

	var agg *aggregate.Aggregator
	if *outputDir != "" {
		agg = aggregate.NewAggregator(aggregate.Options{Node: *nodeName})
	}
	collectLegacy := *outputDir == "" || *outputPath != ""

	var obsResolved atomic.Uint64
	var obsColdUnready atomic.Uint64
	var obsTimeout atomic.Uint64
	var obsMismatch atomic.Uint64
	var obsErrorStack atomic.Uint64

	engine, err := otelwire.NewEngine(ctx, otelwire.Config{
		HostInfo:            host,
		Cooldown:            time.Duration(*cooldownMS) * time.Millisecond,
		CooldownBurst:       uint32(*cooldownBurst),
		CaptureArgv:         *captureArgv,
		IncludeJspawnhelper: *includeJspawnhelper,
		DiscoverEnabled:     *discover,
		Verbose:             *verbose,
		OnProcExec: func(tgid uint32, cgroupID uint64, startTicks uint64) {
			if s := scannerPtr.Load(); s != nil {
				s.NotifyExec(scanCtx, tgid, startTicks)
			}
		},
		OnEvent: func(ev otelwire.EnrichedEvent) {
			switch ev.Status {
			case otelwire.StatusResolved:
				obsResolved.Add(1)
			case otelwire.StatusColdUnready:
				obsColdUnready.Add(1)
			case otelwire.StatusDefinitionTimeout:
				obsTimeout.Add(1)
			case otelwire.StatusTaskMismatch:
				obsMismatch.Add(1)
			case otelwire.StatusErrorStack:
				obsErrorStack.Add(1)
			}
			if agg != nil {
				agg.Record(toObservedEvent(ev), ev.Target, discovery.ParseCgroupContainerMeta(ev.Target.CgroupPath, ev.Target.CgroupID))
			}
			if !collectLegacy {
				return
			}
			legacy.record(ev)
		},
	})
	if err != nil {
		return fmt.Errorf("init enrichment engine: %w", err)
	}

	var obsSrv *observability.Server
	if strings.TrimSpace(*listenAddr) != "" {
		obsSrv, err = observability.Start(strings.TrimSpace(*listenAddr), func() observability.MetricsSnapshot {
			bpfStats, _ := engine.ReadBPFCounts()
			var aggStats aggregate.Stats
			if agg != nil {
				aggStats = agg.Stats()
			}
			return observability.MetricsSnapshot{
				EventsResolved:          obsResolved.Load(),
				EventsColdUnready:       obsColdUnready.Load(),
				EventsDefinitionTimeout: obsTimeout.Load(),
				EventsTaskMismatch:      obsMismatch.Load(),
				EventsErrorStack:        obsErrorStack.Load(),
				RingbufDrops:            bpfStats.ReserveFailed + bpfStats.RingbufErrors + bpfStats.EnrichmentQueueDropped,
				EnrichmentQueueDropped:  bpfStats.EnrichmentQueueDropped,
				CooldownSkipped:         bpfStats.CooldownSkipped,
				TraceCacheRecoveries:    bpfStats.TraceCacheRecoveries,
				ActiveTargets:           engine.ActiveTargetCount(),
				UnpinnedRejections:      monotonicRejections(explicitRejections, scannerPtr.Load()),
				DeltaFlushes:            aggStats.Flushes,
				TruncatedCategories:     aggStats.TruncatedCategories,
				GCEvictedFiles:          aggStats.EvictedFiles,
			}
		})
		if err != nil {
			_, _ = engine.Close()
			return err
		}
		defer func() {
			shutCtx, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancelShut()
			_ = obsSrv.Shutdown(shutCtx)
		}()
	}

	for _, t := range explicitAdmitted {
		if err := engine.EnrollTarget(t); err != nil {
			if obsSrv != nil {
				obsSrv.SetFatal(true)
			}
			_, _ = engine.Close()
			return err
		}
	}

	if *discover {
		s := discovery.NewScanner(al, host, engine, onScanFatal)
		scannerPtr.Store(s)
		if err := s.Start(scanCtx); err != nil {
			if obsSrv != nil {
				obsSrv.SetFatal(true)
			}
			cancelScan()
			s.Stop()
			_, _ = engine.Close()
			return fmt.Errorf("start discovery scanner: %w", err)
		}
	}
	if obsSrv != nil {
		obsSrv.SetReady(true)
	}

	var durationCh <-chan time.Time
	var timer *time.Timer
	if *duration > 0 {
		timer = time.NewTimer(*duration)
		durationCh = timer.C
	}
	var tickCh <-chan time.Time
	var ticker *time.Ticker
	if agg != nil {
		ticker = time.NewTicker(*flushInterval)
		tickCh = ticker.C
	}

	var flushErr error
waitLoop:
	for {
		select {
		case <-durationCh:
			break waitLoop
		case <-ctx.Done():
			break waitLoop
		case <-engine.FatalChan():
			break waitLoop
		case <-scanFatalCh:
			break waitLoop
		case <-tickCh:
			if _, _, err := agg.FlushToDir(
				*outputDir,
				uint64(time.Now().UnixNano()),
				collectSchemaRejections(explicitRejections, scannerPtr.Load()),
				*maxDeltaFiles,
				*maxDeltaBytes,
			); err != nil {
				flushErr = fmt.Errorf("flush delta dir %s: %w", *outputDir, err)
				break waitLoop
			}
		}
	}
	if timer != nil {
		timer.Stop()
	}
	if ticker != nil {
		ticker.Stop()
	}
	cancelScan()
	if s := scannerPtr.Load(); s != nil {
		s.Stop()
	}

	bpfCounts, countsErr := engine.Close()
	if fatalErr := engine.FatalErr(); fatalErr != nil {
		if obsSrv != nil {
			obsSrv.SetFatal(true)
		}
		return fatalErr
	}
	scanFatalMu.Lock()
	sfErr := scanFatalErr
	scanFatalMu.Unlock()
	if sfErr != nil {
		if obsSrv != nil {
			obsSrv.SetFatal(true)
		}
		return sfErr
	}
	if flushErr != nil {
		if obsSrv != nil {
			obsSrv.SetFatal(true)
		}
		return flushErr
	}
	if countsErr != nil {
		if obsSrv != nil {
			obsSrv.SetFatal(true)
		}
		return countsErr
	}
	if agg != nil {
		if _, _, err := agg.FlushToDir(
			*outputDir,
			uint64(time.Now().UnixNano()),
			collectSchemaRejections(explicitRejections, scannerPtr.Load()),
			*maxDeltaFiles,
			*maxDeltaBytes,
		); err != nil {
			return fmt.Errorf("final flush delta dir %s: %w", *outputDir, err)
		}
		if !collectLegacy {
			return nil
		}
	}

	targetByPID := make(map[uint32]targetSummary)
	for _, t := range explicitAdmitted {
		meta := discovery.ParseCgroupContainerMeta(t.CgroupPath, t.CgroupID)
		targetByPID[t.PID] = targetSummary{
			PID:         t.PID,
			UID:         t.UID,
			StartTicks:  t.StartTicks,
			CgroupPath:  t.CgroupPath,
			CgroupID:    t.CgroupID,
			PodUID:      meta.PodUID,
			ContainerID: meta.ContainerID,
			Runtime:     meta.Runtime,
			Label:       t.Label,
			JVMBuildID:  t.JVMBuildID,
			JVMSHA256:   t.JVMSHA256,
		}
	}
	rejectionsOut := append([]rejectionRecord(nil), explicitRejections...)
	if sc := scannerPtr.Load(); sc != nil {
		act, rejs := sc.Snapshot()
		for _, a := range act {
			targetByPID[a.Target.PID] = targetSummary{
				PID:         a.Target.PID,
				UID:         a.Target.UID,
				StartTicks:  a.Target.StartTicks,
				CgroupPath:  a.Target.CgroupPath,
				CgroupID:    a.Target.CgroupID,
				PodUID:      a.Meta.PodUID,
				ContainerID: a.Meta.ContainerID,
				Runtime:     a.Meta.Runtime,
				Label:       a.Target.Label,
				JVMBuildID:  a.Target.JVMBuildID,
				JVMSHA256:   a.Target.JVMSHA256,
			}
		}
		for _, r := range rejs {
			rejectionsOut = append(rejectionsOut, rejectionRecord{
				PID:    r.PID,
				Reason: r.Reason,
				Error:  r.Error,
			})
		}
	}

	targetsOut := make([]targetSummary, 0, len(targetByPID))
	for _, ts := range targetByPID {
		targetsOut = append(targetsOut, ts)
	}
	sort.Slice(targetsOut, func(i, j int) bool { return targetsOut[i].PID < targetsOut[j].PID })

	obsList, qualOut := legacy.snapshot()

	sort.Slice(obsList, func(i, j int) bool {
		if obsList[i].PID != obsList[j].PID {
			return obsList[i].PID < obsList[j].PID
		}
		if obsList[i].Syscall != obsList[j].Syscall {
			return obsList[i].Syscall < obsList[j].Syscall
		}
		if obsList[i].Path != obsList[j].Path {
			return obsList[i].Path < obsList[j].Path
		}
		if obsList[i].NetAddr != obsList[j].NetAddr {
			return obsList[i].NetAddr < obsList[j].NetAddr
		}
		return obsList[i].CanonicalStackID < obsList[j].CanonicalStackID
	})

	doc := reportDocument{
		SchemaVersion:      1,
		PolicyEligibility:  false,
		CoverageComplete:   false,
		Targets:            targetsOut,
		UnpinnedRejections: rejectionsOut,
		BPFCounts:          bpfCounts,
		QualityCounts:      qualOut,
		Observations:       obsList,
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if *outputPath == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0755); err != nil {
		return err
	}
	tmp := *outputPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, *outputPath)
}

func collectSchemaRejections(explicit []rejectionRecord, scanner *discovery.Scanner) []schema.UnpinnedRejection {
	var out []schema.UnpinnedRejection
	for _, r := range explicit {
		out = append(out, schema.UnpinnedRejection{
			PID:    r.PID,
			Reason: r.Reason,
			Error:  r.Error,
		})
	}
	if scanner != nil {
		_, rejs := scanner.Snapshot()
		for _, r := range rejs {
			out = append(out, schema.UnpinnedRejection{
				PID:    r.PID,
				Reason: r.Reason,
				Error:  r.Error,
			})
		}
	}
	return out
}

func monotonicRejections(explicit []rejectionRecord, scanner *discovery.Scanner) uint64 {
	total := uint64(len(explicit))
	if scanner != nil {
		total += scanner.TotalRejections()
	}
	return total
}

func parsePIDCSV(raw string) ([]uint32, error) {
	var out []uint32
	seen := make(map[uint32]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, err := strconv.ParseUint(part, 10, 32)
		if err != nil || v == 0 {
			return nil, fmt.Errorf("invalid pid %q", part)
		}
		pid := uint32(v)
		if !seen[pid] {
			seen[pid] = true
			out = append(out, pid)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--pid produced zero valid PIDs")
	}
	return out, nil
}

type legacyObsKey struct {
	pid           uint32
	syscall       string
	dirfd         int32
	flags         uint64
	resolve       uint64
	path          string
	newPath       string
	netProto      string
	netAddr       string
	netPort       uint16
	netHasPort    bool
	argsKey       string
	argsTruncated bool
	stackID       string
}

type legacyCollector struct {
	mu     sync.Mutex
	q      qualitySummary
	obsMap map[legacyObsKey]*observationSummary
}

func newLegacyCollector() *legacyCollector {
	return &legacyCollector{
		obsMap: make(map[legacyObsKey]*observationSummary),
	}
}

func (l *legacyCollector) record(ev otelwire.EnrichedEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch ev.Status {
	case otelwire.StatusResolved:
		l.q.Resolved++
	case otelwire.StatusColdUnready:
		l.q.ColdUnready++
		return
	case otelwire.StatusDefinitionTimeout:
		l.q.DefinitionTimeout++
		return
	case otelwire.StatusTaskMismatch:
		l.q.TaskMismatch++
		return
	case otelwire.StatusErrorStack:
		l.q.ErrorStack++
		return
	default:
		return
	}
	if ev.CanonicalStackID == "" {
		return
	}
	dirFD := ev.Event.DirFD
	if ev.Event.Kind == otelwire.EventExec {
		dirFD = ev.Event.ExecDirFD
	}
	argsKey := strings.Join(ev.Event.ExecArgs, "\x00")
	k := legacyObsKey{
		pid:           ev.Event.TGID,
		syscall:       ev.Event.LinuxSyscallName(),
		dirfd:         dirFD,
		flags:         ev.Event.OpenFlags,
		resolve:       ev.Event.OpenResolve,
		path:          ev.Event.Path,
		newPath:       ev.Event.NewPath,
		netProto:      ev.Event.NetProto,
		netAddr:       ev.Event.NetAddr,
		netPort:       ev.Event.NetPort,
		netHasPort:    ev.Event.NetHasPort,
		argsKey:       argsKey,
		argsTruncated: ev.Event.ExecArgsTruncated,
		stackID:       ev.CanonicalStackID,
	}
	cur, ok := l.obsMap[k]
	if !ok {
		var portPtr *uint16
		if ev.Event.NetHasPort {
			p := ev.Event.NetPort
			portPtr = &p
		}
		var openFlagsPtr *uint64
		if ev.Event.Kind == otelwire.EventOpenat || ev.Event.Kind == otelwire.EventOpenat2 {
			f := ev.Event.OpenFlags
			openFlagsPtr = &f
		}
		l.obsMap[k] = &observationSummary{
			PID:               ev.Event.TGID,
			CgroupID:          ev.Event.CgroupID,
			Syscall:           ev.Event.LinuxSyscallName(),
			DirFD:             dirFD,
			OpenFlags:         openFlagsPtr,
			OpenResolve:       ev.Event.OpenResolve,
			Path:              ev.Event.Path,
			NewPath:           ev.Event.NewPath,
			NetProto:          ev.Event.NetProto,
			NetAddr:           ev.Event.NetAddr,
			NetPort:           portPtr,
			SpawnCorrelated:   ev.Event.FlagsBits&otelwire.FlagSpawnCorrelated != 0,
			ExecArgs:          ev.Event.ExecArgs,
			ExecArgsTruncated: ev.Event.ExecArgsTruncated,
			CanonicalStackID:  ev.CanonicalStackID,
			Frames:           ev.Frames,
			Count:            1,
			FirstSeenNS:      ev.Event.CaptureBootNS,
			LastSeenNS:       ev.Event.CaptureBootNS,
		}
		return
	}
	cur.Count++
	if ev.Event.CaptureBootNS != 0 && (cur.FirstSeenNS == 0 || ev.Event.CaptureBootNS < cur.FirstSeenNS) {
		cur.FirstSeenNS = ev.Event.CaptureBootNS
	}
	if ev.Event.CaptureBootNS > cur.LastSeenNS {
		cur.LastSeenNS = ev.Event.CaptureBootNS
	}
}

func (l *legacyCollector) snapshot() ([]observationSummary, qualitySummary) {
	l.mu.Lock()
	defer l.mu.Unlock()
	obsList := make([]observationSummary, 0, len(l.obsMap))
	for _, v := range l.obsMap {
		obsList = append(obsList, *v)
	}
	return obsList, l.q
}

func toObservedEvent(ev otelwire.EnrichedEvent) schema.ObservedEvent {
	return schema.ObservedEvent{
		CaptureBootNS:     ev.Event.CaptureBootNS,
		ProcessStartTicks: ev.Event.ProcessStartTicks,
		CgroupID:          ev.Event.CgroupID,
		TGID:              ev.Event.TGID,
		TID:               ev.Event.TID,
		SyscallNR:         ev.Event.SyscallNR,
		Syscall:           ev.Event.LinuxSyscallName(),
		EventKind:         uint16(ev.Event.Kind),
		FlagsBits:         ev.Event.FlagsBits,
		DirFD:             ev.Event.DirFD,
		NewDirFD:          ev.Event.NewDirFD,
		OpenFlags:         ev.Event.OpenFlags,
		OpenResolve:       ev.Event.OpenResolve,
		NetFamily:         ev.Event.NetFamily,
		NetSockType:       ev.Event.NetSockType,
		NetProtocol:       ev.Event.NetProtocol,
		NetPort:           ev.Event.NetPort,
		NetHasPort:        ev.Event.NetHasPort,
		NetAddr:           ev.Event.NetAddr,
		NetProto:          ev.Event.NetProto,
		Path:              ev.Event.Path,
		NewPath:           ev.Event.NewPath,
		ExecArgs:          ev.Event.ExecArgs,
		ExecArgsTruncated: ev.Event.ExecArgsTruncated,
		CanonicalStackID:  ev.CanonicalStackID,
		Frames:            ev.Frames,
		Status:            string(ev.Status),
	}
}
