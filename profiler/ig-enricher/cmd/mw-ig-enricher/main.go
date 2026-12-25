package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"

	"io.mazewall/enricher-core/aggregate"
	"io.mazewall/enricher-core/allowlist"
	"io.mazewall/enricher-core/discovery"
	"io.mazewall/enricher-core/preflight"
	"io.mazewall/enricher-core/schema"
	"io.mazewall/ig-enricher/internal/igrunner"
)

var hookedSymbols = []string{
	"__x64_sys_openat",
	"__x64_sys_openat2",
	"__x64_sys_unlink",
	"__x64_sys_unlinkat",
	"__x64_sys_rmdir",
	"__x64_sys_mkdir",
	"__x64_sys_mkdirat",
	"__x64_sys_rename",
	"__x64_sys_renameat",
	"__x64_sys_renameat2",
	"__x64_sys_connect",
	"__x64_sys_bind",
	"__x64_sys_clone",
	"__x64_sys_clone3",
	"__x64_sys_vfork",
	"__x64_sys_execve",
	"__x64_sys_execveat",
}

func probeBPFLoad() error {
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

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "mw-ig-enricher: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("mw-ig-enricher", flag.ContinueOnError)
	targetPID := fs.Int("pid", 0, "target host PID of the JVM container process")
	targetCgroupID := fs.Uint64("cgroup-id", 0, "optional target cgroup v2 ID (used when --pid is 0)")
	containerName := fs.String("container-name", "", "container name label for mw-ig-event.v1 NDJSON output")
	outputPath := fs.String("output", "", "write single-shot DeltaDocument JSON to this path on exit")
	outputDir := fs.String("output-dir", "", "directory for periodic delta-<node>-<windowEndNS>-<seq>.v1.json files")
	ndjsonPath := fs.String("ndjson-out", "", "path to write mw-ig-event.v1 NDJSON lines (use '-' for stdout)")
	allowlistPath := fs.String("allowlist", "", "optional pinned JVM allowlist JSON file (defaults to built-in Temurin 25)")
	nodeName := fs.String("node", "", "node name recorded in DeltaDocument")
	duration := fs.Duration("duration", 0, "optional capture duration (0 runs until SIGINT/SIGTERM)")
	flushInterval := fs.Duration("flush-interval", 30*time.Second, "periodic delta flush interval when --output-dir is set")
	cooldownNS := fs.Uint64("cooldown-ns", 100000000, "token-bucket refill interval in ns per (cgroup, syscall)")
	cooldownBurst := fs.Uint("cooldown-burst", 8, "token-bucket burst per (cgroup, syscall); 0 disables throttling")
	captureArgv := fs.Bool("capture-argv", false, "capture bounded execve/execveat argv (redacted)")
	skipPreflight := fs.Bool("skip-preflight", false, "skip host kernel preflight checks (for controlled tests)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *targetPID <= 0 && *targetCgroupID == 0 {
		return fmt.Errorf("at least one of --pid or --cgroup-id is required")
	}

	var al *allowlist.Allowlist
	var err error
	if *allowlistPath != "" {
		al, err = allowlist.LoadFile(*allowlistPath)
		if err != nil {
			return fmt.Errorf("load allowlist: %w", err)
		}
	} else {
		al, err = allowlist.New(allowlist.DefaultConfig())
		if err != nil {
			return fmt.Errorf("compile allowlist: %w", err)
		}
	}

	var host preflight.HostInfo
	if !*skipPreflight {
		host, err = preflight.CheckWithProbe(hookedSymbols, probeBPFLoad)
		if err != nil {
			return fmt.Errorf("preflight failed: %w", err)
		}
	}

	var target discovery.ActiveTarget
	if *targetPID > 0 {
		admitted, err := al.VerifyTarget(uint32(*targetPID), 0)
		if err != nil {
			return fmt.Errorf("verify target pid %d: %w", *targetPID, err)
		}
		if !*skipPreflight {
			if err := preflight.CheckTargetContainerIsolation(host, admitted.PID, admitted.UID, admitted.CgroupPath, admitted.CgroupID); err != nil {
				return fmt.Errorf("target isolation check failed: %w", err)
			}
		}
		target = discovery.ActiveTarget{
			Target: admitted,
			Meta:   discovery.ParseCgroupContainerMeta(admitted.CgroupPath, admitted.CgroupID),
		}
	} else {
		if !*skipPreflight {
			if err := preflight.CheckCgroupIDIsolation(host, *targetCgroupID); err != nil {
				return fmt.Errorf("target cgroup isolation check failed: %w", err)
			}
		}
		admittedList, err := al.VerifyCgroupTargets(*targetCgroupID, "/proc", "/sys/fs/cgroup")
		if err != nil {
			return fmt.Errorf("verify target cgroup %d: %w", *targetCgroupID, err)
		}
		admitted := admittedList[0]
		if !*skipPreflight {
			for _, t := range admittedList {
				if err := preflight.CheckTargetContainerIsolation(host, t.PID, t.UID, t.CgroupPath, t.CgroupID); err != nil {
					return fmt.Errorf("target cgroup isolation check failed on pid %d: %w", t.PID, err)
				}
			}
		}
		target = discovery.ActiveTarget{
			Target: admitted,
			Meta:   discovery.ParseCgroupContainerMeta(admitted.CgroupPath, admitted.CgroupID),
		}
	}

	var ndOut io.Writer
	var ndFile *os.File
	if *ndjsonPath != "" {
		if *ndjsonPath == "-" {
			ndOut = os.Stdout
		} else {
			f, err := os.OpenFile(*ndjsonPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return fmt.Errorf("open ndjson-out: %w", err)
			}
			ndFile = f
			ndOut = f
			defer f.Close()
		}
	}

	agg := aggregate.NewAggregator(aggregate.Options{Node: *nodeName})
	var singleShotAgg *aggregate.Aggregator
	if *outputPath != "" && *outputDir != "" {
		singleShotAgg = aggregate.NewAggregator(aggregate.Options{Node: *nodeName})
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	var flushDone chan struct{}
	if *outputDir != "" && *flushInterval > 0 {
		flushDone = make(chan struct{})
		go func() {
			defer close(flushDone)
			t := time.NewTicker(*flushInterval)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					if _, _, err := agg.FlushToDir(*outputDir, uint64(time.Now().UnixNano()), nil, 0, 0); err != nil {
						fmt.Fprintf(os.Stderr, "mw-ig-enricher: flush error: %v\n", err)
					}
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	scope := schema.JVMScope{
		Label:      target.Target.Label,
		JVMBuildID: target.Target.JVMBuildID,
		JVMSHA256:  target.Target.JVMSHA256,
	}

	runErr := igrunner.Run(ctx, igrunner.RunConfig{
		TargetPID:      *targetPID,
		StartTicks:     target.Target.StartTicks,
		TargetCgroupID: *targetCgroupID,
		SelfTGID:       host.SelfPID,
		RootCgroupID:   host.RootCgroupID,
		SelfCgroupID:   host.SelfCgroupID,
		ContainerName:  *containerName,
		CooldownNS:     *cooldownNS,
		CooldownBurst:  uint32(*cooldownBurst),
		CaptureArgv:    *captureArgv,
		NDJSONOut:      ndOut,
		OnEvent: func(rawJSON []byte) error {
			ev, err := igrunner.DecodeIGEvent(rawJSON)
			if err != nil {
				return nil
			}
			if ev.Status == schema.StatusResolved && len(ev.Frames) > 0 {
				if cid, cerr := schema.CanonicalStackID(scope, ev.Frames); cerr == nil {
					ev.CanonicalStackID = cid
				} else {
					ev.Status = schema.StatusErrorStack
				}
			}
			agg.Record(ev, target.Target, target.Meta)
			if singleShotAgg != nil {
				singleShotAgg.Record(ev, target.Target, target.Meta)
			}
			return nil
		},
	})

	if flushDone != nil {
		stop()
		<-flushDone
	}
	if ndFile != nil {
		_ = ndFile.Sync()
	}

	nowNS := uint64(time.Now().UnixNano())
	if *outputPath != "" {
		src := agg
		if singleShotAgg != nil {
			src = singleShotAgg
		}
		doc := src.FlushWindow(nowNS, nil)
		if err := writeJSONAtomic(*outputPath, doc); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	}
	if *outputDir != "" {
		if _, _, err := agg.FlushToDir(*outputDir, nowNS, nil, 0, 0); err != nil {
			return fmt.Errorf("write final delta: %w", err)
		}
	}
	return runErr
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}
