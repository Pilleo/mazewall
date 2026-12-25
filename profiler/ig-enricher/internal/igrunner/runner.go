package igrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	jsonformatter "github.com/inspektor-gadget/inspektor-gadget/pkg/datasource/formatters/json"
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/environment/local"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ebpf"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/localmanager"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ustack"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer/otel"
)

// RunConfig configures one programmatic Inspektor Gadget capture session.
type RunConfig struct {
	TargetPID      int
	StartTicks     uint64
	TargetCgroupID uint64
	SelfTGID       uint32
	RootCgroupID   uint64
	SelfCgroupID   uint64
	ContainerName  string
	CooldownNS     uint64
	CooldownBurst  uint32
	CaptureArgv    bool
	NDJSONOut      io.Writer
	OnEvent        func(rawJSON []byte) error
}

// Run executes the embedded mw-jvm-syscalls gadget locally via IG runtime/local
// with OTel eBPF stack unwinding enabled.
func Run(ctx context.Context, cfg RunConfig) error {
	store, err := openEmbeddedStore(EmbeddedGadgetOCITar)
	if err != nil {
		return err
	}
	defer store.Close()

	rt := local.New()
	if err := rt.Init(nil); err != nil {
		return fmt.Errorf("init IG local runtime: %w", err)
	}
	defer rt.Close()

	var (
		mu        sync.Mutex
		outputErr error
		ndEnc     *json.Encoder
	)
	if cfg.NDJSONOut != nil {
		ndEnc = json.NewEncoder(cfg.NDJSONOut)
	}

	sinkOp := simple.New(
		"mw-ig-enricher-sink",
		simple.WithPriority(1000),
		simple.OnInit(func(gc operators.GadgetContext) error {
			for _, ds := range gc.GetDataSources() {
				formatter, err := jsonformatter.New(ds, jsonformatter.WithShowAll(true))
				if err != nil {
					return err
				}
				if err := ds.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
					raw := formatter.Marshal(data)
					mu.Lock()
					defer mu.Unlock()
					if outputErr != nil {
						return outputErr
					}
					if ndEnc != nil {
						if ev, derr := DecodeIGEvent(raw); derr == nil {
							if err := ndEnc.Encode(ToNDJSONEvent(ev, cfg.ContainerName)); err != nil {
								outputErr = err
								gc.Cancel()
								return err
							}
						}
					}
					if cfg.OnEvent != nil {
						if err := cfg.OnEvent(raw); err != nil {
							outputErr = err
							gc.Cancel()
							return err
						}
					}
					return nil
				}, 1000); err != nil {
					return err
				}
			}
			return nil
		}),
	)

	lmOp := localmanager.LocalManagerOperator
	gc := gadgetcontext.New(
		ctx,
		store.Reference(),
		gadgetcontext.WithName("mw-jvm-syscalls"),
		gadgetcontext.WithOrasReadonlyTarget(store.Target()),
		gadgetcontext.WithDataOperators(ocihandler.OciHandler, lmOp, &ustack.Operator{}, sinkOp),
	)

	params := map[string]string{
		"operator.oci.ebpf.collect_ustack":     "true",
		"operator.oci.ebpf.collect_otel_stack": "true",
		"operator.oci.ebpf.capture_argv":       strconv.FormatBool(cfg.CaptureArgv),
		"operator.ustack.symbolizers":          "otel-ebpf-profiler",
	}
	if cfg.TargetPID > 0 {
		params["operator.oci.ebpf.target_pid"] = strconv.Itoa(cfg.TargetPID)
	}
	if cfg.StartTicks > 0 {
		params["operator.oci.ebpf.target_start_ticks"] = strconv.FormatUint(cfg.StartTicks, 10)
	}
	if cfg.TargetCgroupID > 0 {
		params["operator.oci.ebpf.target_cgroup_id"] = strconv.FormatUint(cfg.TargetCgroupID, 10)
	}
	if cfg.SelfTGID > 0 {
		params["operator.oci.ebpf.self_tgid"] = strconv.FormatUint(uint64(cfg.SelfTGID), 10)
	}
	if cfg.RootCgroupID > 0 {
		params["operator.oci.ebpf.root_cgroup_id"] = strconv.FormatUint(cfg.RootCgroupID, 10)
	}
	if cfg.SelfCgroupID > 0 {
		params["operator.oci.ebpf.self_cgroup_id"] = strconv.FormatUint(cfg.SelfCgroupID, 10)
	}
	if cfg.CooldownNS > 0 {
		params["operator.oci.ebpf.cooldown_ns"] = strconv.FormatUint(cfg.CooldownNS, 10)
	}
	params["operator.oci.ebpf.cooldown_burst"] = strconv.FormatUint(uint64(cfg.CooldownBurst), 10)

	err = rt.RunGadget(gc, nil, params)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		err = nil
	}
	mu.Lock()
	defer mu.Unlock()
	return errors.Join(err, outputErr)
}
