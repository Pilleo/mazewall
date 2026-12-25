package aggregate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"io.mazewall/ig-enricher/internal/discovery"
	"io.mazewall/ig-enricher/internal/schema"
)

const (
	DefaultMaxOpenEntries = 2048
	DefaultMaxExecEntries = 512
	DefaultMaxNetEntries  = 1024
)

// Options configures partition quotas and node identity for delta aggregation.
type Options struct {
	Node          string
	MaxOpen       int
	MaxExec       int
	MaxNet        int
	WindowStartNS uint64
}

type obsKey struct {
	behaviorKey       string
	normalizedStackID string
}

type classBucket struct {
	items     map[obsKey]*schema.DeltaObservation
	truncated bool
}

type partitionState struct {
	PodUID              string
	ContainerID         string
	CgroupID            uint64
	CgroupPath          string
	HostPIDFallback     string
	JVMLabel            string
	JVMBuildID          string
	JVMSHA256           string
	Quality             schema.QualityCounts
	Buckets             map[string]*classBucket
	TruncatedCategories map[string]bool
}

// Aggregator normalizes, deduplicates, and quota-bounds observed JVM syscall events.
type Aggregator struct {
	mu            sync.Mutex
	node          string
	quotas        map[string]int
	seq           uint64
	windowStartNS uint64
	partitions    map[string]*partitionState
}

// NewAggregator creates a bounded delta Aggregator.
func NewAggregator(opts Options) *Aggregator {
	node := strings.TrimSpace(opts.Node)
	if node == "" {
		if hn, err := os.Hostname(); err == nil && hn != "" {
			node = hn
		} else {
			node = "unknown-node"
		}
	}
	maxOpen := opts.MaxOpen
	if maxOpen <= 0 {
		maxOpen = DefaultMaxOpenEntries
	}
	maxExec := opts.MaxExec
	if maxExec <= 0 {
		maxExec = DefaultMaxExecEntries
	}
	maxNet := opts.MaxNet
	if maxNet <= 0 {
		maxNet = DefaultMaxNetEntries
	}
	startNS := opts.WindowStartNS
	if startNS == 0 {
		startNS = uint64(time.Now().UnixNano())
	}
	return &Aggregator{
		node:          node,
		windowStartNS: startNS,
		quotas: map[string]int{
			"open": maxOpen,
			"fs":   maxOpen,
			"exec": maxExec,
			"net":  maxNet,
		},
		partitions: make(map[string]*partitionState),
	}
}

func (a *Aggregator) partitionFor(target discovery.ActiveTarget, ev schema.ObservedEvent) *partitionState {
	key := fmt.Sprintf("cg:%d:%s", target.Meta.CgroupID, target.Target.JVMSHA256)
	if target.Meta.CgroupID == 0 {
		key = fmt.Sprintf("pid:%d:%s", ev.TGID, target.Target.JVMSHA256)
	}
	ps, ok := a.partitions[key]
	if !ok {
		ps = &partitionState{
			PodUID:              target.Meta.PodUID,
			ContainerID:         target.Meta.ContainerID,
			CgroupID:            target.Meta.CgroupID,
			CgroupPath:          target.Meta.CgroupPath,
			JVMLabel:            target.Target.Label,
			JVMBuildID:          target.Target.JVMBuildID,
			JVMSHA256:           target.Target.JVMSHA256,
			Buckets:             make(map[string]*classBucket),
			TruncatedCategories: make(map[string]bool),
		}
		if ps.ContainerID == "" && ev.TGID != 0 {
			ps.HostPIDFallback = fmt.Sprintf("pid:%d", ev.TGID)
		}
		a.partitions[key] = ps
	}
	return ps
}

// Record ingests one ObservedEvent with its resolved target metadata.
func (a *Aggregator) Record(target discovery.ActiveTarget, ev schema.ObservedEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()

	ps := a.partitionFor(target, ev)
	switch ev.Status {
	case "resolved":
		ps.Quality.Resolved++
	case "cold_unready":
		ps.Quality.ColdUnready++
		return
	case "error_stack":
		ps.Quality.ErrorStack++
		return
	default:
		if len(ev.Frames) == 0 {
			ps.Quality.ErrorStack++
			return
		}
		ps.Quality.Resolved++
	}

	scope := schema.JVMScope{
		Label:      target.Target.Label,
		JVMBuildID: target.Target.JVMBuildID,
		JVMSHA256:  target.Target.JVMSHA256,
	}
	canonID, err := schema.CanonicalStackID(scope, ev.Frames)
	if err != nil {
		ps.Quality.ErrorStack++
		return
	}
	normID := NormalizedStackID(scope, ev.Frames)
	class := BehaviorClass(ev.EventKind)
	syscall := schema.SyscallName(ev.SyscallNR)
	normPath := NormalizePath(ev.Path)
	normNewPath := NormalizePath(ev.NewPath)

	var openFlags []string
	var netPort *uint16
	behaviorKey := syscall + "|" + normPath
	switch class {
	case "open":
		openFlags = DecodeOpenFlags(ev.OpenFlags)
		behaviorKey = fmt.Sprintf("%s|%s|%s", syscall, normPath, strings.Join(openFlags, ","))
	case "fs":
		if normNewPath != "" {
			behaviorKey = fmt.Sprintf("%s|%s->%s", syscall, normPath, normNewPath)
		}
	case "net":
		if ev.NetPort != 0 {
			p := ev.NetPort
			netPort = &p
		}
		behaviorKey = fmt.Sprintf("%s|%s|%s|%d", syscall, ev.NetProto, ev.NetAddr, ev.NetPort)
	case "exec":
		behaviorKey = fmt.Sprintf("%s|%s|%s", syscall, normPath, strings.Join(ev.ExecArgs, "\x00"))
	}

	bucket := ps.Buckets[class]
	if bucket == nil {
		bucket = &classBucket{items: make(map[obsKey]*schema.DeltaObservation)}
		ps.Buckets[class] = bucket
	}
	k := obsKey{behaviorKey: behaviorKey, normalizedStackID: normID}
	if existing, ok := bucket.items[k]; ok {
		existing.Count++
		if ev.CaptureBootNS > existing.LastSeenNS {
			existing.LastSeenNS = ev.CaptureBootNS
		}
		if existing.FirstSeenNS == 0 || (ev.CaptureBootNS != 0 && ev.CaptureBootNS < existing.FirstSeenNS) {
			existing.FirstSeenNS = ev.CaptureBootNS
		}
		return
	}

	quota := a.quotas[class]
	if quota > 0 && len(bucket.items) >= quota {
		bucket.truncated = true
		ps.TruncatedCategories[class] = true
		ps.Quality.Dropped++
		return
	}

	bucket.items[k] = &schema.DeltaObservation{
		Class:             class,
		Syscall:           syscall,
		BehaviorKey:       behaviorKey,
		Path:              normPath,
		NewPath:           normNewPath,
		OpenFlags:         openFlags,
		OpenResolve:       ev.OpenResolve,
		NetProto:          ev.NetProto,
		NetAddr:           ev.NetAddr,
		NetPort:           netPort,
		ExecArgs:          ev.ExecArgs,
		ExecArgsTruncated: (ev.FlagsBits & schema.FlagArgvTruncated) != 0,
		SpawnCorrelated:   (ev.FlagsBits & schema.FlagSpawnCorrelated) != 0,
		CanonicalStackID:  canonID,
		NormalizedStackID: normID,
		Frames:            append([]schema.StackFrame(nil), ev.Frames...),
		Count:             1,
		FirstSeenNS:       ev.CaptureBootNS,
		LastSeenNS:        ev.CaptureBootNS,
	}
}

// Snapshot builds a DeltaDocument from accumulated observations without resetting state.
func (a *Aggregator) Snapshot(windowEndNS uint64) schema.DeltaDocument {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buildDocLocked(windowEndNS, false)
}

// Flush builds a DeltaDocument and resets per-window buckets while advancing seq.
func (a *Aggregator) Flush(windowEndNS uint64) schema.DeltaDocument {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buildDocLocked(windowEndNS, true)
}

func (a *Aggregator) buildDocLocked(windowEndNS uint64, reset bool) schema.DeltaDocument {
	if windowEndNS == 0 {
		windowEndNS = uint64(time.Now().UnixNano())
	}
	a.seq++
	doc := schema.DeltaDocument{
		SchemaVersion:    1,
		Node:             a.node,
		Seq:              a.seq,
		WindowStartNS:    a.windowStartNS,
		WindowEndNS:      windowEndNS,
		PolicyEligibility: false,
		CoverageComplete:  true,
		Containers:       make([]schema.ContainerDelta, 0, len(a.partitions)),
	}

	keys := make([]string, 0, len(a.partitions))
	for k := range a.partitions {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		ps := a.partitions[k]
		cd := schema.ContainerDelta{
			PodUID:          ps.PodUID,
			ContainerID:     ps.ContainerID,
			CgroupID:        ps.CgroupID,
			CgroupPath:      ps.CgroupPath,
			HostPIDFallback: ps.HostPIDFallback,
			JVMLabel:        ps.JVMLabel,
			JVMBuildID:      ps.JVMBuildID,
			JVMSHA256:       ps.JVMSHA256,
			QualityCounts:   ps.Quality,
			Observations:    make([]schema.DeltaObservation, 0),
		}
		for cat := range ps.TruncatedCategories {
			cd.TruncatedCategories = append(cd.TruncatedCategories, cat)
		}
		sort.Strings(cd.TruncatedCategories)
		if len(cd.TruncatedCategories) > 0 {
			doc.CoverageComplete = false
		}
		for _, bucket := range ps.Buckets {
			for _, obs := range bucket.items {
				cd.Observations = append(cd.Observations, *obs)
			}
		}
		sort.Slice(cd.Observations, func(i, j int) bool {
			if cd.Observations[i].BehaviorKey != cd.Observations[j].BehaviorKey {
				return cd.Observations[i].BehaviorKey < cd.Observations[j].BehaviorKey
			}
			return cd.Observations[i].NormalizedStackID < cd.Observations[j].NormalizedStackID
		})
		doc.Containers = append(doc.Containers, cd)
	}

	if reset {
		a.windowStartNS = windowEndNS
		a.partitions = make(map[string]*partitionState)
	}
	return doc
}

// WriteDeltaAtomic writes doc as delta-<seq>.v1.json using write-fsync-rename.
func WriteDeltaAtomic(dir string, doc schema.DeltaDocument) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	name := fmt.Sprintf("delta-%06d.v1.json", doc.Seq)
	finalPath := filepath.Join(dir, name)
	return finalPath, writeFileAtomic(finalPath, data)
}

// WriteJSONAtomic writes doc to an arbitrary output path atomically.
func WriteJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'))
}

func writeFileAtomic(finalPath string, data []byte) error {
	tmpPath := finalPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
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
	return os.Rename(tmpPath, finalPath)
}
