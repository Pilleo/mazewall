package aggregate

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"io.mazewall/jvm-enricher/internal/discovery"
	"io.mazewall/jvm-enricher/internal/otelwire"
	"io.mazewall/jvm-enricher/internal/schema"
)

const (
	DefaultMaxOpenEntries = 2048
	DefaultMaxExecEntries = 512
	DefaultMaxNetEntries  = 1024
	DefaultMaxDeltaFiles  = 256
	DefaultMaxDeltaBytes  = 128 * 1024 * 1024 // 128 MiB
)

// Options configures partition quotas and node identity for periodic delta aggregation.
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
	EphemeralPorts      map[string]map[uint16]struct{}
	EphemeralLatched    map[string]bool
}

// Stats summarizes cumulative delta flush, category truncation, and retention GC counters.
type Stats struct {
	Flushes             uint64
	TruncatedCategories uint64
	EvictedFiles        uint64
}

// Aggregator normalizes, deduplicates, and quota-bounds JVM syscall stacks per container partition.
type Aggregator struct {
	mu                    sync.Mutex
	node                  string
	quotas                map[string]int
	seq                   uint64
	windowStartNS         uint64
	lastWindowEndNS       uint64
	hasFlushed            bool
	lastFlushedRejections []schema.UnpinnedRejection
	flushes               uint64
	truncatedTotal        uint64
	evictedFiles          uint64
	partitions            map[string]*partitionState
}

// NewAggregator creates a bounded delta Aggregator with Phase 3 defaults.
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

func partitionKey(ev otelwire.EnrichedEvent, meta discovery.LocalContainerMeta) (key string, hostFallback string) {
	if meta.PodUID != "" || meta.ContainerID != "" {
		return fmt.Sprintf("%s|%s|%d", meta.PodUID, meta.ContainerID, ev.Target.CgroupID), ""
	}
	if ev.Target.CgroupID != 0 {
		return fmt.Sprintf("cg|%d", ev.Target.CgroupID), ""
	}
	fb := fmt.Sprintf("host-pid-%d-%d", ev.Event.TGID, ev.Event.ProcessStartTicks)
	return "host|" + fb, fb
}

func (a *Aggregator) getOrCreatePartition(ev otelwire.EnrichedEvent, meta discovery.LocalContainerMeta) *partitionState {
	pk, fb := partitionKey(ev, meta)
	if p, ok := a.partitions[pk]; ok {
		return p
	}
	p := &partitionState{
		PodUID:              meta.PodUID,
		ContainerID:         meta.ContainerID,
		CgroupID:            ev.Target.CgroupID,
		CgroupPath:          ev.Target.CgroupPath,
		HostPIDFallback:     fb,
		JVMLabel:            ev.Target.Label,
		JVMBuildID:          ev.Target.JVMBuildID,
		JVMSHA256:           ev.Target.JVMSHA256,
		Buckets:             make(map[string]*classBucket),
		TruncatedCategories: make(map[string]bool),
		EphemeralPorts:      make(map[string]map[uint16]struct{}),
		EphemeralLatched:    make(map[string]bool),
	}
	if p.CgroupID == 0 {
		p.CgroupID = ev.Event.CgroupID
	}
	a.partitions[pk] = p
	return p
}

// Record ingests one EnrichedEvent into its container partition's current window.
func (a *Aggregator) Record(ev otelwire.EnrichedEvent, meta discovery.LocalContainerMeta) {
	a.mu.Lock()
	defer a.mu.Unlock()

	p := a.getOrCreatePartition(ev, meta)
	switch ev.Status {
	case otelwire.StatusResolved:
		p.Quality.Resolved++
	case otelwire.StatusColdUnready:
		p.Quality.ColdUnready++
		return
	case otelwire.StatusDefinitionTimeout:
		p.Quality.DefinitionTimeout++
		return
	case otelwire.StatusTaskMismatch:
		p.Quality.TaskMismatch++
		return
	case otelwire.StatusErrorStack:
		p.Quality.ErrorStack++
		return
	default:
		return
	}

	if ev.CanonicalStackID == "" {
		p.Quality.Dropped++
		return
	}

	class, behaviorKey, normPath, openFlags := BuildBehaviorKey(ev.Event)
	normFrames := NormalizeFrames(ev.Frames)
	scope := schema.JVMScope{
		Label:      ev.Target.Label,
		JVMBuildID: ev.Target.JVMBuildID,
		JVMSHA256:  ev.Target.JVMSHA256,
	}
	normStackID, err := schema.CanonicalStackID(scope, normFrames)
	if err != nil {
		p.Quality.Dropped++
		return
	}

	bucket := p.Buckets[class]
	if bucket == nil {
		bucket = &classBucket{items: make(map[obsKey]*schema.DeltaObservation)}
		p.Buckets[class] = bucket
	}

	k := obsKey{behaviorKey: behaviorKey, normalizedStackID: normStackID}
	if existing, ok := bucket.items[k]; ok {
		mergeObservation(existing, ev.Event.CaptureBootNS)
		return
	}

	var portPtr *uint16
	if ev.Event.NetHasPort {
		portCopy := ev.Event.NetPort
		portPtr = &portCopy
	}
	if class == "net" && portPtr != nil && *portPtr >= DefaultEphemeralPortMin {
		dir := "egress"
		if ev.Event.Kind == otelwire.EventBind {
			dir = "ingress"
		}
		proto := ev.Event.NetProto
		if proto == "" {
			proto = "unknown"
		}
		peerKey := fmt.Sprintf("%s:%s:%s", dir, proto, ev.Event.NetAddr)
		threshold := DefaultRemoteEphemeralThreshold
		if ip, parseErr := netip.ParseAddr(ev.Event.NetAddr); parseErr == nil && ip.IsLoopback() {
			threshold = DefaultLoopbackEphemeralThreshold
		}
		collapsedKey := fmt.Sprintf("net:%s:<ephemeral>", peerKey)
		if !p.EphemeralLatched[peerKey] {
			seen := p.EphemeralPorts[peerKey]
			if seen == nil {
				seen = make(map[uint16]struct{})
				p.EphemeralPorts[peerKey] = seen
			}
			seen[*portPtr] = struct{}{}
			if len(seen) > threshold {
				p.EphemeralLatched[peerKey] = true
				delete(p.EphemeralPorts, peerKey)
				prefix := fmt.Sprintf("net:%s:", peerKey)
				for itemKey, item := range bucket.items {
					if item.NetPort != nil && *item.NetPort >= DefaultEphemeralPortMin && strings.HasPrefix(itemKey.behaviorKey, prefix) {
						delete(bucket.items, itemKey)
						ck := obsKey{behaviorKey: collapsedKey, normalizedStackID: itemKey.normalizedStackID}
						if existing, exists := bucket.items[ck]; exists {
							existing.Count += item.Count
							if item.FirstSeenNS != 0 && (existing.FirstSeenNS == 0 || item.FirstSeenNS < existing.FirstSeenNS) {
								existing.FirstSeenNS = item.FirstSeenNS
							}
							if item.LastSeenNS > existing.LastSeenNS {
								existing.LastSeenNS = item.LastSeenNS
							}
						} else {
							item.BehaviorKey = collapsedKey
							item.NetPort = nil
							bucket.items[ck] = item
						}
					}
				}
			}
		}
		if p.EphemeralLatched[peerKey] {
			behaviorKey = collapsedKey
			portPtr = nil
			k = obsKey{behaviorKey: behaviorKey, normalizedStackID: normStackID}
			if existing, exists := bucket.items[k]; exists {
				mergeObservation(existing, ev.Event.CaptureBootNS)
				return
			}
		}
	}

	limit := a.quotas[class]
	if limit > 0 && len(bucket.items) >= limit {
		if class == "open" {
			if collapsedPath, ok := CollapseDeepestDynamicSegment(normPath); ok {
				collapsedKey := fmt.Sprintf("open:%s:%s", collapsedPath, strings.Join(openFlags, ","))
				ck := obsKey{behaviorKey: collapsedKey, normalizedStackID: normStackID}
				if existing, exists := bucket.items[ck]; exists {
					mergeObservation(existing, ev.Event.CaptureBootNS)
					return
				}
				behaviorKey = collapsedKey
				normPath = collapsedPath
				k = ck
			}
		}
		if len(bucket.items) >= limit {
			bucket.truncated = true
			p.TruncatedCategories[class] = true
			p.Quality.Dropped++
			return
		}
	}

	obsPath := normPath
	obsNewPath := ""
	if ev.Event.Kind == otelwire.EventConnect || ev.Event.Kind == otelwire.EventBind {
		obsPath = ""
	}
	if ev.Event.Kind == otelwire.EventRename {
		obsNewPath = NormalizePath(ev.Event.NewPath, ev.Event.NewDirFD)
	}
	bucket.items[k] = &schema.DeltaObservation{
		Class:             class,
		Syscall:           ev.Event.LinuxSyscallName(),
		BehaviorKey:       behaviorKey,
		Path:              obsPath,
		NewPath:           obsNewPath,
		OpenFlags:         openFlags,
		OpenResolve:       ev.Event.OpenResolve,
		NetProto:          ev.Event.NetProto,
		NetAddr:           ev.Event.NetAddr,
		NetPort:           portPtr,
		ExecArgs:          slices.Clone(ev.Event.ExecArgs),
		ExecArgsTruncated: ev.Event.ExecArgsTruncated,
		SpawnCorrelated:   ev.Event.FlagsBits&otelwire.FlagSpawnCorrelated != 0,
		CanonicalStackID:  ev.CanonicalStackID,
		NormalizedStackID: normStackID,
		Frames:            normFrames,
		Count:             1,
		FirstSeenNS:       ev.Event.CaptureBootNS,
		LastSeenNS:        ev.Event.CaptureBootNS,
	}
}

// Kind helper isn't on EnrichedEvent; handle direct field access safely above.
func mergeObservation(obs *schema.DeltaObservation, seenNS uint64) {
	obs.Count++
	if seenNS != 0 && (obs.FirstSeenNS == 0 || seenNS < obs.FirstSeenNS) {
		obs.FirstSeenNS = seenNS
	}
	if seenNS > obs.LastSeenNS {
		obs.LastSeenNS = seenNS
	}
}

// FlushWindow snapshots current window observations into a DeltaDocument and resets per-window counters.
func (a *Aggregator) FlushWindow(nowNS uint64, rejections []schema.UnpinnedRejection) schema.DeltaDocument {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, doc := a.flushWindowLocked(nowNS, rejections, true)
	return doc
}

func sortSchemaRejections(in []schema.UnpinnedRejection) []schema.UnpinnedRejection {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	sort.Slice(out, func(i, j int) bool {
		if out[i].PID != out[j].PID {
			return out[i].PID < out[j].PID
		}
		if out[i].Reason != out[j].Reason {
			return out[i].Reason < out[j].Reason
		}
		return out[i].Error < out[j].Error
	})
	return out
}

func (a *Aggregator) flushWindowLocked(nowNS uint64, rejections []schema.UnpinnedRejection, allowEmpty bool) (bool, schema.DeltaDocument) {
	if nowNS == 0 {
		nowNS = uint64(time.Now().UnixNano())
	}
	if nowNS < a.lastWindowEndNS {
		nowNS = a.lastWindowEndNS
	}
	sortedRej := sortSchemaRejections(rejections)

	containers := make([]schema.ContainerDelta, 0, len(a.partitions))
	keys := make([]string, 0, len(a.partitions))
	for pk := range a.partitions {
		keys = append(keys, pk)
	}
	sort.Strings(keys)

	for _, pk := range keys {
		p := a.partitions[pk]
		var obsList []schema.DeltaObservation
		for _, bucket := range p.Buckets {
			for _, item := range bucket.items {
				obsList = append(obsList, *item)
			}
		}
		sort.Slice(obsList, func(i, j int) bool {
			if obsList[i].Class != obsList[j].Class {
				return obsList[i].Class < obsList[j].Class
			}
			if obsList[i].BehaviorKey != obsList[j].BehaviorKey {
				return obsList[i].BehaviorKey < obsList[j].BehaviorKey
			}
			return obsList[i].NormalizedStackID < obsList[j].NormalizedStackID
		})

		var trunc []string
		for c := range p.TruncatedCategories {
			trunc = append(trunc, c)
		}
		sort.Strings(trunc)
		a.truncatedTotal += uint64(len(trunc))

		if len(obsList) == 0 && p.Quality == (schema.QualityCounts{}) && len(trunc) == 0 {
			continue
		}

		containers = append(containers, schema.ContainerDelta{
			PodUID:              p.PodUID,
			ContainerID:         p.ContainerID,
			CgroupID:            p.CgroupID,
			CgroupPath:          p.CgroupPath,
			HostPIDFallback:     p.HostPIDFallback,
			JVMLabel:            p.JVMLabel,
			JVMBuildID:          p.JVMBuildID,
			JVMSHA256:           p.JVMSHA256,
			TruncatedCategories: trunc,
			QualityCounts:       p.Quality,
			Observations:        obsList,
		})
	}

	if !allowEmpty && len(containers) == 0 && a.hasFlushed && slices.Equal(sortedRej, a.lastFlushedRejections) {
		a.lastWindowEndNS = nowNS
		a.windowStartNS = nowNS
		return false, schema.DeltaDocument{
			SchemaVersion:      1,
			Node:               a.node,
			Seq:                a.seq,
			WindowStartNS:      a.windowStartNS,
			WindowEndNS:        nowNS,
			PolicyEligibility:  false,
			CoverageComplete:   false,
			GCEvictedFiles:     a.evictedFiles,
			UnpinnedRejections: sortedRej,
			Containers:         []schema.ContainerDelta{},
		}
	}

	a.partitions = make(map[string]*partitionState)
	a.seq++
	a.lastWindowEndNS = nowNS
	a.hasFlushed = true
	a.lastFlushedRejections = sortedRej

	doc := schema.DeltaDocument{
		SchemaVersion:      1,
		Node:               a.node,
		Seq:                a.seq,
		WindowStartNS:      a.windowStartNS,
		WindowEndNS:        nowNS,
		PolicyEligibility:  false,
		CoverageComplete:   false,
		GCEvictedFiles:     a.evictedFiles,
		UnpinnedRejections: sortedRej,
		Containers:         containers,
	}
	a.windowStartNS = nowNS
	return true, doc
}

// FlushToDir writes a unique non-overwriting atomic delta file and enforces retention GC caps.
// Unchanged empty windows after the initial flush are skipped without consuming delta files.
func (a *Aggregator) FlushToDir(outputDir string, nowNS uint64, rejections []schema.UnpinnedRejection, maxFiles int, maxBytes int64) (string, schema.DeltaDocument, error) {
	if maxFiles <= 0 {
		maxFiles = DefaultMaxDeltaFiles
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDeltaBytes
	}
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return "", schema.DeltaDocument{}, fmt.Errorf("create deltas dir %s: %w", outputDir, err)
	}

	a.mu.Lock()
	shouldWrite, doc := a.flushWindowLocked(nowNS, rejections, false)
	a.mu.Unlock()
	if !shouldWrite {
		return "", doc, nil
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", schema.DeltaDocument{}, err
	}
	raw = append(raw, '\n')

	safeNode := sanitizeNodeName(doc.Node)
	fileName := fmt.Sprintf("delta-%s-%020d-%06d.v1.json", safeNode, doc.WindowEndNS, doc.Seq)
	targetPath := filepath.Join(outputDir, fileName)
	tmpPath := targetPath + ".tmp"

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return "", schema.DeltaDocument{}, fmt.Errorf("create temp delta %s: %w", tmpPath, err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", schema.DeltaDocument{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", schema.DeltaDocument{}, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", schema.DeltaDocument{}, err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", schema.DeltaDocument{}, err
	}

	evicted, err := enforceDeltaRetention(outputDir, fileName, maxFiles, maxBytes)
	if err != nil {
		return targetPath, doc, err
	}
	if evicted > 0 {
		a.mu.Lock()
		a.evictedFiles += evicted
		a.mu.Unlock()
	}
	a.mu.Lock()
	a.flushes++
	a.mu.Unlock()
	return targetPath, doc, nil
}

// Stats returns a thread-safe snapshot of cumulative flush, truncation, and GC eviction counters.
func (a *Aggregator) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Stats{
		Flushes:             a.flushes,
		TruncatedCategories: a.truncatedTotal,
		EvictedFiles:        a.evictedFiles,
	}
}

func enforceDeltaRetention(dir, keepNewest string, maxFiles int, maxBytes int64) (uint64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	type deltaFile struct {
		name string
		size int64
	}
	var files []deltaFile
	var totalBytes int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "delta-") || !strings.HasSuffix(e.Name(), ".v1.json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, deltaFile{name: e.Name(), size: info.Size()})
		totalBytes += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })

	var evicted uint64
	for len(files) > maxFiles || (len(files) > 1 && totalBytes > maxBytes) {
		victim := files[0]
		if victim.name == keepNewest {
			break
		}
		if err := os.Remove(filepath.Join(dir, victim.name)); err == nil {
			evicted++
			totalBytes -= victim.size
		}
		files = files[1:]
	}
	return evicted, nil
}

func sanitizeNodeName(n string) string {
	var b strings.Builder
	for _, r := range n {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "node"
	}
	return b.String()
}
