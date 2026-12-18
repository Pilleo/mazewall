package merge

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"io.mazewall/jvm-enricher/internal/schema"
)

const (
	mergerStateFileName           = ".merger-state.json"
	DefaultMaxMergerPartitions    = 256
	DefaultMaxPartitionObservations = 4096
	DefaultMaxUnpinnedRejections  = 1024
)

type obsDedupKey struct {
	BehaviorKey       string `json:"behavior_key"`
	NormalizedStackID string `json:"normalized_stack_id"`
}

type partitionAccum struct {
	PartitionKey        string                             `json:"partition_key"`
	PodUID              string                             `json:"pod_uid,omitempty"`
	ContainerID         string                             `json:"container_id,omitempty"`
	CgroupID            uint64                             `json:"cgroup_id"`
	JVMLabel            string                             `json:"jvm_label"`
	JVMBuildID          string                             `json:"jvm_build_id"`
	JVMSHA256           string                             `json:"jvm_sha256"`
	Identity            WorkloadIdentity                   `json:"identity,omitempty"`
	LastSeenOrder       uint64                             `json:"last_seen_order,omitempty"`
	TruncatedCategories map[string]bool                    `json:"truncated_categories,omitempty"`
	QualityCounts       schema.QualityCounts               `json:"quality_counts"`
	UnpinnedRejections  []schema.UnpinnedRejection         `json:"unpinned_rejections,omitempty"`
	Observations        map[string]schema.DeltaObservation `json:"observations"`
}

type mergerState struct {
	SchemaVersion      int                        `json:"schema_version"`
	NextOrder          uint64                     `json:"next_order,omitempty"`
	ProcessedFiles     map[string]bool            `json:"processed_files"`
	UnpinnedRejections []schema.UnpinnedRejection `json:"unpinned_rejections,omitempty"`
	Partitions         map[string]*partitionAccum `json:"partitions"`
}

// Config configures one unprivileged merge cycle.
type Config struct {
	DeltasDir                 string
	OutputDir                 string
	ProfilePath               string
	NetworkNeighborhoodPath   string
	ContainerMapPath          string
	K8sResolver               *K8sHTTPResolver
	EmitSBOB                  bool
	Subject                   string
	MaxPartitions             int
	MaxObservationsPerPartition int
}

// Validate checks required directories and SBOB subject options before reconciliation.
func (cfg Config) Validate() error {
	if cfg.DeltasDir == "" || cfg.OutputDir == "" {
		return errors.New("--deltas-dir and --output-dir are required")
	}
	if cfg.EmitSBOB || cfg.ProfilePath == "" {
		return cfg.validateSubject()
	}
	return nil
}

// RunOnce idempotently ingests new `delta-*.v1.json` files from DeltasDir using `.merger-state.json`
// and writes `jvm-stack-enrichment.v1.{json,yaml}` plus optional `runtime-profile.sbob040.yaml`.
func RunOnce(ctx context.Context, cfg Config) (EnrichmentDocument, error) {
	if err := cfg.Validate(); err != nil {
		return EnrichmentDocument{}, err
	}
	if err := os.MkdirAll(cfg.OutputDir, 0755); err != nil {
		return EnrichmentDocument{}, fmt.Errorf("create output-dir %s: %w", cfg.OutputDir, err)
	}

	statePath := filepath.Join(cfg.OutputDir, mergerStateFileName)
	st, err := loadMergerState(statePath)
	if err != nil {
		return EnrichmentDocument{}, err
	}

	entries, err := os.ReadDir(cfg.DeltasDir)
	if err != nil {
		return EnrichmentDocument{}, fmt.Errorf("read deltas-dir %s: %w", cfg.DeltasDir, err)
	}
	presentFiles := make(map[string]bool)
	var deltaNames []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "delta-") || !strings.HasSuffix(e.Name(), ".v1.json") {
			continue
		}
		presentFiles[e.Name()] = true
		if !st.ProcessedFiles[e.Name()] {
			deltaNames = append(deltaNames, e.Name())
		}
	}
	sort.Strings(deltaNames)

	// Bound .merger-state.json processed_files to currently retained delta files on disk.
	for name := range st.ProcessedFiles {
		if !presentFiles[name] {
			delete(st.ProcessedFiles, name)
		}
	}

	for _, name := range deltaNames {
		raw, err := os.ReadFile(filepath.Join(cfg.DeltasDir, name))
		if err != nil {
			return EnrichmentDocument{}, fmt.Errorf("read delta %s: %w", name, err)
		}
		var doc schema.DeltaDocument
		if err := json.Unmarshal(raw, &doc); err != nil {
			return EnrichmentDocument{}, fmt.Errorf("decode delta %s: %w", name, err)
		}
		ingestDeltaDocument(st, &doc, cfg.MaxObservationsPerPartition)
		st.ProcessedFiles[name] = true
	}

	maxPartitions := cfg.MaxPartitions
	if maxPartitions <= 0 {
		maxPartitions = DefaultMaxMergerPartitions
	}
	evictOldestPartitions(st, maxPartitions)

	prof, err := LoadKubescapeProfile(cfg.ProfilePath)
	if err != nil {
		return EnrichmentDocument{}, err
	}
	nn, err := LoadNetworkNeighborhood(cfg.NetworkNeighborhoodPath)
	if err != nil {
		return EnrichmentDocument{}, err
	}

	var resolvers []IdentityResolver
	if cfg.ContainerMapPath != "" {
		sr, err := LoadStaticResolver(cfg.ContainerMapPath)
		if err != nil {
			return EnrichmentDocument{}, err
		}
		resolvers = append(resolvers, sr)
	}
	if cfg.K8sResolver != nil {
		idx, err := cfg.K8sResolver.LoadPodIndex(ctx)
		if err != nil {
			return EnrichmentDocument{}, fmt.Errorf("resolve K8s pods: %w", err)
		}
		resolvers = append(resolvers, idx)
	}

	processedList := make([]string, 0, len(st.ProcessedFiles))
	for name := range st.ProcessedFiles {
		processedList = append(processedList, name)
	}
	sort.Strings(processedList)

	partKeys := make([]string, 0, len(st.Partitions))
	for pk := range st.Partitions {
		partKeys = append(partKeys, pk)
	}
	sort.Strings(partKeys)

	enrichDoc := EnrichmentDocument{
		SchemaVersion:          1,
		PolicyEligibility:      false,
		CoverageComplete:       false,
		ProfileRef:             filepath.Base(cfg.ProfilePath),
		NetworkNeighborhoodRef: filepath.Base(cfg.NetworkNeighborhoodPath),
		ProcessedDeltaFiles:    processedList,
		UnpinnedRejections:     slices.Clone(st.UnpinnedRejections),
		Workloads:              make([]WorkloadEnrichment, 0, len(partKeys)),
	}
	if cfg.ProfilePath == "" {
		enrichDoc.ProfileRef = ""
	}
	if cfg.NetworkNeighborhoodPath == "" {
		enrichDoc.NetworkNeighborhoodRef = ""
	}

	for _, pk := range partKeys {
		pa := st.Partitions[pk]
		identity := pa.Identity
		for _, r := range resolvers {
			if id, ok, rErr := r.Resolve(ctx, pa.PodUID, pa.ContainerID); rErr == nil && ok {
				identity = id
				pa.Identity = id
				break
			}
		}

		obsSlice := make([]schema.DeltaObservation, 0, len(pa.Observations))
		for _, o := range pa.Observations {
			obsSlice = append(obsSlice, o)
		}
		sort.Slice(obsSlice, func(i, j int) bool {
			if obsSlice[i].Class != obsSlice[j].Class {
				return obsSlice[i].Class < obsSlice[j].Class
			}
			if obsSlice[i].BehaviorKey != obsSlice[j].BehaviorKey {
				return obsSlice[i].BehaviorKey < obsSlice[j].BehaviorKey
			}
			return obsSlice[i].NormalizedStackID < obsSlice[j].NormalizedStackID
		})

		matched, unmatched := JoinContainerObservations(identity.ContainerName, obsSlice, prof, nn)
		var trunc []string
		for c := range pa.TruncatedCategories {
			trunc = append(trunc, c)
		}
		sort.Strings(trunc)

		enrichDoc.Workloads = append(enrichDoc.Workloads, WorkloadEnrichment{
			PartitionKey:          pa.PartitionKey,
			Identity:              identity,
			PodUID:                pa.PodUID,
			ContainerID:           pa.ContainerID,
			CgroupID:              pa.CgroupID,
			JVMLabel:              pa.JVMLabel,
			JVMBuildID:            pa.JVMBuildID,
			JVMSHA256:             pa.JVMSHA256,
			TruncatedCategories:   trunc,
			QualityCounts:         pa.QualityCounts,
			UnpinnedRejections:    pa.UnpinnedRejections,
			MatchedObservations:   matched,
			UnmatchedObservations: unmatched,
		})
	}

	if err := atomicWriteJSON(filepath.Join(cfg.OutputDir, "jvm-stack-enrichment.v1.json"), enrichDoc, true); err != nil {
		return EnrichmentDocument{}, err
	}

	if err := atomicWriteYAML(filepath.Join(cfg.OutputDir, "jvm-stack-enrichment.v1.yaml"), enrichDoc); err != nil {
		return EnrichmentDocument{}, err
	}

	if cfg.EmitSBOB || cfg.ProfilePath == "" {
		if err := cfg.validateSubject(); err != nil {
			return EnrichmentDocument{}, err
		}
		sbobCount, err := emitSBOBManifests(cfg.OutputDir, cfg.Subject, enrichDoc.Workloads)
		if err != nil {
			return EnrichmentDocument{}, err
		}
		enrichDoc.SBOBProfilesEmitted = sbobCount
	}

	if err := atomicWriteJSON(statePath, st, false); err != nil {
		return EnrichmentDocument{}, err
	}

	return enrichDoc, nil
}

// SBOBIndexDocument catalogs per-workload SBOB 0.4.0 profiles emitted under `<output-dir>/sbob/`.
type SBOBIndexDocument struct {
	SchemaVersion     int                     `json:"schema_version"`
	PolicyEligibility bool                    `json:"policy_eligibility"`
	CoverageComplete  bool                    `json:"coverage_complete"`
	Profiles          []SBOBProfileIndexEntry `json:"profiles"`
}

// SBOBProfileIndexEntry describes one isolated per-workload SBOB 0.4.0 YAML artifact.
type SBOBProfileIndexEntry struct {
	Slug          string `json:"slug"`
	File          string `json:"file"`
	Name          string `json:"name"`
	Namespace     string `json:"namespace,omitempty"`
	WorkloadKind  string `json:"workload_kind,omitempty"`
	WorkloadName  string `json:"workload_name,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
}

func (cfg Config) validateSubject() error {
	if cfg.Subject == "" || cfg.Subject == "container" || cfg.Subject == "host" {
		return nil
	}
	return fmt.Errorf("invalid SBOB subject %q (expected \"container\" or \"host\")", cfg.Subject)
}

func emitSBOBManifests(outputDir, subject string, workloads []WorkloadEnrichment) (int, error) {
	sbobDir := filepath.Join(outputDir, "sbob")
	if err := os.MkdirAll(sbobDir, 0755); err != nil {
		return 0, fmt.Errorf("create sbob dir %s: %w", sbobDir, err)
	}

	type workloadGroup struct {
		key       string
		sbobName  string
		slug      string
		identity  WorkloadIdentity
		workloads []WorkloadEnrichment
	}
	groupMap := make(map[string]*workloadGroup)
	for _, w := range workloads {
		if len(w.MatchedObservations) == 0 && len(w.UnmatchedObservations) == 0 && w.JVMLabel == "" && w.Identity.WorkloadName == "" {
			continue
		}
		var key, sbobName, baseLabel string
		if w.Identity.WorkloadName != "" {
			key = strings.Join([]string{w.Identity.Namespace, w.Identity.WorkloadKind, w.Identity.WorkloadName, w.Identity.ContainerName}, "|")
			sbobName = w.Identity.WorkloadName
			if w.Identity.ContainerName != "" && w.Identity.ContainerName != w.Identity.WorkloadName {
				baseLabel = w.Identity.WorkloadName + "-" + w.Identity.ContainerName
			} else {
				baseLabel = w.Identity.WorkloadName
			}
		} else {
			key = "partition|" + w.PartitionKey
			sbobName = w.PartitionKey
			if strings.TrimSpace(sbobName) == "" {
				sbobName = "jvm-runtime-observed"
			}
			baseLabel = sbobName
		}

		g := groupMap[key]
		if g == nil {
			g = &workloadGroup{
				key:      key,
				sbobName: sbobName,
				slug:     sanitizeSBOBSlug(baseLabel, key),
				identity: w.Identity,
			}
			groupMap[key] = g
		}
		g.workloads = append(g.workloads, w)
	}

	keys := make([]string, 0, len(groupMap))
	for k := range groupMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	keepFiles := make(map[string]bool, len(keys))
	indexDoc := SBOBIndexDocument{
		SchemaVersion:     1,
		PolicyEligibility: false,
		CoverageComplete:  false,
		Profiles:          make([]SBOBProfileIndexEntry, 0, len(keys)),
	}

	var singleYAML []byte
	for _, k := range keys {
		g := groupMap[k]
		sbobBytes, err := BuildSBOB040(g.sbobName, subject, g.workloads)
		if err != nil {
			return 0, err
		}
		fileName := g.slug + ".sbob040.yaml"
		if err := atomicWriteFile(filepath.Join(sbobDir, fileName), sbobBytes); err != nil {
			return 0, err
		}
		keepFiles[fileName] = true
		if len(keys) == 1 {
			singleYAML = sbobBytes
		}
		indexDoc.Profiles = append(indexDoc.Profiles, SBOBProfileIndexEntry{
			Slug:          g.slug,
			File:          fileName,
			Name:          g.sbobName,
			Namespace:     g.identity.Namespace,
			WorkloadKind:  g.identity.WorkloadKind,
			WorkloadName:  g.identity.WorkloadName,
			ContainerName: g.identity.ContainerName,
		})
	}
	sort.Slice(indexDoc.Profiles, func(i, j int) bool {
		return indexDoc.Profiles[i].Slug < indexDoc.Profiles[j].Slug
	})

	existing, err := os.ReadDir(sbobDir)
	if err != nil {
		return 0, fmt.Errorf("read sbob dir %s: %w", sbobDir, err)
	}
	for _, e := range existing {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sbob040.yaml") {
			continue
		}
		if !keepFiles[e.Name()] {
			_ = os.Remove(filepath.Join(sbobDir, e.Name()))
		}
	}

	idxBytes, err := json.MarshalIndent(indexDoc, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := atomicWriteFile(filepath.Join(sbobDir, "index.json"), append(idxBytes, '\n')); err != nil {
		return 0, err
	}

	topLevelPath := filepath.Join(outputDir, "runtime-profile.sbob040.yaml")
	if len(keys) == 1 {
		if err := atomicWriteFile(topLevelPath, singleYAML); err != nil {
			return 0, err
		}
	} else {
		// Never leave a mixed or stale single-workload top-level profile when 0 or >1 workloads exist.
		if err := os.Remove(topLevelPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
	}
	return len(keys), nil
}

func sanitizeSBOBSlug(rawName, groupKey string) string {
	low := strings.ToLower(strings.TrimSpace(rawName))
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(low) && b.Len() < 80; i++ {
		c := low[i]
		allowed := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !allowed {
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		if c == '-' {
			if prevDash || b.Len() == 0 {
				continue
			}
			prevDash = true
		} else {
			prevDash = false
		}
		b.WriteByte(c)
	}
	stem := strings.TrimRight(b.String(), ".-_")
	if stem == "" {
		stem = "workload"
	}
	sum := sha256.Sum256([]byte(groupKey))
	return stem + "-" + hex.EncodeToString(sum[:4])
}

func evictOldestPartitions(st *mergerState, maxPartitions int) {
	if maxPartitions <= 0 || len(st.Partitions) <= maxPartitions {
		return
	}
	type partOrder struct {
		key   string
		order uint64
	}
	all := make([]partOrder, 0, len(st.Partitions))
	for pk, pa := range st.Partitions {
		all = append(all, partOrder{key: pk, order: pa.LastSeenOrder})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].order != all[j].order {
			return all[i].order < all[j].order
		}
		return all[i].key < all[j].key
	})
	excess := len(all) - maxPartitions
	for i := 0; i < excess; i++ {
		delete(st.Partitions, all[i].key)
	}
}

func appendUniqueRejections(dst, src []schema.UnpinnedRejection, limit int) []schema.UnpinnedRejection {
	for _, rej := range src {
		if limit > 0 && len(dst) >= limit {
			break
		}
		if !slices.Contains(dst, rej) {
			dst = append(dst, rej)
		}
	}
	return dst
}

func isNodeRejectionOnlyContainer(c schema.ContainerDelta) bool {
	return c.PodUID == "" &&
		c.ContainerID == "" &&
		c.CgroupID == 0 &&
		c.HostPIDFallback == "" &&
		c.JVMLabel == "" &&
		len(c.Observations) == 0 &&
		c.QualityCounts == (schema.QualityCounts{}) &&
		len(c.TruncatedCategories) == 0
}

func ingestDeltaDocument(st *mergerState, doc *schema.DeltaDocument, maxObsPerPartition int) {
	if maxObsPerPartition <= 0 {
		maxObsPerPartition = DefaultMaxPartitionObservations
	}
	st.UnpinnedRejections = appendUniqueRejections(st.UnpinnedRejections, doc.UnpinnedRejections, DefaultMaxUnpinnedRejections)

	for _, c := range doc.Containers {
		if isNodeRejectionOnlyContainer(c) {
			st.UnpinnedRejections = appendUniqueRejections(st.UnpinnedRejections, c.UnpinnedRejections, DefaultMaxUnpinnedRejections)
			continue
		}
		pk := partitionAccumKey(c)
		pa := st.Partitions[pk]
		if pa == nil {
			pa = &partitionAccum{
				PartitionKey:        pk,
				PodUID:              c.PodUID,
				ContainerID:         c.ContainerID,
				CgroupID:            c.CgroupID,
				JVMLabel:            c.JVMLabel,
				JVMBuildID:          c.JVMBuildID,
				JVMSHA256:           c.JVMSHA256,
				TruncatedCategories: make(map[string]bool),
				Observations:        make(map[string]schema.DeltaObservation),
			}
			st.Partitions[pk] = pa
		}
		st.NextOrder++
		pa.LastSeenOrder = st.NextOrder
		pa.QualityCounts.Resolved += c.QualityCounts.Resolved
		pa.QualityCounts.ColdUnready += c.QualityCounts.ColdUnready
		pa.QualityCounts.DefinitionTimeout += c.QualityCounts.DefinitionTimeout
		pa.QualityCounts.TaskMismatch += c.QualityCounts.TaskMismatch
		pa.QualityCounts.ErrorStack += c.QualityCounts.ErrorStack
		pa.QualityCounts.Dropped += c.QualityCounts.Dropped

		for _, tc := range c.TruncatedCategories {
			pa.TruncatedCategories[tc] = true
		}
		pa.UnpinnedRejections = appendUniqueRejections(pa.UnpinnedRejections, c.UnpinnedRejections, DefaultMaxUnpinnedRejections)

		for _, o := range c.Observations {
			ok := o.BehaviorKey + "|" + o.NormalizedStackID
			if cur, exists := pa.Observations[ok]; exists {
				cur.Count += o.Count
				if o.FirstSeenNS != 0 && (cur.FirstSeenNS == 0 || o.FirstSeenNS < cur.FirstSeenNS) {
					cur.FirstSeenNS = o.FirstSeenNS
				}
				if o.LastSeenNS > cur.LastSeenNS {
					cur.LastSeenNS = o.LastSeenNS
				}
				pa.Observations[ok] = cur
			} else if len(pa.Observations) >= maxObsPerPartition {
				cnt := o.Count
				if cnt == 0 {
					cnt = 1
				}
				pa.QualityCounts.Dropped += cnt
				if o.Class != "" {
					pa.TruncatedCategories[o.Class] = true
				}
			} else {
				pa.Observations[ok] = o
			}
		}
	}
}

func partitionAccumKey(c schema.ContainerDelta) string {
	if c.PodUID != "" || c.ContainerID != "" {
		return c.PodUID + "|" + c.ContainerID
	}
	if c.HostPIDFallback != "" {
		return c.HostPIDFallback
	}
	return fmt.Sprintf("cg-%d", c.CgroupID)
}

func loadMergerState(path string) (*mergerState, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &mergerState{
			SchemaVersion:  1,
			ProcessedFiles: make(map[string]bool),
			Partitions:     make(map[string]*partitionAccum),
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read merger state %s: %w", path, err)
	}
	var st mergerState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("decode merger state %s: %w", path, err)
	}
	if st.ProcessedFiles == nil {
		st.ProcessedFiles = make(map[string]bool)
	}
	if st.Partitions == nil {
		st.Partitions = make(map[string]*partitionAccum)
	}
	return &st, nil
}

func atomicWriteStream(targetPath string, writeFn func(bw *bufio.Writer) error) error {
	tmp := targetPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 64*1024)
	if err := writeFn(bw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, targetPath)
}

func atomicWriteJSON(targetPath string, value any, indent bool) error {
	return atomicWriteStream(targetPath, func(bw *bufio.Writer) error {
		enc := json.NewEncoder(bw)
		enc.SetEscapeHTML(false)
		if indent {
			enc.SetIndent("", "  ")
		}
		return enc.Encode(value)
	})
}

func atomicWriteYAML(targetPath string, value any) error {
	return atomicWriteStream(targetPath, func(bw *bufio.Writer) error {
		enc := yaml.NewEncoder(bw)
		if err := enc.Encode(value); err != nil {
			_ = enc.Close()
			return err
		}
		return enc.Close()
	})
}

func atomicWriteFile(targetPath string, data []byte) error {
	tmp := targetPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, targetPath)
}
