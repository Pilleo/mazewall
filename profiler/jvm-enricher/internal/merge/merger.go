package merge

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"io.mazewall/enricher-core/schema"
)

const (
	mergerStateFileName             = ".merger-state.json"
	DefaultMaxMergerPartitions      = 256
	DefaultMaxPartitionObservations = 4096
	DefaultMaxPartitionOpen         = 2048
	DefaultMaxPartitionExec         = 512
	DefaultMaxPartitionNet          = 1536
	DefaultMaxTotalObservations     = 16384
	DefaultMaxUnpinnedRejections    = 1024
	defaultIdentityRefreshInterval  = 5 * time.Minute
	defaultKubescapeRefreshInterval = 60 * time.Second
)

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
	Stacks              map[string][]schema.StackFrame     `json:"stacks,omitempty"`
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
	DeltasDir                   string
	OutputDir                   string
	ProfilePath                 string
	NetworkNeighborhoodPath     string
	ContainerMapPath            string
	K8sResolver                 *K8sHTTPResolver
	KubescapeJoin               bool
	EmitSBOB                    bool
	Subject                     string
	MaxPartitions               int
	MaxObservationsPerPartition int
	MaxOpenPerPartition         int
	MaxExecPerPartition         int
	MaxNetPerPartition          int
	MaxTotalObservations        int
	SkipYAML                    bool
	CompactJSON                 bool
}

// Validate checks required directories and SBOB subject options before reconciliation.
func (cfg Config) Validate() error {
	if cfg.DeltasDir == "" || cfg.OutputDir == "" {
		return errors.New("--deltas-dir and --output-dir are required")
	}
	if cfg.KubescapeJoin && cfg.K8sResolver == nil {
		return errors.New("--kubescape-join requires --k8s-resolve (or K8sResolver)")
	}
	return cfg.validateSubject()
}

// Runner maintains in-memory merger state across continuous reconciliation ticks and avoids
// redundant rewrites or K8s API polls when nothing has changed.
type Runner struct {
	cfg               Config
	statePath         string
	st                *mergerState
	hasEmitted        bool
	pendingFlush      bool
	lastDoc           EnrichmentDocument
	lastProfSig       string
	lastNNSig         string
	lastMapSig        string
	lastK8sSync       time.Time
	lastKubescapeSync time.Time
	cachedKubescape   map[kubescapeWorkloadKey]KubescapeWorkloadProfiles
	lastKubescapeSig  string
}

// NewRunner validates cfg, loads any persisted `.merger-state.json`, and returns a reusable Runner.
func NewRunner(cfg Config) (*Runner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.OutputDir, 0755); err != nil {
		return nil, fmt.Errorf("create output-dir %s: %w", cfg.OutputDir, err)
	}
	statePath := filepath.Join(cfg.OutputDir, mergerStateFileName)
	st, err := loadMergerState(statePath)
	if err != nil {
		return nil, err
	}
	return &Runner{
		cfg:       cfg,
		statePath: statePath,
		st:        st,
	}, nil
}

// RunOnce idempotently ingests new `delta-*.v1.json` files from DeltasDir using `.merger-state.json`
// and writes `jvm-stack-enrichment.v1.{json,yaml}` plus optional SBOB 0.4.0 YAML manifests.
func RunOnce(ctx context.Context, cfg Config) (EnrichmentDocument, error) {
	r, err := NewRunner(cfg)
	if err != nil {
		return EnrichmentDocument{}, err
	}
	return r.Reconcile(ctx)
}

func fileSignature(p string) string {
	if p == "" {
		return ""
	}
	info, err := os.Stat(filepath.Clean(p))
	if err != nil {
		return "err:" + err.Error()
	}
	return strconv.FormatInt(info.Size(), 10) + ":" + strconv.FormatInt(info.ModTime().UnixNano(), 10)
}

func outputsMissing(cfg Config) bool {
	if _, err := os.Stat(filepath.Join(cfg.OutputDir, ArtifactManifestFileName)); err != nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(cfg.OutputDir, "jvm-stack-enrichment.v1.json")); err != nil {
		return true
	}
	if !cfg.SkipYAML {
		if _, err := os.Stat(filepath.Join(cfg.OutputDir, "jvm-stack-enrichment.v1.yaml")); err != nil {
			return true
		}
	}
	if cfg.EmitSBOB {
		if _, err := os.Stat(filepath.Join(cfg.OutputDir, "sbob", "index.json")); err != nil {
			return true
		}
	}
	return false
}

// Reconcile ingests any unseen deltas, resolves workload identities when needed, and writes outputs only if dirty.
func (r *Runner) Reconcile(ctx context.Context) (EnrichmentDocument, error) {
	cfg := r.cfg
	st := r.st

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
	prunedFiles := false
	for name := range st.ProcessedFiles {
		if !presentFiles[name] {
			delete(st.ProcessedFiles, name)
			prunedFiles = true
		}
	}

	profSig := fileSignature(cfg.ProfilePath)
	nnSig := fileSignature(cfg.NetworkNeighborhoodPath)
	mapSig := fileSignature(cfg.ContainerMapPath)
	inputsChanged := profSig != r.lastProfSig || nnSig != r.lastNNSig || mapSig != r.lastMapSig

	limits := newIngestLimits(cfg)
	ingestedNew := len(deltaNames) > 0
	for _, name := range deltaNames {
		raw, err := os.ReadFile(filepath.Join(cfg.DeltasDir, name))
		if err != nil {
			return EnrichmentDocument{}, fmt.Errorf("read delta %s: %w", name, err)
		}
		var doc schema.DeltaDocument
		if err := json.Unmarshal(raw, &doc); err != nil {
			return EnrichmentDocument{}, fmt.Errorf("decode delta %s: %w", name, err)
		}
		ingestDeltaDocument(st, &doc, limits)
		st.ProcessedFiles[name] = true
	}

	maxPartitions := cfg.MaxPartitions
	if maxPartitions <= 0 {
		maxPartitions = DefaultMaxMergerPartitions
	}
	evictOldestPartitions(st, maxPartitions)

	unresolvedK8s := false
	hasResolvedWorkload := false
	targetPodUIDs := make(map[string]bool)
	targetCIDs := make(map[string]bool)
	for _, pa := range st.Partitions {
		if pa.Identity.Namespace != "" && pa.Identity.WorkloadName != "" {
			hasResolvedWorkload = true
		}
		if (pa.PodUID != "" || pa.ContainerID != "") && pa.Identity.WorkloadName == "" && pa.Identity.Namespace == "" {
			unresolvedK8s = true
		}
		if pa.PodUID != "" {
			targetPodUIDs[pa.PodUID] = true
		}
		if pa.ContainerID != "" {
			targetCIDs[pa.ContainerID] = true
		}
	}

	if ingestedNew || prunedFiles || inputsChanged {
		r.pendingFlush = true
	}

	hasK8sTargets := len(targetPodUIDs) > 0 || len(targetCIDs) > 0
	needK8sPoll := cfg.K8sResolver != nil && hasK8sTargets && (!r.hasEmitted || ingestedNew || r.pendingFlush || unresolvedK8s || time.Since(r.lastK8sSync) >= defaultIdentityRefreshInterval)
	needKubescapeDue := cfg.KubescapeJoin && cfg.K8sResolver != nil && hasResolvedWorkload && (!r.hasEmitted || r.lastKubescapeSync.IsZero() || time.Since(r.lastKubescapeSync) >= defaultKubescapeRefreshInterval)
	if r.hasEmitted && !ingestedNew && !prunedFiles && !inputsChanged && !r.pendingFlush && !needK8sPoll && !needKubescapeDue && !outputsMissing(cfg) {
		return r.lastDoc, nil
	}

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
	if needK8sPoll {
		idx, err := cfg.K8sResolver.LoadPodIndexForTargets(ctx, targetPodUIDs, targetCIDs)
		if err != nil {
			return EnrichmentDocument{}, fmt.Errorf("resolve K8s pods: %w", err)
		}
		resolvers = append(resolvers, idx)
		r.lastK8sSync = time.Now()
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

	identityChanged := false
	for _, pk := range partKeys {
		pa := st.Partitions[pk]
		for _, res := range resolvers {
			if id, ok, rErr := res.Resolve(ctx, pa.PodUID, pa.ContainerID); rErr == nil && ok {
				if pa.Identity != id {
					pa.Identity = id
					identityChanged = true
				}
				break
			}
		}
	}
	if identityChanged {
		r.pendingFlush = true
	}

	if cfg.KubescapeJoin && cfg.K8sResolver != nil {
		var resolvedIDs []WorkloadIdentity
		for _, pk := range partKeys {
			pa := st.Partitions[pk]
			if pa.Identity.Namespace != "" && pa.Identity.WorkloadName != "" {
				resolvedIDs = append(resolvedIDs, pa.Identity)
			}
		}
		if len(resolvedIDs) > 0 && (!r.hasEmitted || ingestedNew || r.pendingFlush || identityChanged || r.lastKubescapeSync.IsZero() || time.Since(r.lastKubescapeSync) >= defaultKubescapeRefreshInterval) {
			fetched, err := cfg.K8sResolver.fetchKubescapeProfilesForWorkloads(ctx, resolvedIDs, r.cachedKubescape)
			if err != nil {
				return EnrichmentDocument{}, err
			}
			r.cachedKubescape = fetched
			r.lastKubescapeSync = time.Now()
			ksSig := kubescapeProfilesSignature(fetched)
			if ksSig != r.lastKubescapeSig {
				r.lastKubescapeSig = ksSig
				r.pendingFlush = true
			}
		}
	}

	if r.hasEmitted && !ingestedNew && !prunedFiles && !inputsChanged && !r.pendingFlush && !outputsMissing(cfg) {
		r.lastProfSig = profSig
		r.lastNNSig = nnSig
		r.lastMapSig = mapSig
		return r.lastDoc, nil
	}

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

		partProf, partNN := prof, nn
		var ksProfRef, ksNetRef string
		if cfg.KubescapeJoin {
			if kp, ok := r.cachedKubescape[workloadKeyForIdentity(identity)]; ok {
				partJoined := false
				if kp.Profile != nil {
					partProf = kp.Profile
					ksProfRef = kp.ProfileRef
					partJoined = true
				}
				if kp.Network != nil {
					partNN = kp.Network
					ksNetRef = kp.NetworkRef
					partJoined = true
				}
				if partJoined {
					enrichDoc.KubescapeWorkloadsJoined++
				}
			}
		}

		matched, unmatched := JoinContainerObservations(identity.ContainerName, obsSlice, partProf, partNN)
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
			KubescapeProfileRef:   ksProfRef,
			KubescapeNetworkRef:   ksNetRef,
			TruncatedCategories:   trunc,
			QualityCounts:         pa.QualityCounts,
			UnpinnedRejections:    pa.UnpinnedRejections,
			MatchedObservations:   matched,
			UnmatchedObservations: unmatched,
		})
	}

	if err := atomicWriteJSON(filepath.Join(cfg.OutputDir, "jvm-stack-enrichment.v1.json"), enrichDoc, !cfg.CompactJSON); err != nil {
		return EnrichmentDocument{}, err
	}
	emittedFiles := []string{"jvm-stack-enrichment.v1.json"}

	yamlPath := filepath.Join(cfg.OutputDir, "jvm-stack-enrichment.v1.yaml")
	if cfg.SkipYAML {
		if err := os.Remove(yamlPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return EnrichmentDocument{}, err
		}
	} else {
		if err := atomicWriteYAML(yamlPath, enrichDoc); err != nil {
			return EnrichmentDocument{}, err
		}
		emittedFiles = append(emittedFiles, "jvm-stack-enrichment.v1.yaml")
	}

	if cfg.EmitSBOB {
		if err := cfg.validateSubject(); err != nil {
			return EnrichmentDocument{}, err
		}
		sbobCount, sbobFiles, err := emitSBOBManifests(cfg.OutputDir, cfg.Subject, enrichDoc.Workloads)
		if err != nil {
			return EnrichmentDocument{}, err
		}
		enrichDoc.SBOBProfilesEmitted = sbobCount
		emittedFiles = append(emittedFiles, sbobFiles...)
	}

	if _, err := WriteArtifactManifest(cfg.OutputDir, emittedFiles); err != nil {
		return EnrichmentDocument{}, err
	}

	if err := atomicWriteJSON(r.statePath, compactMergerStateForDisk(st), false); err != nil {
		return EnrichmentDocument{}, err
	}

	r.hasEmitted = true
	r.pendingFlush = false
	r.lastDoc = enrichDoc
	r.lastProfSig = profSig
	r.lastNNSig = nnSig
	r.lastMapSig = mapSig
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

func emitSBOBManifests(outputDir, subject string, workloads []WorkloadEnrichment) (int, []string, error) {
	sbobDir := filepath.Join(outputDir, "sbob")
	if err := os.MkdirAll(sbobDir, 0755); err != nil {
		return 0, nil, fmt.Errorf("create sbob dir %s: %w", sbobDir, err)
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
			return 0, nil, err
		}
		fileName := g.slug + ".sbob040.yaml"
		if err := atomicWriteFile(filepath.Join(sbobDir, fileName), sbobBytes); err != nil {
			return 0, nil, err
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
		return 0, nil, fmt.Errorf("read sbob dir %s: %w", sbobDir, err)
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
		return 0, nil, err
	}
	if err := atomicWriteFile(filepath.Join(sbobDir, "index.json"), append(idxBytes, '\n')); err != nil {
		return 0, nil, err
	}

	emittedRel := make([]string, 0, len(keepFiles)+2)
	emittedRel = append(emittedRel, "sbob/index.json")
	for fn := range keepFiles {
		emittedRel = append(emittedRel, "sbob/"+fn)
	}

	topLevelPath := filepath.Join(outputDir, "runtime-profile.sbob040.yaml")
	if len(keys) == 1 {
		if err := atomicWriteFile(topLevelPath, singleYAML); err != nil {
			return 0, nil, err
		}
		emittedRel = append(emittedRel, "runtime-profile.sbob040.yaml")
	} else {
		// Never leave a mixed or stale single-workload top-level profile when 0 or >1 workloads exist.
		if err := os.Remove(topLevelPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, nil, err
		}
	}
	sort.Strings(emittedRel)
	return len(keys), emittedRel, nil
}

func kubescapeProfilesSignature(profiles map[kubescapeWorkloadKey]KubescapeWorkloadProfiles) string {
	if len(profiles) == 0 {
		return ""
	}
	keys := make([]kubescapeWorkloadKey, 0, len(profiles))
	for k := range profiles {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Namespace != keys[j].Namespace {
			return keys[i].Namespace < keys[j].Namespace
		}
		if keys[i].WorkloadKind != keys[j].WorkloadKind {
			return keys[i].WorkloadKind < keys[j].WorkloadKind
		}
		if keys[i].WorkloadName != keys[j].WorkloadName {
			return keys[i].WorkloadName < keys[j].WorkloadName
		}
		if keys[i].ContainerName != keys[j].ContainerName {
			return keys[i].ContainerName < keys[j].ContainerName
		}
		return keys[i].TemplateHash < keys[j].TemplateHash
	})
	var b strings.Builder
	for _, k := range keys {
		v := profiles[k]
		fmt.Fprintf(&b, "%s/%s/%s/%s/%s=%s|%s|%s\n",
			k.Namespace, k.WorkloadKind, k.WorkloadName, k.ContainerName, k.TemplateHash,
			v.ProfileRef, v.NetworkRef, v.ResourceVersion)
	}
	return b.String()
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

type ingestLimits struct {
	maxPartitionObs int
	maxOpen         int
	maxExec         int
	maxNet          int
	maxTotalObs     int
}

func newIngestLimits(cfg Config) ingestLimits {
	lim := ingestLimits{
		maxPartitionObs: cfg.MaxObservationsPerPartition,
		maxOpen:         cfg.MaxOpenPerPartition,
		maxExec:         cfg.MaxExecPerPartition,
		maxNet:          cfg.MaxNetPerPartition,
		maxTotalObs:     cfg.MaxTotalObservations,
	}
	if lim.maxPartitionObs <= 0 {
		lim.maxPartitionObs = DefaultMaxPartitionObservations
	}
	if lim.maxOpen <= 0 {
		lim.maxOpen = DefaultMaxPartitionOpen
	}
	if lim.maxExec <= 0 {
		lim.maxExec = DefaultMaxPartitionExec
	}
	if lim.maxNet <= 0 {
		lim.maxNet = DefaultMaxPartitionNet
	}
	if lim.maxTotalObs <= 0 {
		lim.maxTotalObs = DefaultMaxTotalObservations
	}
	return lim
}

func appendUniqueRejections(dst, src []schema.UnpinnedRejection, limit int) []schema.UnpinnedRejection {
	for _, rej := range src {
		if limit > 0 && len(dst) >= limit {
			break
		}
		dup := false
		for _, existing := range dst {
			if existing.Reason == rej.Reason && existing.Error == rej.Error {
				dup = true
				break
			}
		}
		if !dup {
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

func countTotalObservations(st *mergerState) int {
	total := 0
	for _, pa := range st.Partitions {
		total += len(pa.Observations)
	}
	return total
}

func countClassObservations(pa *partitionAccum, class string) int {
	count := 0
	for _, o := range pa.Observations {
		if o.Class == class {
			count++
		}
	}
	return count
}

func netObservationPeer(o schema.DeltaObservation) (dir, proto, collapsedKey, prefix string, ok bool) {
	if o.Class != "net" || o.NetAddr == "" || o.NetProto == "unix" {
		return "", "", "", "", false
	}
	dir = "egress"
	if o.Syscall == "bind" {
		dir = "ingress"
	}
	proto = o.NetProto
	if proto == "" {
		proto = "unknown"
	}
	peer := dir + ":" + proto + ":" + o.NetAddr
	return dir, proto, "net:" + peer + ":<ephemeral>", "net:" + peer + ":", true
}

func coalescePartitionPeerEphemeral(pa *partitionAccum, prefix, collapsedKey string, totalObs *int) {
	for k, cur := range pa.Observations {
		if !strings.HasPrefix(cur.BehaviorKey, prefix) || cur.NetPort == nil || *cur.NetPort < schema.DefaultEphemeralPortMin {
			continue
		}
		delete(pa.Observations, k)
		*totalObs--
		ck := collapsedKey + "|" + cur.NormalizedStackID
		if target, exists := pa.Observations[ck]; exists {
			target.Count += cur.Count
			if cur.FirstSeenNS != 0 && (target.FirstSeenNS == 0 || cur.FirstSeenNS < target.FirstSeenNS) {
				target.FirstSeenNS = cur.FirstSeenNS
			}
			if cur.LastSeenNS > target.LastSeenNS {
				target.LastSeenNS = cur.LastSeenNS
			}
			pa.Observations[ck] = target
		} else {
			cur.BehaviorKey = collapsedKey
			cur.NetPort = nil
			pa.Observations[ck] = cur
			*totalObs++
		}
	}
}

func collapsePartitionEphemeralPeer(pa *partitionAccum, o schema.DeltaObservation, totalObs *int) schema.DeltaObservation {
	_, _, collapsedKey, prefix, ok := netObservationPeer(o)
	if !ok {
		return o
	}
	if o.NetPort == nil || *o.NetPort < schema.DefaultEphemeralPortMin {
		return o
	}

	latched := false
	distinctPorts := make(map[uint16]struct{})
	distinctPorts[*o.NetPort] = struct{}{}
	for _, cur := range pa.Observations {
		if cur.BehaviorKey == collapsedKey {
			latched = true
			break
		}
		if strings.HasPrefix(cur.BehaviorKey, prefix) && cur.NetPort != nil && *cur.NetPort >= schema.DefaultEphemeralPortMin {
			distinctPorts[*cur.NetPort] = struct{}{}
		}
	}

	if !latched {
		threshold := schema.DefaultRemoteEphemeralThreshold
		if ip, err := netip.ParseAddr(o.NetAddr); err == nil && ip.IsLoopback() {
			threshold = schema.DefaultLoopbackEphemeralThreshold
		}
		if len(distinctPorts) <= threshold {
			return o
		}
	}
	coalescePartitionPeerEphemeral(pa, prefix, collapsedKey, totalObs)
	o.BehaviorKey = collapsedKey
	o.NetPort = nil
	return o
}

func reconcileLoadedPartitionEphemeralPorts(pa *partitionAccum) {
	if pa == nil || len(pa.Observations) == 0 {
		return
	}
	type peerInfo struct {
		prefix       string
		collapsedKey string
		addr         string
		latched      bool
		ports        map[uint16]struct{}
	}
	peers := make(map[string]*peerInfo)
	for _, o := range pa.Observations {
		_, _, collapsedKey, prefix, ok := netObservationPeer(o)
		if !ok {
			continue
		}
		pi := peers[prefix]
		if pi == nil {
			pi = &peerInfo{
				prefix:       prefix,
				collapsedKey: collapsedKey,
				addr:         o.NetAddr,
				ports:        make(map[uint16]struct{}),
			}
			peers[prefix] = pi
		}
		if o.BehaviorKey == collapsedKey {
			pi.latched = true
		} else if o.NetPort != nil && *o.NetPort >= schema.DefaultEphemeralPortMin {
			pi.ports[*o.NetPort] = struct{}{}
		}
	}

	dummyTotal := len(pa.Observations)
	for _, pi := range peers {
		if len(pi.ports) == 0 {
			continue
		}
		threshold := schema.DefaultRemoteEphemeralThreshold
		if ip, err := netip.ParseAddr(pi.addr); err == nil && ip.IsLoopback() {
			threshold = schema.DefaultLoopbackEphemeralThreshold
		}
		if pi.latched || len(pi.ports) > threshold {
			coalescePartitionPeerEphemeral(pa, pi.prefix, pi.collapsedKey, &dummyTotal)
		}
	}
}

func ingestDeltaDocument(st *mergerState, doc *schema.DeltaDocument, limits ingestLimits) {
	st.UnpinnedRejections = appendUniqueRejections(st.UnpinnedRejections, doc.UnpinnedRejections, DefaultMaxUnpinnedRejections)
	totalObs := countTotalObservations(st)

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
			ingestPartitionObservation(pa, o, limits, &totalObs)
		}
	}
}

func ingestPartitionObservation(pa *partitionAccum, o schema.DeltaObservation, limits ingestLimits, totalObs *int) {
	o = collapsePartitionEphemeralPeer(pa, o, totalObs)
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
		return
	}

	classLimit := 0
	switch o.Class {
	case "open", "fs":
		classLimit = limits.maxOpen
	case "exec":
		classLimit = limits.maxExec
	case "net":
		classLimit = limits.maxNet
	}
	classFull := classLimit > 0 && countClassObservations(pa, o.Class) >= classLimit
	partFull := limits.maxPartitionObs > 0 && len(pa.Observations) >= limits.maxPartitionObs
	globalFull := limits.maxTotalObs > 0 && *totalObs >= limits.maxTotalObs

	if o.Class == "open" && (classFull || partFull || globalFull) {
		if collapsedPath, collapsed := schema.CollapseDeepestDynamicSegment(o.Path); collapsed {
			collapsedKey := fmt.Sprintf("open:%s:%s", collapsedPath, strings.Join(o.OpenFlags, ","))
			ck := collapsedKey + "|" + o.NormalizedStackID
			if cur, exists := pa.Observations[ck]; exists {
				cur.Count += o.Count
				if o.FirstSeenNS != 0 && (cur.FirstSeenNS == 0 || o.FirstSeenNS < cur.FirstSeenNS) {
					cur.FirstSeenNS = o.FirstSeenNS
				}
				if o.LastSeenNS > cur.LastSeenNS {
					cur.LastSeenNS = o.LastSeenNS
				}
				pa.Observations[ck] = cur
				return
			}
			o.Path = collapsedPath
			o.BehaviorKey = collapsedKey
			ok = ck
		}
	}

	if classFull || partFull || globalFull {
		cnt := o.Count
		if cnt == 0 {
			cnt = 1
		}
		pa.QualityCounts.Dropped += cnt
		if o.Class != "" {
			pa.TruncatedCategories[o.Class] = true
		}
		return
	}

	pa.Observations[ok] = o
	*totalObs++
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
	for _, pa := range st.Partitions {
		if pa.TruncatedCategories == nil {
			pa.TruncatedCategories = make(map[string]bool)
		}
		if pa.Observations == nil {
			pa.Observations = make(map[string]schema.DeltaObservation)
		}
		if len(pa.Stacks) > 0 {
			for k, obs := range pa.Observations {
				if len(obs.Frames) == 0 && obs.NormalizedStackID != "" {
					if frames, ok := pa.Stacks[obs.NormalizedStackID]; ok {
						obs.Frames = frames
						pa.Observations[k] = obs
					}
				}
			}
			pa.Stacks = nil
		}
		reconcileLoadedPartitionEphemeralPorts(pa)
	}
	return &st, nil
}

// compactMergerStateForDisk deduplicates repeated Frames slices into a per-partition
// Stacks dictionary keyed by NormalizedStackID so .merger-state.json stays well within
// the emptyDir budget even at DefaultMaxTotalObservations.
func compactMergerStateForDisk(st *mergerState) *mergerState {
	out := &mergerState{
		SchemaVersion:      st.SchemaVersion,
		NextOrder:          st.NextOrder,
		ProcessedFiles:     st.ProcessedFiles,
		UnpinnedRejections: st.UnpinnedRejections,
		Partitions:         make(map[string]*partitionAccum, len(st.Partitions)),
	}
	for pk, pa := range st.Partitions {
		cp := &partitionAccum{
			PartitionKey:        pa.PartitionKey,
			PodUID:              pa.PodUID,
			ContainerID:         pa.ContainerID,
			CgroupID:            pa.CgroupID,
			JVMLabel:            pa.JVMLabel,
			JVMBuildID:          pa.JVMBuildID,
			JVMSHA256:           pa.JVMSHA256,
			Identity:            pa.Identity,
			LastSeenOrder:       pa.LastSeenOrder,
			TruncatedCategories: pa.TruncatedCategories,
			QualityCounts:       pa.QualityCounts,
			UnpinnedRejections:  pa.UnpinnedRejections,
			Stacks:              make(map[string][]schema.StackFrame),
			Observations:        make(map[string]schema.DeltaObservation, len(pa.Observations)),
		}
		for ok, obs := range pa.Observations {
			if obs.NormalizedStackID != "" && len(obs.Frames) > 0 {
				if _, exists := cp.Stacks[obs.NormalizedStackID]; !exists {
					cp.Stacks[obs.NormalizedStackID] = obs.Frames
				}
				obs.Frames = nil
			}
			cp.Observations[ok] = obs
		}
		if len(cp.Stacks) == 0 {
			cp.Stacks = nil
		}
		out.Partitions[pk] = cp
	}
	return out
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
