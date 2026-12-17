package merge

import (
	"context"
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

const mergerStateFileName = ".merger-state.json"

type obsDedupKey struct {
	BehaviorKey       string `json:"behavior_key"`
	NormalizedStackID string `json:"normalized_stack_id"`
}

type partitionAccum struct {
	PartitionKey        string                     `json:"partition_key"`
	PodUID              string                     `json:"pod_uid,omitempty"`
	ContainerID         string                     `json:"container_id,omitempty"`
	CgroupID            uint64                     `json:"cgroup_id"`
	JVMLabel            string                     `json:"jvm_label"`
	JVMBuildID          string                     `json:"jvm_build_id"`
	JVMSHA256           string                     `json:"jvm_sha256"`
	TruncatedCategories map[string]bool            `json:"truncated_categories,omitempty"`
	QualityCounts       schema.QualityCounts       `json:"quality_counts"`
	UnpinnedRejections  []schema.UnpinnedRejection `json:"unpinned_rejections,omitempty"`
	Observations        map[string]schema.DeltaObservation `json:"observations"`
}

type mergerState struct {
	SchemaVersion  int                        `json:"schema_version"`
	ProcessedFiles map[string]bool            `json:"processed_files"`
	Partitions     map[string]*partitionAccum `json:"partitions"`
}

// Config configures one unprivileged merge cycle.
type Config struct {
	DeltasDir               string
	OutputDir               string
	ProfilePath             string
	NetworkNeighborhoodPath string
	ContainerMapPath        string
	K8sResolver             *K8sHTTPResolver
	EmitSBOB                bool
	Subject                 string
}

// RunOnce idempotently ingests new `delta-*.v1.json` files from DeltasDir using `.merger-state.json`
// and writes `jvm-stack-enrichment.v1.{json,yaml}` plus optional `runtime-profile.sbob040.yaml`.
func RunOnce(ctx context.Context, cfg Config) (EnrichmentDocument, error) {
	if cfg.DeltasDir == "" || cfg.OutputDir == "" {
		return EnrichmentDocument{}, errors.New("--deltas-dir and --output-dir are required")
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
	var deltaNames []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "delta-") || !strings.HasSuffix(e.Name(), ".v1.json") {
			continue
		}
		if !st.ProcessedFiles[e.Name()] {
			deltaNames = append(deltaNames, e.Name())
		}
	}
	sort.Strings(deltaNames)

	for _, name := range deltaNames {
		raw, err := os.ReadFile(filepath.Join(cfg.DeltasDir, name))
		if err != nil {
			return EnrichmentDocument{}, fmt.Errorf("read delta %s: %w", name, err)
		}
		var doc schema.DeltaDocument
		if err := json.Unmarshal(raw, &doc); err != nil {
			return EnrichmentDocument{}, fmt.Errorf("decode delta %s: %w", name, err)
		}
		ingestDeltaDocument(st, &doc)
		st.ProcessedFiles[name] = true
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
		var identity WorkloadIdentity
		for _, r := range resolvers {
			if id, ok, rErr := r.Resolve(ctx, pa.PodUID, pa.ContainerID); rErr == nil && ok {
				identity = id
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

	jsonBytes, err := json.MarshalIndent(enrichDoc, "", "  ")
	if err != nil {
		return EnrichmentDocument{}, err
	}
	if err := atomicWriteFile(filepath.Join(cfg.OutputDir, "jvm-stack-enrichment.v1.json"), append(jsonBytes, '\n')); err != nil {
		return EnrichmentDocument{}, err
	}

	yamlBytes, err := yaml.Marshal(enrichDoc)
	if err != nil {
		return EnrichmentDocument{}, err
	}
	if err := atomicWriteFile(filepath.Join(cfg.OutputDir, "jvm-stack-enrichment.v1.yaml"), yamlBytes); err != nil {
		return EnrichmentDocument{}, err
	}

	if cfg.EmitSBOB || cfg.ProfilePath == "" {
		sbobName := "jvm-runtime-observed"
		if len(enrichDoc.Workloads) > 0 && enrichDoc.Workloads[0].Identity.WorkloadName != "" {
			sbobName = enrichDoc.Workloads[0].Identity.WorkloadName
		}
		sbobBytes, err := BuildSBOB040(sbobName, cfg.Subject, enrichDoc.Workloads)
		if err != nil {
			return EnrichmentDocument{}, err
		}
		if err := atomicWriteFile(filepath.Join(cfg.OutputDir, "runtime-profile.sbob040.yaml"), sbobBytes); err != nil {
			return EnrichmentDocument{}, err
		}
	}

	stateBytes, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return EnrichmentDocument{}, err
	}
	if err := atomicWriteFile(statePath, append(stateBytes, '\n')); err != nil {
		return EnrichmentDocument{}, err
	}

	return enrichDoc, nil
}

func ingestDeltaDocument(st *mergerState, doc *schema.DeltaDocument) {
	for _, c := range doc.Containers {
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
		pa.QualityCounts.Resolved += c.QualityCounts.Resolved
		pa.QualityCounts.ColdUnready += c.QualityCounts.ColdUnready
		pa.QualityCounts.DefinitionTimeout += c.QualityCounts.DefinitionTimeout
		pa.QualityCounts.TaskMismatch += c.QualityCounts.TaskMismatch
		pa.QualityCounts.ErrorStack += c.QualityCounts.ErrorStack
		pa.QualityCounts.Dropped += c.QualityCounts.Dropped

		for _, tc := range c.TruncatedCategories {
			pa.TruncatedCategories[tc] = true
		}
		for _, rej := range c.UnpinnedRejections {
			if !slices.Contains(pa.UnpinnedRejections, rej) {
				pa.UnpinnedRejections = append(pa.UnpinnedRejections, rej)
			}
		}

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
