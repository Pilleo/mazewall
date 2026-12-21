package schema

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// StackFrame is an owned, immutable representation of one resolved user/JVM frame.
type StackFrame struct {
	FrameType      string `json:"frame_type" yaml:"frame_type"`
	FunctionName   string `json:"function_name" yaml:"function_name"`
	SourceFile     string `json:"source_file,omitempty" yaml:"source_file,omitempty"`
	SourceLine     uint32 `json:"source_line,omitempty" yaml:"source_line,omitempty"`
	FunctionOffset uint32 `json:"function_offset,omitempty" yaml:"function_offset,omitempty"`
	BCI            uint32 `json:"bci,omitempty" yaml:"bci,omitempty"`
	MappingFile    string `json:"mapping_file,omitempty" yaml:"mapping_file,omitempty"`
	ScopeLookup    string `json:"scope_lookup,omitempty" yaml:"scope_lookup,omitempty"`
	ErrorFrame     bool   `json:"error_frame,omitempty" yaml:"error_frame,omitempty"`
}

// JVMScope scopes a CanonicalStackID or NormalizedStackID to a pinned JVM binary identity.
type JVMScope struct {
	Label      string `json:"label" yaml:"label"`
	JVMBuildID string `json:"jvm_build_id" yaml:"jvm_build_id"`
	JVMSHA256  string `json:"jvm_sha256" yaml:"jvm_sha256"`
}

// CanonicalStackID returns a deterministic SHA-256 over ordered typed frames and JVM identity.
func CanonicalStackID(scope JVMScope, frames []StackFrame) (string, error) {
	if len(frames) == 0 {
		return "", errors.New("empty observed stack")
	}
	for i := range frames {
		if frames[i].ErrorFrame {
			return "", errors.New("error frame is not a useful stack")
		}
	}
	b, err := json.Marshal(struct {
		Scope  JVMScope     `json:"scope"`
		Frames []StackFrame `json:"frames"`
	}{
		Scope:  scope,
		Frames: frames,
	})
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// QualityCounts summarizes resolution and bounded-drop counts per container partition.
type QualityCounts struct {
	Resolved          uint64 `json:"resolved" yaml:"resolved"`
	ColdUnready       uint64 `json:"cold_unready" yaml:"cold_unready"`
	DefinitionTimeout uint64 `json:"definition_timeout" yaml:"definition_timeout"`
	TaskMismatch      uint64 `json:"task_mismatch" yaml:"task_mismatch"`
	ErrorStack        uint64 `json:"error_stack" yaml:"error_stack"`
	Dropped           uint64 `json:"dropped" yaml:"dropped"`
}

// UnpinnedRejection records per-target admission failures without crashing the collector.
type UnpinnedRejection struct {
	PID    uint32 `json:"pid" yaml:"pid"`
	Reason string `json:"reason" yaml:"reason"`
	Error  string `json:"error" yaml:"error"`
}

// DeltaObservation represents one normalized, deduplicated syscall behavior + Java stack in a delta window.
type DeltaObservation struct {
	Class             string       `json:"class" yaml:"class"`
	Syscall           string       `json:"syscall" yaml:"syscall"`
	BehaviorKey       string       `json:"behavior_key" yaml:"behavior_key"`
	Path              string       `json:"path,omitempty" yaml:"path,omitempty"`
	NewPath           string       `json:"new_path,omitempty" yaml:"new_path,omitempty"`
	OpenFlags         []string     `json:"open_flags,omitempty" yaml:"open_flags,omitempty"`
	OpenResolve       uint64       `json:"open_resolve,omitempty" yaml:"open_resolve,omitempty"`
	NetProto          string       `json:"net_proto,omitempty" yaml:"net_proto,omitempty"`
	NetAddr           string       `json:"net_addr,omitempty" yaml:"net_addr,omitempty"`
	NetPort           *uint16      `json:"net_port,omitempty" yaml:"net_port,omitempty"`
	ExecArgs          []string     `json:"exec_args,omitempty" yaml:"exec_args,omitempty"`
	ExecArgsTruncated bool         `json:"exec_args_truncated,omitempty" yaml:"exec_args_truncated,omitempty"`
	SpawnCorrelated   bool         `json:"spawn_correlated,omitempty" yaml:"spawn_correlated,omitempty"`
	CanonicalStackID  string       `json:"canonical_stack_id" yaml:"canonical_stack_id"`
	NormalizedStackID string       `json:"normalized_stack_id" yaml:"normalized_stack_id"`
	Frames            []StackFrame `json:"frames" yaml:"frames"`
	Count             uint64       `json:"count" yaml:"count"`
	FirstSeenNS       uint64       `json:"first_seen_ns" yaml:"first_seen_ns"`
	LastSeenNS        uint64       `json:"last_seen_ns" yaml:"last_seen_ns"`
}

// ContainerDelta groups bounded delta observations for one local container/JVM partition.
type ContainerDelta struct {
	PodUID              string              `json:"pod_uid,omitempty" yaml:"pod_uid,omitempty"`
	ContainerID         string              `json:"container_id,omitempty" yaml:"container_id,omitempty"`
	CgroupID            uint64              `json:"cgroup_id" yaml:"cgroup_id"`
	CgroupPath          string              `json:"cgroup_path,omitempty" yaml:"cgroup_path,omitempty"`
	HostPIDFallback     string              `json:"host_pid_fallback,omitempty" yaml:"host_pid_fallback,omitempty"`
	JVMLabel            string              `json:"jvm_label" yaml:"jvm_label"`
	JVMBuildID          string              `json:"jvm_build_id" yaml:"jvm_build_id"`
	JVMSHA256           string              `json:"jvm_sha256" yaml:"jvm_sha256"`
	TruncatedCategories []string            `json:"truncated_categories,omitempty" yaml:"truncated_categories,omitempty"`
	UnpinnedRejections  []UnpinnedRejection `json:"unpinned_rejections,omitempty" yaml:"unpinned_rejections,omitempty"`
	QualityCounts       QualityCounts       `json:"quality_counts" yaml:"quality_counts"`
	Observations        []DeltaObservation  `json:"observations" yaml:"observations"`
}

// DeltaDocument is the atomic periodic delta artifact emitted by mw-jvm-enricher.
type DeltaDocument struct {
	SchemaVersion     int              `json:"schema_version" yaml:"schema_version"`
	Node              string           `json:"node" yaml:"node"`
	Seq               uint64           `json:"seq" yaml:"seq"`
	WindowStartNS     uint64           `json:"window_start_ns" yaml:"window_start_ns"`
	WindowEndNS       uint64           `json:"window_end_ns" yaml:"window_end_ns"`
	PolicyEligibility  bool                `json:"policy_eligibility" yaml:"policy_eligibility"`
	CoverageComplete   bool                `json:"coverage_complete" yaml:"coverage_complete"`
	GCEvictedFiles     uint64              `json:"gc_evicted_files,omitempty" yaml:"gc_evicted_files,omitempty"`
	UnpinnedRejections []UnpinnedRejection `json:"unpinned_rejections,omitempty" yaml:"unpinned_rejections,omitempty"`
	Containers         []ContainerDelta    `json:"containers" yaml:"containers"`
}
