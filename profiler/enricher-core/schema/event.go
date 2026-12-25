package schema

// Event kind constants shared across mw-jvm-enricher, mw-ig-enricher, and eBPF programs.
const (
	EventOpenat  uint16 = 1
	EventOpenat2 uint16 = 2
	EventConnect uint16 = 3
	EventBind    uint16 = 4
	EventExec    uint16 = 5
	EventUnlink  uint16 = 7
	EventRename  uint16 = 8
	EventMkdir   uint16 = 9
)

// Capture flag bitmask shared across eBPF programs and Go decoders.
const (
	FlagPathTruncated   uint16 = 1 << 0
	FlagArgReadErr      uint16 = 1 << 1
	FlagSpawnCorrelated uint16 = 1 << 2
	FlagExecEmptyPath   uint16 = 1 << 3
	FlagExecRelative    uint16 = 1 << 4
	FlagAbstractUnix    uint16 = 1 << 5
	FlagArgvTruncated   uint16 = 1 << 6
)

// Observation resolution statuses emitted by collectors and consumed by aggregate.Aggregator.
const (
	StatusResolved          = "resolved"
	StatusColdUnready       = "cold_unready"
	StatusDefinitionTimeout = "definition_timeout"
	StatusTaskMismatch      = "task_mismatch"
	StatusErrorStack        = "error_stack"
	StatusArgReadError      = "arg_read_error"
)

// x86-64 Linux syscall numbers hooked by mw-jvm-enricher and mw-ig-enricher.
const (
	SysNrConnect   uint32 = 42
	SysNrBind      uint32 = 49
	SysNrClone     uint32 = 56
	SysNrVfork     uint32 = 58
	SysNrExecve    uint32 = 59
	SysNrRename    uint32 = 82
	SysNrMkdir     uint32 = 83
	SysNrRmdir     uint32 = 84
	SysNrUnlink    uint32 = 87
	SysNrOpenat    uint32 = 257
	SysNrMkdirat   uint32 = 258
	SysNrUnlinkat  uint32 = 263
	SysNrRenameat  uint32 = 264
	SysNrRenameat2 uint32 = 316
	SysNrExecveat  uint32 = 322
	SysNrClone3    uint32 = 435
	SysNrOpenat2   uint32 = 437
)

// SyscallName maps an x86-64 syscall number to its canonical name.
func SyscallName(nr uint32) string {
	switch nr {
	case SysNrConnect:
		return "connect"
	case SysNrBind:
		return "bind"
	case SysNrClone:
		return "clone"
	case SysNrVfork:
		return "vfork"
	case SysNrExecve:
		return "execve"
	case SysNrRename:
		return "rename"
	case SysNrMkdir:
		return "mkdir"
	case SysNrRmdir:
		return "rmdir"
	case SysNrUnlink:
		return "unlink"
	case SysNrOpenat:
		return "openat"
	case SysNrMkdirat:
		return "mkdirat"
	case SysNrUnlinkat:
		return "unlinkat"
	case SysNrRenameat:
		return "renameat"
	case SysNrRenameat2:
		return "renameat2"
	case SysNrExecveat:
		return "execveat"
	case SysNrClone3:
		return "clone3"
	case SysNrOpenat2:
		return "openat2"
	default:
		return "unknown"
	}
}

// ObservedEvent is a decoded, owned syscall event accepted by aggregate.Aggregator.
type ObservedEvent struct {
	CaptureBootNS       uint64
	Sequence            uint64
	ProcessStartTicks   uint64
	CgroupID            uint64
	ParentCorrelationID uint64
	CPU                 uint32
	TGID                uint32
	TID                 uint32
	SyscallNR           uint32
	Syscall             string
	EventKind           uint16
	FlagsBits           uint16
	ArgReadRC           int32
	DirFD               int32
	NewDirFD            int32
	ParentTGID          uint32
	ParentTID           uint32
	OpenFlags           uint64
	OpenResolve         uint64
	NetFamily           uint16
	NetSockType         uint16
	NetProtocol         uint16
	NetPort             uint16
	NetHasPort          bool
	NetAddr             string
	NetProto            string
	Path                string
	NewPath             string
	ExecArgs            []string
	ExecArgsTruncated   bool
	ContainerName       string
	ContainerID         string
	PodUID              string
	CanonicalStackID    string
	Frames              []StackFrame
	Status              string
}

// EffectiveSyscallName returns the explicit syscall name if set, else SyscallName(SyscallNR).
func (e ObservedEvent) EffectiveSyscallName() string {
	if e.Syscall != "" {
		return e.Syscall
	}
	if e.SyscallNR == 0 && e.EventKind == EventExec {
		return "execve"
	}
	return SyscallName(e.SyscallNR)
}

// NDJSONEvent is the mw-ig-event.v1 line-delimited JSON event format.
type NDJSONEvent struct {
	Schema            string   `json:"schema"`
	ContainerName     string   `json:"container_name"`
	Syscall           string   `json:"syscall"`
	OpenFlags         []string `json:"open_flags,omitempty"`
	Path              string   `json:"path,omitempty"`
	NewPath           string   `json:"new_path,omitempty"`
	NetProto          string   `json:"net_proto,omitempty"`
	NetAddr           string   `json:"net_addr,omitempty"`
	NetPort           *uint16  `json:"net_port,omitempty"`
	ExecArgs          []string `json:"exec_args,omitempty"`
	ExecArgsTruncated bool     `json:"exec_args_truncated,omitempty"`
	Frames            []string `json:"frames"`
}

// NDJSONSchemaV1 is the schema identifier emitted on every NDJSON event line.
const NDJSONSchemaV1 = "mw-ig-event.v1"
