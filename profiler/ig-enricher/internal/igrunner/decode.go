package igrunner

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"

	"io.mazewall/ig-enricher/internal/aggregate"
	"io.mazewall/ig-enricher/internal/schema"
)

const (
	afUnix  uint16 = 1
	afInet  uint16 = 2
	afInet6 uint16 = 10

	sockStream uint16 = 1
	sockDgram  uint16 = 2
)

// rawIGPayload matches the JSON emitted by IG's jsonformatter for mw-jvm-syscalls.
type rawIGPayload struct {
	CaptureBootNS       uint64 `json:"capture_boot_ns"`
	Sequence            uint64 `json:"sequence"`
	ProcessStartTicks   uint64 `json:"process_start_ticks"`
	CgroupID            uint64 `json:"cgroup_id"`
	ParentCorrelationID uint64 `json:"parent_correlation_id"`
	CPU                 uint32 `json:"cpu"`
	TGID                uint32 `json:"tgid"`
	TID                 uint32 `json:"tid"`
	SyscallNR           uint32 `json:"syscall_nr"`
	EventKind           uint16 `json:"event_kind"`
	FlagsBits           uint16 `json:"flags_bits"`
	ArgReadRC           int32  `json:"arg_read_rc"`
	DirFD               int32  `json:"dirfd"`
	NewDirFD            int32  `json:"new_dirfd"`
	ParentTGID          uint32 `json:"parent_tgid"`
	ParentTID           uint32 `json:"parent_tid"`
	OpenFlags           uint64 `json:"open_flags"`
	OpenResolve         uint64 `json:"open_resolve"`
	NetFamily           uint16 `json:"net_family"`
	NetSockType         uint16 `json:"net_sock_type"`
	NetProtocol         uint16 `json:"net_protocol"`
	NetPortBE           uint16 `json:"net_port_be"`
	NetAddrLen          uint32 `json:"net_addrlen"`
	UnixPathLen         uint16 `json:"unix_path_len"`
	ArgvLen             uint16 `json:"argv_len"`
	ArgcCaptured        uint8  `json:"argc_captured"`
	NetAddr             any    `json:"net_addr"`
	Path                string `json:"path"`
	NewPath             string `json:"new_path"`
	Argv                any    `json:"argv"`
	Ustack              any    `json:"ustack"`
	UserStack           any    `json:"user_stack"`
	Runtime             struct {
		ContainerName string `json:"containerName"`
		ContainerID   string `json:"containerId"`
	} `json:"runtime"`
	K8s struct {
		PodName       string `json:"podName"`
		ContainerName string `json:"containerName"`
	} `json:"k8s"`
}

// DecodeIGEvent converts one IG JSON datasource record into an ObservedEvent.
func DecodeIGEvent(rawJSON []byte) (schema.ObservedEvent, error) {
	var p rawIGPayload
	if err := json.Unmarshal(rawJSON, &p); err != nil {
		return schema.ObservedEvent{}, err
	}

	ev := schema.ObservedEvent{
		CaptureBootNS:       p.CaptureBootNS,
		Sequence:            p.Sequence,
		ProcessStartTicks:   p.ProcessStartTicks,
		CgroupID:            p.CgroupID,
		ParentCorrelationID: p.ParentCorrelationID,
		CPU:                 p.CPU,
		TGID:                p.TGID,
		TID:                 p.TID,
		SyscallNR:           p.SyscallNR,
		EventKind:           p.EventKind,
		FlagsBits:           p.FlagsBits,
		ArgReadRC:           p.ArgReadRC,
		DirFD:               p.DirFD,
		NewDirFD:            p.NewDirFD,
		ParentTGID:          p.ParentTGID,
		ParentTID:           p.ParentTID,
		OpenFlags:           p.OpenFlags,
		OpenResolve:         p.OpenResolve,
		NetFamily:           p.NetFamily,
		NetSockType:         p.NetSockType,
		NetProtocol:         p.NetProtocol,
		Path:                strings.TrimRight(p.Path, "\x00"),
		NewPath:             strings.TrimRight(p.NewPath, "\x00"),
		ContainerName:       firstNonEmpty(p.Runtime.ContainerName, p.K8s.ContainerName),
		ContainerID:         p.Runtime.ContainerID,
	}

	if p.NetFamily == afInet || p.NetFamily == afInet6 {
		ev.NetPort = networkToHostUint16(p.NetPortBE)
		ev.NetProto = decodeNetProto(p.NetFamily, p.NetSockType, p.NetProtocol)
		addrBytes := decodeByteField(p.NetAddr)
		if p.NetFamily == afInet && len(addrBytes) >= 4 {
			var b [4]byte
			copy(b[:], addrBytes[:4])
			ev.NetAddr = netip.AddrFrom4(b).String()
		} else if p.NetFamily == afInet6 && len(addrBytes) >= 16 {
			var b [16]byte
			copy(b[:], addrBytes[:16])
			ev.NetAddr = netip.AddrFrom16(b).String()
		}
	} else if p.NetFamily == afUnix {
		ev.NetProto = "unix"
		if (p.FlagsBits & schema.FlagAbstractUnix) != 0 {
			ev.NetAddr = "@" + strings.TrimPrefix(ev.Path, "\x00")
		} else {
			ev.NetAddr = ev.Path
		}
	}

	if p.EventKind == schema.EventExec && p.ArgvLen > 0 {
		rawArgv := decodeByteField(p.Argv)
		ev.ExecArgs = parseArgvBuffer(rawArgv, p.ArgvLen, p.ArgcCaptured)
	}

	rawFrames := extractStackFrames(p.Ustack)
	if len(rawFrames) == 0 {
		rawFrames = extractStackFrames(p.UserStack)
	}
	ev.Frames = NormalizeFrames(rawFrames)
	if len(ev.Frames) > 0 {
		ev.Status = "resolved"
	} else {
		ev.Status = "cold_unready"
	}
	return ev, nil
}

// ToNDJSONEvent projects an ObservedEvent to the mw-ig-event.v1 NDJSON contract.
func ToNDJSONEvent(ev schema.ObservedEvent, containerName string) schema.NDJSONEvent {
	name := firstNonEmpty(ev.ContainerName, containerName, "unknown")
	out := schema.NDJSONEvent{
		Schema:        schema.NDJSONSchemaV1,
		ContainerName: name,
		Syscall:       schema.SyscallName(ev.SyscallNR),
		Path:          ev.Path,
		NewPath:       ev.NewPath,
		NetProto:      ev.NetProto,
		NetAddr:       ev.NetAddr,
		ExecArgs:      ev.ExecArgs,
		Frames:        FrameNames(ev.Frames),
	}
	if ev.EventKind == schema.EventOpenat || ev.EventKind == schema.EventOpenat2 {
		out.OpenFlags = aggregate.DecodeOpenFlags(ev.OpenFlags)
	}
	if ev.NetPort != 0 {
		p := ev.NetPort
		out.NetPort = &p
	}
	if out.Frames == nil {
		out.Frames = []string{}
	}
	return out
}

func extractStackFrames(v any) []string {
	switch val := v.(type) {
	case string:
		return SplitUstackString(val)
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			switch elem := item.(type) {
			case string:
				out = append(out, elem)
			case map[string]any:
				if sym, ok := elem["symbol"].(string); ok && sym != "" {
					out = append(out, sym)
				}
			}
		}
		return out
	case map[string]any:
		for _, k := range []string{"symbols", "frames", "user_stack"} {
			if sub, ok := val[k]; ok {
				if frames := extractStackFrames(sub); len(frames) > 0 {
					return frames
				}
			}
		}
		if sym, ok := val["symbol"].(string); ok && sym != "" {
			return []string{sym}
		}
	}
	return nil
}

func decodeByteField(v any) []byte {
	switch val := v.(type) {
	case string:
		if val == "" {
			return nil
		}
		if b, err := base64.StdEncoding.DecodeString(val); err == nil {
			return b
		}
		return []byte(val)
	case []any:
		out := make([]byte, 0, len(val))
		for _, item := range val {
			if num, ok := item.(float64); ok {
				out = append(out, byte(num))
			}
		}
		return out
	}
	return nil
}

func parseArgvBuffer(raw []byte, argvLen uint16, argc uint8) []string {
	if len(raw) == 0 || argvLen == 0 {
		return nil
	}
	limit := int(argvLen)
	if limit > len(raw) {
		limit = len(raw)
	}
	parts := bytes.Split(raw[:limit], []byte{0})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) == 0 {
			continue
		}
		out = append(out, string(part))
		if argc > 0 && len(out) >= int(argc) {
			break
		}
	}
	return out
}

func networkToHostUint16(be uint16) uint16 {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], be)
	return binary.BigEndian.Uint16(b[:])
}

func decodeNetProto(family, sockType, protocol uint16) string {
	_ = family
	switch protocol {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	switch sockType {
	case sockStream:
		return "tcp"
	case sockDgram:
		return "udp"
	default:
		return "unknown"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
