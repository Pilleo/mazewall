package otelwire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

const (
	EventSize         = 384
	ExecArgvSlots     = 8
	ExecArgvSlotSize  = 128
	ExecArgvExtraSize = ExecArgvSlots * ExecArgvSlotSize
)

type EventKind uint16

const (
	EventOpenat         EventKind = 1
	EventOpenat2        EventKind = 2
	EventConnect        EventKind = 3
	EventBind           EventKind = 4
	EventExec           EventKind = 5
	EventProcExecNotify EventKind = 6
	EventUnlink         EventKind = 7
	EventRename         EventKind = 8
	EventMkdir          EventKind = 9
)

func (k EventKind) String() string {
	switch k {
	case EventOpenat:
		return "openat"
	case EventOpenat2:
		return "openat2"
	case EventConnect:
		return "connect"
	case EventBind:
		return "bind"
	case EventExec:
		return "exec"
	case EventProcExecNotify:
		return "proc_exec_notify"
	case EventUnlink:
		return "unlink"
	case EventRename:
		return "rename"
	case EventMkdir:
		return "mkdir"
	default:
		return fmt.Sprintf("unknown(%d)", k)
	}
}

const (
	FlagPathTruncated   uint16 = 1 << 0
	FlagArgReadErr      uint16 = 1 << 1
	FlagSpawnCorrelated uint16 = 1 << 2
	FlagExecEmptyPath   uint16 = 1 << 3
	FlagExecRelative    uint16 = 1 << 4
	FlagAbstractUnix    uint16 = 1 << 5
	FlagIsJspawnhelper  uint16 = 1 << 6
	FlagArgvTruncated   uint16 = 1 << 7
)

const (
	afUnix  uint16 = 1
	afInet  uint16 = 2
	afInet6 uint16 = 10

	sockStream uint16 = 1
	sockDgram  uint16 = 2

	ipprotoTCP uint16 = 6
	ipprotoUDP uint16 = 17

	sysNRConnect   uint32 = 42
	sysNRBind      uint32 = 49
	sysNRExecve    uint32 = 59
	sysNRRename    uint32 = 82
	sysNRMkdir     uint32 = 83
	sysNRRmdir     uint32 = 84
	sysNRUnlink    uint32 = 87
	sysNROpenat    uint32 = 257
	sysNRMkdirat   uint32 = 258
	sysNRUnlinkat  uint32 = 263
	sysNRRenameat  uint32 = 264
	sysNRRenameat2 uint32 = 316
	sysNRExecveat  uint32 = 322
	sysNROpenat2   uint32 = 437
)

// LinuxSyscallName returns the lowercase x86_64 Linux syscall name for this event,
// falling back from SyscallNR to Kind when synthetic tests leave SyscallNR unset.
func (e Event) LinuxSyscallName() string {
	switch e.SyscallNR {
	case sysNRConnect:
		return "connect"
	case sysNRBind:
		return "bind"
	case sysNRExecve:
		return "execve"
	case sysNRRename:
		return "rename"
	case sysNRMkdir:
		return "mkdir"
	case sysNRRmdir:
		return "rmdir"
	case sysNRUnlink:
		return "unlink"
	case sysNROpenat:
		return "openat"
	case sysNRMkdirat:
		return "mkdirat"
	case sysNRUnlinkat:
		return "unlinkat"
	case sysNRRenameat:
		return "renameat"
	case sysNRRenameat2:
		return "renameat2"
	case sysNRExecveat:
		return "execveat"
	case sysNROpenat2:
		return "openat2"
	}
	switch e.Kind {
	case EventOpenat:
		return "openat"
	case EventOpenat2:
		return "openat2"
	case EventConnect:
		return "connect"
	case EventBind:
		return "bind"
	case EventExec:
		return "execve"
	case EventProcExecNotify:
		return "proc_exec_notify"
	case EventUnlink:
		return "unlinkat"
	case EventRename:
		return "renameat2"
	case EventMkdir:
		return "mkdirat"
	default:
		return e.Kind.String()
	}
}

// Event represents one decoded BPF ringbuffer record emitted by jvm_enricher.bpf.c.
type Event struct {
	CaptureBootNS       uint64
	ProcessStartTicks   uint64
	CgroupID            uint64
	CorrelationID       uint64
	ParentCorrelationID uint64
	TGID                uint32
	TID                 uint32
	CPU                 uint32
	SyscallNR           uint32
	Kind                EventKind
	FlagsBits           uint16
	ArgReadRC           int32

	// openat / openat2 / fs mutation fields
	DirFD       int32
	OpenFlags   uint64
	OpenResolve uint64
	Path        string
	NewDirFD    int32
	NewPath     string
	FSFlags     uint32

	// connect / bind fields
	NetFamily   uint16
	NetSockType uint16
	NetProtocol uint16
	NetProto    string
	NetAddr     string
	NetPort     uint16
	NetHasPort  bool
	NetFD       int32

	// execve / execveat fields
	ExecDirFD         int32
	ExecFlags         uint32
	ExecParentTGID    uint32
	ExecParentTID     uint32
	ExecArgs          []string
	ExecArgsTruncated bool
}

// DecodeEvent decodes a raw 384-byte (or 1408-byte exec+argv) little-endian ringbuffer sample.
func DecodeEvent(raw []byte) (Event, error) {
	if len(raw) < EventSize {
		return Event{}, fmt.Errorf("short ringbuf record: got %d bytes, want >= %d", len(raw), EventSize)
	}
	le := binary.LittleEndian
	ev := Event{
		CaptureBootNS:       le.Uint64(raw[0:8]),
		ProcessStartTicks:   le.Uint64(raw[8:16]),
		CgroupID:            le.Uint64(raw[16:24]),
		CorrelationID:       le.Uint64(raw[24:32]),
		ParentCorrelationID: le.Uint64(raw[32:40]),
		TGID:                le.Uint32(raw[40:44]),
		TID:                 le.Uint32(raw[44:48]),
		CPU:                 le.Uint32(raw[48:52]),
		SyscallNR:           le.Uint32(raw[52:56]),
		Kind:                EventKind(le.Uint16(raw[56:58])),
		FlagsBits:           le.Uint16(raw[58:60]),
		ArgReadRC:           int32(le.Uint32(raw[60:64])),
	}

	payload := raw[64:384]
	switch ev.Kind {
	case EventOpenat, EventOpenat2:
		ev.DirFD = int32(le.Uint32(payload[0:4]))
		ev.OpenFlags = le.Uint64(payload[8:16])
		ev.OpenResolve = le.Uint64(payload[16:24])
		ev.Path = cString(payload[24:280])

	case EventUnlink, EventMkdir:
		ev.DirFD = int32(le.Uint32(payload[0:4]))
		ev.FSFlags = uint32(le.Uint64(payload[8:16]))
		ev.Path = cString(payload[24:280])

	case EventRename:
		ev.DirFD = int32(le.Uint32(payload[0:4]))
		ev.NewDirFD = int32(le.Uint32(payload[4:8]))
		ev.FSFlags = le.Uint32(payload[8:12])
		ev.Path = cString(payload[16:168])
		ev.NewPath = cString(payload[168:320])

	case EventConnect, EventBind:
		ev.NetFamily = le.Uint16(payload[0:2])
		ev.NetSockType = le.Uint16(payload[2:4])
		ev.NetProtocol = le.Uint16(payload[4:6])
		ev.NetPort = binary.BigEndian.Uint16(payload[6:8])
		ev.NetFD = int32(le.Uint32(payload[12:16]))
		ev.NetProto = classifyNetProto(ev.NetFamily, ev.NetSockType, ev.NetProtocol)

		switch ev.NetFamily {
		case afInet:
			var b4 [4]byte
			copy(b4[:], payload[16:20])
			ev.NetAddr = netip.AddrFrom4(b4).String()
			ev.NetHasPort = true
		case afInet6:
			var b16 [16]byte
			copy(b16[:], payload[16:32])
			ev.NetAddr = netip.AddrFrom16(b16).Unmap().String()
			ev.NetHasPort = true
		case afUnix:
			unixLen := int(le.Uint16(payload[32:34]))
			if unixLen > 108 {
				unixLen = 108
			}
			unixBytes := payload[36 : 36+unixLen]
			if ev.FlagsBits&FlagAbstractUnix != 0 && unixLen > 1 {
				ev.NetAddr = formatAbstractUnix(unixBytes[1:])
			} else {
				ev.NetAddr = cString(payload[36:144])
			}
		}

	case EventExec:
		ev.ExecDirFD = int32(le.Uint32(payload[0:4]))
		ev.ExecFlags = le.Uint32(payload[4:8])
		ev.ExecParentTGID = le.Uint32(payload[8:12])
		ev.ExecParentTID = le.Uint32(payload[12:16])
		ev.Path = cString(payload[16:272])
		ev.ExecArgsTruncated = ev.FlagsBits&FlagArgvTruncated != 0
		argc := int(payload[274])
		if argc > 0 && len(raw) >= EventSize+ExecArgvExtraSize {
			if argc > ExecArgvSlots {
				argc = ExecArgvSlots
			}
			args := make([]string, 0, argc)
			extra := raw[EventSize : EventSize+ExecArgvExtraSize]
			for i := 0; i < argc; i++ {
				slot := extra[i*ExecArgvSlotSize : (i+1)*ExecArgvSlotSize]
				args = append(args, cString(slot))
			}
			ev.ExecArgs = RedactArgv(args)
		}
	}
	return ev, nil
}

func classifyNetProto(family, sockType, protocol uint16) string {
	if family == afUnix {
		return "unix"
	}
	switch protocol {
	case ipprotoTCP:
		return "tcp"
	case ipprotoUDP:
		return "udp"
	case 0:
		switch sockType {
		case sockStream:
			return "tcp"
		case sockDgram:
			return "udp"
		}
	}
	return "unknown"
}

func formatAbstractUnix(raw []byte) string {
	var b strings.Builder
	b.WriteByte('@')
	for _, ch := range raw {
		if ch >= 0x20 && ch <= 0x7e {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, `\x%02x`, ch)
		}
	}
	return b.String()
}

// RedactArgv masks credential values in opt-in execve argument lists.
func RedactArgv(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, len(args))
	redactNext := false
	for i, arg := range args {
		if redactNext {
			out[i] = "[REDACTED]"
			redactNext = false
			continue
		}
		low := strings.ToLower(arg)
		if strings.HasPrefix(low, "bearer ") {
			out[i] = "Bearer [REDACTED]"
			continue
		}
		if redactedURL, ok := redactURLCredentials(arg); ok {
			out[i] = redactedURL
			continue
		}
		if eq := strings.IndexByte(arg, '='); eq >= 0 {
			key := strings.ToLower(arg[:eq])
			if isSensitiveKey(key) {
				out[i] = arg[:eq+1] + "[REDACTED]"
				continue
			}
		}
		if strings.HasPrefix(arg, "-") && isSensitiveKey(low) {
			out[i] = arg
			redactNext = true
			continue
		}
		out[i] = arg
	}
	return out
}

func isSensitiveKey(key string) bool {
	for _, tok := range []string{"password", "passwd", "secret", "token", "apikey", "api_key", "api-key", "credential", "private_key", "pass"} {
		if strings.Contains(key, tok) {
			return true
		}
	}
	return false
}

func redactURLCredentials(arg string) (string, bool) {
	schemeIdx := strings.Index(arg, "://")
	if schemeIdx < 0 {
		return "", false
	}
	rest := arg[schemeIdx+3:]
	atIdx := strings.IndexByte(rest, '@')
	if atIdx <= 0 {
		return "", false
	}
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx >= 0 && atIdx > slashIdx {
		return "", false
	}
	creds := rest[:atIdx]
	colonIdx := strings.IndexByte(creds, ':')
	if colonIdx < 0 {
		return "", false
	}
	return arg[:schemeIdx+3] + creds[:colonIdx+1] + "[REDACTED]" + rest[atIdx:], true
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}
