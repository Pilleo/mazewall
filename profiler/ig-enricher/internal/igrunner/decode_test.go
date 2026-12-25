package igrunner

import (
	"encoding/json"
	"testing"

	"io.mazewall/enricher-core/schema"
)

func TestDecodeIGEventAndNDJSON(t *testing.T) {
	raw := []byte(`{
		"capture_boot_ns": 999,
		"tgid": 4242,
		"tid": 4243,
		"syscall_nr": 257,
		"event_kind": 1,
		"open_flags": 524288,
		"path": "/etc/hosts",
		"ustack": "void com.example.App.main(java.lang.String[]);__open64",
		"runtime": {"containerName": "demo-jvm", "containerId": "abcd1234"}
	}`)

	ev, err := DecodeIGEvent(raw)
	if err != nil {
		t.Fatalf("DecodeIGEvent failed: %v", err)
	}
	if ev.Status != "resolved" || ev.Path != "/etc/hosts" || ev.ContainerName != "demo-jvm" {
		t.Fatalf("unexpected decoded event: %+v", ev)
	}
	if !HasJavaFrame(ev.Frames) {
		t.Fatalf("expected java frame in %+v", ev.Frames)
	}

	nd := ToNDJSONEvent(ev, "fallback")
	if nd.Schema != schema.NDJSONSchemaV1 || nd.Syscall != "openat" || nd.ContainerName != "demo-jvm" {
		t.Fatalf("unexpected NDJSON event: %+v", nd)
	}
	if _, err := json.Marshal(nd); err != nil {
		t.Fatalf("marshal NDJSON failed: %v", err)
	}
}

func TestDecodeIGEventConnectIPv4(t *testing.T) {
	// 127.0.0.1:8080 (network byte order 8080 = 0x1F90; stored in u16 on LE as 0x901F = 36895)
	raw := []byte(`{
		"syscall_nr": 42,
		"event_kind": 3,
		"net_family": 2,
		"net_sock_type": 1,
		"net_protocol": 6,
		"net_port_be": 36895,
		"net_addr": [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
		"ustack": ["void com.example.Net.connect()"]
	}`)

	ev, err := DecodeIGEvent(raw)
	if err != nil {
		t.Fatalf("DecodeIGEvent failed: %v", err)
	}
	if ev.NetProto != "tcp" || ev.NetAddr != "127.0.0.1" || ev.NetPort != 8080 {
		t.Fatalf("unexpected net fields: proto=%q addr=%q port=%d", ev.NetProto, ev.NetAddr, ev.NetPort)
	}
}

func TestDecodeIGEventExecArgv(t *testing.T) {
	raw := []byte(`{
		"syscall_nr": 59,
		"event_kind": 5,
		"path": "/bin/echo",
		"argv_len": 16,
		"argc_captured": 2,
		"argv": [47,98,105,110,47,101,99,104,111,0,104,101,108,108,111,0],
		"ustack": ["void com.example.Exec.run()"]
	}`)

	ev, err := DecodeIGEvent(raw)
	if err != nil {
		t.Fatalf("DecodeIGEvent failed: %v", err)
	}
	if len(ev.ExecArgs) != 2 || ev.ExecArgs[0] != "/bin/echo" || ev.ExecArgs[1] != "hello" {
		t.Fatalf("unexpected exec args: %+v", ev.ExecArgs)
	}
}

func TestDecodeIGEventHardening(t *testing.T) {
	// Native-only fallback stack must be cold_unready, not resolved.
	nativeOnly := []byte(`{
		"syscall_nr": 257,
		"event_kind": 1,
		"path": "/etc/hosts",
		"ustack": ["libc.so.6+0xac801", "0x7fba7f082802"]
	}`)
	ev, err := DecodeIGEvent(nativeOnly)
	if err != nil || ev.Status != schema.StatusColdUnready {
		t.Fatalf("expected native-only stack to be cold_unready, got status=%q err=%v", ev.Status, err)
	}

	// FlagArgReadErr must classify as arg_read_error.
	argErr := []byte(`{
		"syscall_nr": 257,
		"event_kind": 1,
		"flags_bits": 2,
		"ustack": ["void com.example.App.main(java.lang.String[])"]
	}`)
	ev2, err := DecodeIGEvent(argErr)
	if err != nil || ev2.Status != schema.StatusArgReadError {
		t.Fatalf("expected FlagArgReadErr to be arg_read_error, got status=%q err=%v", ev2.Status, err)
	}

	// Abstract AF_UNIX raw unix_path bytes preserve "@mw-test" and clear Path.
	unixRaw := []byte(`{
		"syscall_nr": 42,
		"event_kind": 3,
		"net_family": 1,
		"flags_bits": 32,
		"unix_path_len": 8,
		"unix_path": [0, 109, 119, 45, 116, 101, 115, 116],
		"ustack": ["void com.example.Uds.connect()"]
	}`)
	ev3, err := DecodeIGEvent(unixRaw)
	if err != nil || ev3.NetProto != "unix" || ev3.NetAddr != "@mw-test" || ev3.Path != "" {
		t.Fatalf("unexpected abstract unix decode: proto=%q addr=%q path=%q err=%v", ev3.NetProto, ev3.NetAddr, ev3.Path, err)
	}

	// Exec argv secrets must be redacted.
	secretExec := []byte(`{
		"syscall_nr": 59,
		"event_kind": 5,
		"flags_bits": 64,
		"path": "/usr/bin/curl",
		"argv_len": 25,
		"argc_captured": 2,
		"argv": [47,117,115,114,47,98,105,110,47,99,117,114,108,0,84,79,75,69,78,61,115,101,99,114,101],
		"ustack": ["void com.example.Exec.run()"]
	}`)
	ev4, err := DecodeIGEvent(secretExec)
	if err != nil || !ev4.ExecArgsTruncated || len(ev4.ExecArgs) != 2 || ev4.ExecArgs[1] != "TOKEN=[REDACTED]" {
		t.Fatalf("unexpected redacted exec args: args=%+v trunc=%v err=%v", ev4.ExecArgs, ev4.ExecArgsTruncated, err)
	}
}
