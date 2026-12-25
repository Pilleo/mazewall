package igrunner

import (
	"encoding/json"
	"testing"

	"io.mazewall/ig-enricher/internal/schema"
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
