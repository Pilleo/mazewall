package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"io.mazewall/jvm-enricher/internal/allowlist"
	"io.mazewall/jvm-enricher/internal/schema"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func writeSampleDeltaFile(t *testing.T, deltasDir, name string) {
	t.Helper()
	doc := schema.DeltaDocument{
		SchemaVersion: 1,
		Node:          "node-test",
		Seq:           1,
		Containers: []schema.ContainerDelta{{
			PodUID:      "11111111-2222-3333-4444-555555555555",
			ContainerID: strings.Repeat("e", 64),
			CgroupID:    77,
			JVMLabel:    allowlist.Temurin25Label,
			JVMBuildID:  allowlist.Temurin25BuildID,
			JVMSHA256:   allowlist.Temurin25JVMSHA256,
			QualityCounts: schema.QualityCounts{
				Resolved: 1,
			},
			Observations: []schema.DeltaObservation{{
				Class:             "open",
				Syscall:           "openat",
				BehaviorKey:       "open:/etc/hosts:O_RDONLY",
				Path:              "/etc/hosts",
				OpenFlags:         []string{"O_RDONLY"},
				CanonicalStackID:  "s1",
				NormalizedStackID: "ns1",
				Frames:            []schema.StackFrame{{FrameType: "hotspot", FunctionName: "com.acme.App.main"}},
				Count:             1,
			}},
		}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deltasDir, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMergerCLIFlagValidationAndOnceOutputs(t *testing.T) {
	if err := run([]string{"--once"}); err == nil || !strings.Contains(err.Error(), "--deltas-dir") {
		t.Fatalf("expected missing dir validation error, got: %v", err)
	}
	if err := run([]string{"--deltas-dir", t.TempDir(), "--output-dir", t.TempDir(), "--interval", "0s"}); err == nil || !strings.Contains(err.Error(), "--interval") {
		t.Fatalf("expected invalid --interval error, got: %v", err)
	}
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	if err := run([]string{"--deltas-dir", deltasDir, "--output-dir", outDir, "--subject", "invalid", "--once"}); err == nil || !strings.Contains(err.Error(), "subject") {
		t.Fatalf("expected invalid --subject error, got: %v", err)
	}

	writeSampleDeltaFile(t, deltasDir, "delta-node-test-000001-77.v1.json")
	if err := run([]string{"--deltas-dir", deltasDir, "--output-dir", outDir, "--emit-sbob", "--once"}); err != nil {
		t.Fatalf("run --once failed: %v", err)
	}
	for _, rel := range []string{
		"jvm-stack-enrichment.v1.json",
		"jvm-stack-enrichment.v1.yaml",
		"runtime-profile.sbob040.yaml",
		filepath.Join("sbob", "index.json"),
	} {
		if _, err := os.Stat(filepath.Join(outDir, rel)); err != nil {
			t.Fatalf("expected output %s: %v", rel, err)
		}
	}
}

func TestMergerCLIHealthServerAndGracefulCancel(t *testing.T) {
	deltasDir := t.TempDir()
	outDir := t.TempDir()
	writeSampleDeltaFile(t, deltasDir, "delta-node-test-000001-77.v1.json")

	addr := freeTCPAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runWithContext(ctx, []string{
			"--deltas-dir", deltasDir,
			"--output-dir", outDir,
			"--emit-sbob",
			"--listen-addr", addr,
			"--interval", "200ms",
		})
	}()

	baseURL := "http://" + addr
	var readyBody string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(baseURL + "/readyz")
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				readyBody = strings.TrimSpace(string(raw))
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if readyBody != "ready" {
		t.Fatalf("expected /readyz to become 'ready', got %q", readyBody)
	}

	mResp, err := http.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	mBodyBytes, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mBody := string(mBodyBytes)
	if !strings.Contains(mBody, "mw_merger_reconciles_total ") || !strings.Contains(mBody, "mw_merger_sbob_profiles_emitted 1") {
		t.Fatalf("unexpected /metrics output:\n%s", mBody)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runWithContext returned error on clean cancel: %v", err)
	}
}
