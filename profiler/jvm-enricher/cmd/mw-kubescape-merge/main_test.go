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

func TestMergerCLIContinuousModeRecoversFromTransientInitialError(t *testing.T) {
	base := t.TempDir()
	deltasDir := filepath.Join(base, "not-created-yet")
	outDir := t.TempDir()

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
			"--interval", "100ms",
		})
	}()

	baseURL := "http://" + addr
	// Wait until HTTP server is up and initial reconcile error has been recorded (/healthz=200, /readyz=503).
	deadline := time.Now().Add(3 * time.Second)
	sawInitialErr := false
	for time.Now().Before(deadline) {
		mResp, err := http.Get(baseURL + "/metrics")
		if err == nil {
			raw, _ := io.ReadAll(mResp.Body)
			_ = mResp.Body.Close()
			if strings.Contains(string(raw), "mw_merger_reconcile_errors_total 1") {
				sawInitialErr = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawInitialErr {
		t.Fatal("expected initial reconcile error recorded in continuous mode without exiting")
	}

	hzResp, err := http.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_ = hzResp.Body.Close()
	if hzResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz=200 on single transient initial failure, got %d", hzResp.StatusCode)
	}

	rzResp, err := http.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz failed: %v", err)
	}
	_ = rzResp.Body.Close()
	if rzResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz=503 before recovery, got %d", rzResp.StatusCode)
	}

	// Provision deltas directory and delta file -> continuous ticker recovers cleanly.
	if err := os.MkdirAll(deltasDir, 0755); err != nil {
		t.Fatal(err)
	}
	writeSampleDeltaFile(t, deltasDir, "delta-node-test-000001-77.v1.json")

	recovered := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rResp, err := http.Get(baseURL + "/readyz")
		if err == nil {
			_ = rResp.Body.Close()
			if rResp.StatusCode == http.StatusOK {
				recovered = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !recovered {
		t.Fatal("expected continuous merger to recover and turn /readyz=200")
	}

	mResp2, err := http.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics after recovery failed: %v", err)
	}
	raw2, _ := io.ReadAll(mResp2.Body)
	_ = mResp2.Body.Close()
	body2 := string(raw2)
	if strings.Contains(body2, "mw_merger_reconciles_total 0\n") || !strings.Contains(body2, "mw_merger_sbob_profiles_emitted 1") {
		t.Fatalf("expected successful reconciles and emitted SBOB after recovery, got:\n%s", body2)
	}
	if !strings.Contains(body2, "mw_merger_reconcile_errors_total 1") {
		t.Fatalf("expected historical initial error metric preserved, got:\n%s", body2)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runWithContext returned error on clean cancel: %v", err)
	}
}
