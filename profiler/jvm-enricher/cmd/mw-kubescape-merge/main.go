package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"io.mazewall/jvm-enricher/internal/merge"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "mw-kubescape-merge: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runWithContext(ctx, args)
}

func runWithContext(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mw-kubescape-merge", flag.ContinueOnError)
	deltasDir := fs.String("deltas-dir", "", "directory containing delta-*.v1.json files from mw-jvm-enricher")
	outputDir := fs.String("output-dir", "", "directory where enrichment and SBOB outputs are written")
	profilePath := fs.String("profile", "", "optional Kubescape ContainerProfile (unified profile+network) or ApplicationProfile YAML/JSON")
	nnPath := fs.String("network-neighborhood", "", "optional Kubescape NetworkNeighborhood or ContainerProfile YAML/JSON")
	containerMapPath := fs.String("container-map", "", "optional static JSON map of container_id/pod_uid -> workload metadata")
	k8sResolve := fs.Bool("k8s-resolve", false, "resolve Pod/ReplicaSet/imageDigest via in-cluster Kubernetes HTTPS API")
	nodeName := fs.String("node-name", "", "optional Kubernetes node name for spec.nodeName fieldSelector with --k8s-resolve")
	listenAddr := fs.String("listen-addr", "", "optional HTTP address for /healthz, /readyz, and /metrics (e.g. 0.0.0.0:9091)")
	emitSBOB := fs.Bool("emit-sbob", false, "emit standalone SBOB 0.4.0 RuntimeProfile YAML")
	emitYAML := fs.Bool("emit-yaml", true, "emit jvm-stack-enrichment.v1.yaml alongside JSON")
	pretty := fs.Bool("pretty", true, "pretty-print jvm-stack-enrichment.v1.json")
	maxPartitions := fs.Int("max-partitions", merge.DefaultMaxMergerPartitions, "maximum active workload partitions retained in merger state")
	maxObsPerPartition := fs.Int("max-obs-per-partition", merge.DefaultMaxPartitionObservations, "maximum observations retained per workload partition")
	subject := fs.String("subject", "container", "SBOB subject and sbob/subject-type label (container or host)")
	once := fs.Bool("once", false, "merge once and exit")
	interval := fs.Duration("interval", 30*time.Second, "reconciliation interval when running continuously")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*once && *interval <= 0 {
		return fmt.Errorf("--interval must be positive when running continuously (got %s)", *interval)
	}

	var k8sResolver *merge.K8sHTTPResolver
	if *k8sResolve {
		var err error
		k8sResolver, err = merge.NewInClusterK8sResolverWithNode(strings.TrimSpace(*nodeName))
		if err != nil {
			return fmt.Errorf("init k8s resolver: %w", err)
		}
	}

	cfg := merge.Config{
		DeltasDir:                   *deltasDir,
		OutputDir:                   *outputDir,
		ProfilePath:                 *profilePath,
		NetworkNeighborhoodPath:     *nnPath,
		ContainerMapPath:            *containerMapPath,
		K8sResolver:                 k8sResolver,
		EmitSBOB:                    *emitSBOB,
		Subject:                     *subject,
		MaxPartitions:               *maxPartitions,
		MaxObservationsPerPartition: *maxObsPerPartition,
		SkipYAML:                    !*emitYAML,
		CompactJSON:                 !*pretty,
	}
	runner, err := merge.NewRunner(cfg)
	if err != nil {
		return err
	}

	var reconciles atomic.Uint64
	var reconcileErrors atomic.Uint64
	var processedFiles atomic.Uint64
	var workloadsActive atomic.Uint64
	var sbobProfiles atomic.Uint64

	var healthSrv *merge.HealthServer
	if addr := strings.TrimSpace(*listenAddr); addr != "" {
		var err error
		healthSrv, err = merge.StartHealthServer(addr, func() merge.MergerMetricsSnapshot {
			return merge.MergerMetricsSnapshot{
				ReconcilesTotal:      reconciles.Load(),
				ReconcileErrorsTotal: reconcileErrors.Load(),
				ProcessedDeltaFiles:  processedFiles.Load(),
				WorkloadsActive:      workloadsActive.Load(),
				SBOBProfilesEmitted:  sbobProfiles.Load(),
			}
		})
		if err != nil {
			return err
		}
		defer func() {
			shutCtx, cancelShut := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancelShut()
			_ = healthSrv.Shutdown(shutCtx)
		}()
	}

	recordDoc := func(doc merge.EnrichmentDocument) {
		reconciles.Add(1)
		processedFiles.Store(uint64(len(doc.ProcessedDeltaFiles)))
		workloadsActive.Store(uint64(len(doc.Workloads)))
		sbobProfiles.Store(uint64(doc.SBOBProfilesEmitted))
		if healthSrv != nil {
			healthSrv.SetHealthy(true)
			healthSrv.SetReady(true)
		}
	}

	consecutiveErrs := 0
	doc, err := runner.Reconcile(ctx)
	if err != nil {
		reconcileErrors.Add(1)
		if *once {
			if healthSrv != nil {
				healthSrv.SetHealthy(false)
			}
			return err
		}
		consecutiveErrs = 1
		fmt.Fprintf(os.Stderr, "mw-kubescape-merge initial reconcile error: %v\n", err)
	} else {
		recordDoc(doc)
		if *once {
			return nil
		}
	}

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			doc, err := runner.Reconcile(ctx)
			if err != nil {
				reconcileErrors.Add(1)
				consecutiveErrs++
				if healthSrv != nil && consecutiveErrs >= 3 {
					healthSrv.SetHealthy(false)
				}
				fmt.Fprintf(os.Stderr, "mw-kubescape-merge reconcile error: %v\n", err)
				continue
			}
			consecutiveErrs = 0
			recordDoc(doc)
		case <-ctx.Done():
			return nil
		}
	}
}
