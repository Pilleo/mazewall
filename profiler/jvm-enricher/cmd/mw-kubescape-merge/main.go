package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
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
	fs := flag.NewFlagSet("mw-kubescape-merge", flag.ContinueOnError)
	deltasDir := fs.String("deltas-dir", "", "directory containing delta-*.v1.json files from mw-jvm-enricher")
	outputDir := fs.String("output-dir", "", "directory where enrichment and SBOB outputs are written")
	profilePath := fs.String("profile", "", "optional Kubescape ContainerProfile or ApplicationProfile YAML/JSON")
	nnPath := fs.String("network-neighborhood", "", "optional Kubescape NetworkNeighborhood YAML/JSON")
	containerMapPath := fs.String("container-map", "", "optional static JSON map of container_id/pod_uid -> workload metadata")
	k8sResolve := fs.Bool("k8s-resolve", false, "resolve Pod/ReplicaSet/imageDigest via in-cluster Kubernetes HTTPS API")
	emitSBOB := fs.Bool("emit-sbob", false, "emit standalone SBOB 0.4.0 RuntimeProfile YAML")
	subject := fs.String("subject", "container", "SBOB subject and sbob/subject-type label (container or host)")
	once := fs.Bool("once", false, "merge once and exit")
	interval := fs.Duration("interval", 30*time.Second, "reconciliation interval when running continuously")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var k8sResolver *merge.K8sHTTPResolver
	if *k8sResolve {
		var err error
		k8sResolver, err = merge.NewInClusterK8sResolver()
		if err != nil {
			return fmt.Errorf("init k8s resolver: %w", err)
		}
	}

	cfg := merge.Config{
		DeltasDir:               *deltasDir,
		OutputDir:               *outputDir,
		ProfilePath:             *profilePath,
		NetworkNeighborhoodPath: *nnPath,
		ContainerMapPath:        *containerMapPath,
		K8sResolver:             k8sResolver,
		EmitSBOB:                *emitSBOB,
		Subject:                 *subject,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if _, err := merge.RunOnce(ctx, cfg); err != nil {
		return err
	}
	if *once {
		return nil
	}

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if _, err := merge.RunOnce(ctx, cfg); err != nil {
				fmt.Fprintf(os.Stderr, "mw-kubescape-merge reconcile error: %v\n", err)
			}
		case <-ctx.Done():
			return nil
		}
	}
}
