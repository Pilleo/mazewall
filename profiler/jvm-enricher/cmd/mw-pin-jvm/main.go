package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"io.mazewall/jvm-enricher/internal/allowlist"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "mw-pin-jvm: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("expected subcommand: generate | verify")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "generate":
		return runGenerate(rest, stdout)
	case "verify":
		return runVerify(rest, stdout)
	default:
		return fmt.Errorf("unknown subcommand %q (expected generate | verify)", sub)
	}
}

func runGenerate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("mw-pin-jvm generate", flag.ContinueOnError)
	targetPath := fs.String("path", "", "path to libjvm.so or JAVA_HOME directory")
	pidVal := fs.Uint("pid", 0, "live JVM PID to inspect via /proc/<pid>/map_files")
	label := fs.String("label", "", "pin label (inferred from <JAVA_HOME>/release when omitted for a JDK directory)")
	basePath := fs.String("base", "", "existing allowlist JSON file to extend")
	includeDefault := fs.Bool("include-default", false, "include built-in Temurin 25 allowlist entry")
	outputPath := fs.String("output", "", "output file path (or '-' / empty for stdout)")
	procRoot := fs.String("proc-root", "/proc", "proc filesystem root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	hasPath := strings.TrimSpace(*targetPath) != ""
	hasPID := *pidVal != 0
	if hasPath && hasPID {
		return errors.New("--path and --pid are mutually exclusive")
	}
	if !hasPath && !hasPID && strings.TrimSpace(*basePath) == "" && !*includeDefault {
		return errors.New("specify --path, --pid, --base, or --include-default")
	}

	cfg := allowlist.Config{SchemaVersion: 1}
	var err error
	if *includeDefault {
		cfg, err = allowlist.MergeConfig(cfg, allowlist.DefaultConfig().Entries...)
		if err != nil {
			return err
		}
	}
	if strings.TrimSpace(*basePath) != "" {
		baseAL, loadErr := allowlist.LoadFile(strings.TrimSpace(*basePath))
		if loadErr != nil {
			return loadErr
		}
		cfg, err = allowlist.MergeConfig(cfg, baseAL.Entries()...)
		if err != nil {
			return err
		}
	}

	if hasPath || hasPID {
		entry, inspectErr := inspectTargetEntry(*targetPath, uint32(*pidVal), *label, *procRoot)
		if inspectErr != nil {
			return inspectErr
		}
		cfg, err = allowlist.MergeConfig(cfg, entry)
		if err != nil {
			return err
		}
	}

	outBytes, err := allowlist.MarshalConfig(cfg)
	if err != nil {
		return err
	}
	if *outputPath == "" || *outputPath == "-" {
		_, err = stdout.Write(outBytes)
		return err
	}
	return atomicWriteFile(filepath.Clean(*outputPath), outBytes)
}

func inspectTargetEntry(targetPath string, pid uint32, label string, procRoot string) (allowlist.Entry, error) {
	resolvedLabel := strings.TrimSpace(label)
	var buildID, sha256Hex string
	var err error

	if targetPath != "" {
		_, buildID, sha256Hex, err = allowlist.InspectPath(targetPath)
		if err != nil {
			return allowlist.Entry{}, err
		}
		if resolvedLabel == "" {
			if inferred, ok := allowlist.InferLabelFromJavaHome(targetPath); ok {
				resolvedLabel = inferred
			} else {
				return allowlist.Entry{}, errors.New("--label is required when not inspecting a JAVA_HOME with a release file")
			}
		}
	} else {
		if resolvedLabel == "" {
			return allowlist.Entry{}, errors.New("--label is required with --pid")
		}
		buildID, sha256Hex, err = allowlist.InspectPID(pid, procRoot)
		if err != nil {
			return allowlist.Entry{}, err
		}
	}

	return allowlist.Entry{
		Label:      resolvedLabel,
		JVMBuildID: buildID,
		JVMSHA256:  sha256Hex,
	}, nil
}

func runVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("mw-pin-jvm verify", flag.ContinueOnError)
	allowlistPath := fs.String("allowlist", "", "allowlist JSON file to verify against (defaults to built-in Temurin 25)")
	targetPath := fs.String("path", "", "optional path to libjvm.so or JAVA_HOME directory")
	pidVal := fs.Uint("pid", 0, "optional live JVM PID to verify via /proc/<pid>/map_files")
	procRoot := fs.String("proc-root", "/proc", "proc filesystem root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	hasPath := strings.TrimSpace(*targetPath) != ""
	hasPID := *pidVal != 0
	if hasPath && hasPID {
		return errors.New("--path and --pid are mutually exclusive")
	}

	al, err := allowlist.LoadFile(strings.TrimSpace(*allowlistPath))
	if err != nil {
		return err
	}
	if !hasPath && !hasPID {
		_, err = fmt.Fprintf(stdout, "allowlist valid: %d entries\n", len(al.Entries()))
		return err
	}

	var buildID, sha256Hex string
	if hasPath {
		_, buildID, sha256Hex, err = allowlist.InspectPath(*targetPath)
		if err != nil {
			return err
		}
	} else {
		buildID, sha256Hex, err = allowlist.InspectPID(uint32(*pidVal), *procRoot)
		if err != nil {
			return err
		}
	}

	entry, ok := al.Match(buildID, sha256Hex)
	if !ok {
		return fmt.Errorf("%w: build_id=%s sha256=%s", allowlist.ErrUnpinnedJVM, buildID, sha256Hex)
	}
	_, err = fmt.Fprintf(stdout, "matched label=%s build_id=%s sha256=%s\n", entry.Label, entry.JVMBuildID, entry.JVMSHA256)
	return err
}

func atomicWriteFile(targetPath string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return err
	}
	tmp := targetPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, targetPath)
}
