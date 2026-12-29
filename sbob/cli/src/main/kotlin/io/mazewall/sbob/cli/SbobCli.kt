package io.mazewall.sbob.cli

import io.mazewall.sbob.cli.internal.CliArgsParser
import io.mazewall.sbob.cli.internal.CliCommandExecutor
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.PrintWriter
import java.io.UncheckedIOException
import java.time.DateTimeException
import java.util.zip.ZipException
import kotlin.system.exitProcess

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Standalone fail-closed CLI entry point for offline SBoB generation, JAR sealing,
 * Sigstore bundle attachment, integrity verification, and GraalVM precision benchmarking.
 */
public object SbobCli {
    /** Standard CLI main entry point delegating to [execute] and exiting with its status code. */
    @JvmStatic
    public fun main(args: Array<String>) {
        // SUPPRESSION-RATIONALE: [host-boundary] Non-owning writers over process stdout/stderr; closing them would close System.out/System.err.
        @Suppress("MissingUseCall")
        val out = PrintWriter(System.out, true)

        // SUPPRESSION-RATIONALE: [host-boundary] Non-owning writers over process stdout/stderr; closing them would close System.out/System.err.
        @Suppress("MissingUseCall")
        val err = PrintWriter(System.err, true)
        val code = execute(args.toList(), out, err)
        out.flush()
        err.flush()
        if (code != 0) {
            exitProcess(code)
        }
    }

    /** Executes one CLI invocation cleanly in-process and returns process exit status (`0` or `10`..`25`). */
    public fun execute(
        args: List<String>,
        out: PrintWriter,
        err: PrintWriter,
    ): Int {
        return try {
            val parsed = CliArgsParser.parse(args)
            if (parsed.hasFlag("help")) {
                printUsage(out)
                0
            } else {
                CliCommandExecutor.run(parsed, out, err)
            }
        } catch (ex: SbobFailureException) {
            err.println("[${ex.exitCode.name} (${ex.exitCode.code})] ${ex.message.orEmpty()}")
            for (step in ex.witnessChain) {
                err.println("  at $step")
            }
            ex.exitCode.code
        } catch (ex: IllegalArgumentException) {
            err.println("ERROR: ${ex.message.orEmpty()}")
            ExitCode.ERR_INVALID_CONFIGURATION.code
        } catch (ex: DateTimeException) {
            err.println("ERROR: Invalid date/time value: ${ex.message.orEmpty()}")
            ExitCode.ERR_INVALID_CONFIGURATION.code
        } catch (ex: ZipException) {
            err.println("ERROR: Invalid archive: ${ex.message.orEmpty()}")
            ExitCode.ERR_INVALID_INPUT.code
        } catch (ex: IOException) {
            err.println("ERROR: I/O failure: ${ex.message.orEmpty()}")
            ExitCode.ERR_INVALID_INPUT.code
        } catch (ex: UncheckedIOException) {
            err.println("ERROR: I/O failure: ${ex.message.orEmpty()}")
            ExitCode.ERR_INVALID_INPUT.code
        }
    }

    private fun printUsage(out: PrintWriter) {
        out.println(
            """
            Usage: sbob <command> [options] | sbob --help | sbob -h
            Shared generator options (generate, explain, reconcile, seal-jar, seal-classpath-dir, seal-native, benchmark-graalvm, print-jlink):
              [--adapter-jar <jar>] [--app-package <pkg>] [--assert-vendor] [--container-jar-path <path>]
              [--embed-framework-properties true|false] [--entry-class <cls> | --start-class <cls>]
              [--library-capabilities <file>] [--metadata-repo <dir>] [--native-binary-path <path>]
              [--no-builtin-library-summaries] [--observe-report <json>] [--packaging-layout <layout>]
              [--profile <name>] [--profile-name <name>] [--reference-date <YYYY-MM-DD>] [--target-jdk-home <dir>] [--waivers <file>]
            Commands:
              generate           (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>) --output-dir <dir>
              explain            (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>)
                                 [--target <selector>] [--format text|json] [--output <file>] [--sink-sites-out <file>] [--max-witnesses <n>]
              diff               --baseline <path> --candidate <path> [--format text|json|markdown|sarif] [--output <file>] [--fail-on-escalation]
              reconcile          (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls> | --sink-sites <file>)
                                 (--trace <json|yaml> | --profile-doc <json>) [--container <name>] [--format text|json] [--output <file>]
                                 [--sink-sites-out <file>] [--admission-draft-out <file>] [--fail-on-escape] [--min-coverage <pct>] [--min-steady-state-coverage <pct>]
              xray               (--image <tar|tar.gz|oci-dir> | --rootfs-dir <dir> | --jar <path> | --dir <dir>)
                                 [--platform <os/arch>] [--image-tag <repo:tag>] [--format text|markdown|json|html] [--output <file>]
                                 [--json-out <file>] [--markdown-out <file>] [--html-out <file>] [--text-out <file>]
                                 [--entry-class <cls>] [--app-package <pkg>] [--extra-sinks <tsv>]
                                 [--max-witnesses <n>] [--allow-partial] [--target-jdk-home <dir>]
              xray-diff          --baseline <json> (--candidate <json> | --image <tar|tar.gz|oci-dir> | --rootfs-dir <dir> | --jar <path> | --dir <dir>)
                                 [--format text|markdown|json|sarif] [--output <file>] [--write-candidate <file>]
                                 [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--text-out <file>] [--github-summary <file>]
                                 [--entry-class <cls>] [--app-package <pkg>] [--extra-sinks <tsv>] [--policy <yaml>]
                                 [--platform <os/arch>] [--image-tag <repo:tag>] [--max-witnesses <n>] [--target-jdk-home <dir>]
                                 [--fail-on-escalation] [--update-baseline] [--allow-partial]
              xray-compare       [--jar <path>]... [--report <json>]...
                                 [--format text|markdown|json] [--output <file>]
                                 [--json-out <file>] [--markdown-out <file>] [--text-out <file>]
                                 [--extra-sinks <tsv>]... [--target-jdk-home <dir>] [--max-witnesses <n>] [--allow-partial]
              seal-jar           --input-jar <path> --output-jar <path>
              seal-classpath-dir --input-dir <dir> [--output-dir <dir>]
              seal-native        --input-binary <elf> (--sbob-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>)
                                 (--output-binary <elf> | --detached-seal <file>) [--objcopy <path>]
              generate-library   --input-jar <path> --output <yaml> [--module <group:artifact>] [--version <ver>]
                                 [--baseline <yaml>] [--fail-on-escalation] [--target-jdk-home <dir>] [--waivers <file>] [--metadata-repo <dir>]
              seal-library       --input-jar <path> --output-jar <path> [--module <group:artifact>] [--version <ver>] [--target-jdk-home <dir>] [--waivers <file>] [--metadata-repo <dir>]
              attach-signature   --input-jar <path> --sigstore-bundle <file> --output-jar <path>
              verify-digest      (--jar <path> | --extracted-root <dir> [--require-readonly-mount] |
                                 --classpath-dir <dir> [--require-readonly-mount] | --native-binary <elf> [--detached-seal <file>])
              benchmark-graalvm  (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>) [--output-json <file>]
              print-jlink        (--jar <path> | --sbob-jvm <file>) [--jlink-output <dir>]
            """.trimIndent(),
        )
    }
}
