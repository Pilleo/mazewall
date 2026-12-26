package io.mazewall.sbob.cli

import io.mazewall.sbob.cli.internal.CliArgsParser
import io.mazewall.sbob.cli.internal.CliCommandExecutor
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.PrintWriter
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
                CliCommandExecutor.run(parsed, out)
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
        }
    }

    private fun printUsage(out: PrintWriter) {
        out.println(
            """
            Usage: sbob <command> [options]
            Commands:
              generate           --jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> --entry-class <cls> --output-dir <dir> [--adapter-jar <jar>] [--metadata-repo <dir>] [--observe-report <json>] [--library-capabilities <file>] [--no-builtin-library-summaries]
              explain            --jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> --entry-class <cls> [--adapter-jar <jar>] [--target <selector>] [--format text|json] [--output <file>] [--sink-sites-out <file>] [--max-witnesses <n>] [--waivers <file>] [--metadata-repo <dir>] [--observe-report <json>] [--library-capabilities <file>] [--no-builtin-library-summaries]
              diff               --baseline <path> --candidate <path> [--format text|json|markdown|sarif] [--output <file>] [--fail-on-escalation]
              reconcile          (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> --entry-class <cls> | --sink-sites <file>) (--trace <json|yaml> | --profile-doc <json>) [--container <name>] [--profile-name <name>] [--adapter-jar <jar>] [--format text|json] [--output <file>] [--sink-sites-out <file>] [--admission-draft-out <file>] [--fail-on-escape] [--min-coverage <pct>] [--min-steady-state-coverage <pct>]
              xray               (--image <tar|tar.gz|oci-dir> | --rootfs-dir <dir> | --jar <path> | --dir <dir>) [--platform <os/arch>] [--image-tag <repo:tag>] [--format text|markdown|json|html] [--output <file>] [--max-witnesses <n>] [--allow-partial] [--target-jdk-home <dir>]
              xray-diff          --baseline <json> (--candidate <json> | --image <tar|tar.gz|oci-dir> | --rootfs-dir <dir> | --jar <path> | --dir <dir>) [--format text|markdown|json|sarif] [--output <file>] [--write-candidate <file>] [--platform <os/arch>] [--image-tag <repo:tag>] [--max-witnesses <n>] [--target-jdk-home <dir>] [--fail-on-escalation] [--allow-partial]
              seal-jar           --input-jar <path> --output-jar <path> [--adapter-jar <jar>] [--container-jar-path <path>] [--assert-vendor] [--metadata-repo <dir>] [--observe-report <json>] [--library-capabilities <file>] [--no-builtin-library-summaries]
              seal-classpath-dir --input-dir <dir> [--output-dir <dir>] [--entry-class <cls>] [--adapter-jar <jar>] [--metadata-repo <dir>] [--observe-report <json>] [--library-capabilities <file>] [--no-builtin-library-summaries]
              seal-native        --input-binary <elf> (--sbob-dir <dir> | --classes-dir <dir> --entry-class <cls>) (--output-binary <elf> | --detached-seal <file>) [--adapter-jar <jar>] [--objcopy <path>]
              generate-library   --input-jar <path> --output <yaml> [--module <group:artifact>] [--version <ver>] [--baseline <yaml>] [--fail-on-escalation] [--target-jdk-home <dir>] [--waivers <file>] [--metadata-repo <dir>]
              seal-library       --input-jar <path> --output-jar <path> [--module <group:artifact>] [--version <ver>] [--target-jdk-home <dir>] [--waivers <file>] [--metadata-repo <dir>]
              attach-signature   --input-jar <path> --sigstore-bundle <file> --output-jar <path>
              verify-digest      --jar <path> | --extracted-root <dir> | --classpath-dir <dir> [--require-readonly-mount] | --native-binary <elf> [--detached-seal <file>]
              benchmark-graalvm  --jar <path> | --classes-dir <dir> --entry-class <cls> [--adapter-jar <jar>] [--output-json <file>]
              print-jlink        --jar <path> | --sbob-jvm <file> [--adapter-jar <jar>] [--jlink-output <dir>]
            """.trimIndent(),
        )
    }
}
