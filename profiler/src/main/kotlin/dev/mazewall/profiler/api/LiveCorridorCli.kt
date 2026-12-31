@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MazewallExperimental
import kotlinx.serialization.SerializationException
import java.io.IOException
import java.io.PrintStream
import kotlin.system.exitProcess

/**
 * Zero-eBPF CLI entrypoint for the live-corridor workflow:
 * `artifacts-lock`, `corridor-seed`, `corridor-plan`, `corridor-seal`, and `version`.
 */
@MazewallExperimental
public object LiveCorridorCli {
    private const val EXIT_INVALID_ARGUMENT = 2
    private const val EXIT_IO_ERROR = 3
    private const val EXIT_SERIALIZATION_ERROR = 4
    private const val EXIT_ILLEGAL_STATE = 5
    private const val VERSION_STRING = "live-corridor-cli-1"

    internal const val USAGE: String =
        "usage: artifacts-lock --entry <owner#name(desc)ret> [--read-root <dir>] [--write-root <dir>] [--live-dir <dir>] " +
            "[--module-jar <role=abs-path>]... --class-jar <role=abs-path>... --out <pinned-artifacts.json>" +
            " | corridor-seed --agent <abs-libmazewall_stack_slot.so> [--artifacts <pinned-artifacts.json>] " +
            "[--classpath <abs-entry>]... [--working-dir <abs-dir>] [--timeout-seconds <1..3600>] " +
            "--out <abs-profile.json> -- <abs-executable> [args...]" +
            " | corridor-plan --profile <doc.json> " +
            "(--artifacts <pinned-artifacts.json> | --entry <owner#name(desc)ret> --pin-jar <[label=]jar>... [--read-root <dir>] [--write-root <dir>]) " +
            "[--no-canonical-path] --out <plan.json>" +
            " | corridor-plan --verify <plan.json> " +
            "(--artifacts <pinned-artifacts.json> [--sha256 <hex> | --sha256-file <abs>] " +
            "| (--sha256 <hex> | --sha256-file <abs>) --pin-jar <[label=]jar>...) " +
            "[--no-canonical-path] [--review-file <abs>] [--verify-review]" +
            " | corridor-seal --artifacts <pinned-artifacts.json> --plan <plan.json> --approve-review <hex-prefix-min-12> " +
            "--target-main <Main> --target-agent <abs-so> --probe-agent <abs-so> [--out-dir <abs>] [--source <label>] " +
            "[--target-arg <arg>]... [--witness <cls=role>]... [--java <abs>] [--review-file <abs>] " +
            "[--sha256-file <abs>] [--dry-run]" +
            " | version"

    @JvmStatic
    public fun main(args: Array<String>) {
        exitProcess(run(args))
    }

    internal fun run(
        args: Array<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int =
        try {
            when (args.firstOrNull()) {
                "artifacts-lock" -> ArtifactsLockCommand.execute(args.drop(1), stdout)
                "corridor-seed" -> CorridorSeedCommand.execute(args.drop(1), stdout, stderr)
                "corridor-plan" -> CorridorPlanCommand.execute(args.drop(1), stdout, stderr)
                "corridor-seal" -> CorridorSealCommand.execute(args.drop(1), stdout, stderr)
                "version" -> {
                    if (args.size != 1) {
                        stderr.println(USAGE)
                        EXIT_INVALID_ARGUMENT
                    } else {
                        stdout.println(VERSION_STRING)
                        0
                    }
                }
                else -> {
                    stderr.println(USAGE)
                    EXIT_INVALID_ARGUMENT
                }
            }
        } catch (failure: SerializationException) {
            stderr.println(conciseMessage(failure))
            EXIT_SERIALIZATION_ERROR
        } catch (failure: IllegalArgumentException) {
            stderr.println(conciseMessage(failure))
            EXIT_INVALID_ARGUMENT
        } catch (failure: IOException) {
            stderr.println(conciseMessage(failure))
            EXIT_IO_ERROR
        } catch (failure: IllegalStateException) {
            stderr.println(conciseMessage(failure))
            EXIT_ILLEGAL_STATE
        }

    private fun conciseMessage(failure: Throwable): String = failure.message?.takeIf { it.isNotBlank() } ?: failure.javaClass.simpleName
}
