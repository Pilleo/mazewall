package dev.mazewall.sbob.cli

import dev.mazewall.sbob.cli.internal.CliArgsParser
import dev.mazewall.sbob.cli.internal.CliCommandExecutor
import dev.mazewall.sbob.cli.internal.CliHelpRenderer
import dev.mazewall.sbob.cli.internal.SbobCliVersion
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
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
            when {
                parsed.subcommand == "version" -> {
                    out.println("sbob ${SbobCliVersion.version}")
                    0
                }
                parsed.subcommand == "help" -> {
                    out.println(CliHelpRenderer.renderTopLevel())
                    0
                }
                parsed.hasFlag("help") -> {
                    out.println(CliHelpRenderer.renderSubcommand(parsed.subcommand))
                    0
                }
                else -> CliCommandExecutor.run(parsed, out, err)
            }
        } catch (ex: SbobFailureException) {
            val prefix = "[${ex.exitCode.name} (${ex.exitCode.code})] "
            val rawMessage = ex.message.orEmpty()
            err.println(if (rawMessage.startsWith(prefix)) rawMessage else "$prefix$rawMessage")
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
}
