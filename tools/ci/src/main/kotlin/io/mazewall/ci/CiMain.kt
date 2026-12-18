package io.mazewall.ci

import java.io.IOException
import java.io.PrintWriter
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

internal sealed interface CiCommand {
    data class Route(
        val scope: RoutingScope,
        val repoRoot: Path,
    ) : CiCommand

    data class SecurityCheckCmd(
        val repoRoot: Path,
        val workflowFiles: List<Path>,
    ) : CiCommand

    data class PruneCaches(
        val repo: String?,
        val branch: String,
        val apply: Boolean,
        val minAgeMinutes: Long,
    ) : CiCommand

    data class PerfReport(
        val repo: String?,
        val branch: String,
        val runs: Int,
        val mode: PerfReportMode,
        val failOn: FailOnLevel,
        val skipIfIdleHours: Long?,
    ) : CiCommand

    data object Help : CiCommand
}

internal object CiMain {
    fun run(
        args: Array<String>,
        env: Map<String, String> = System.getenv(),
        defaultRepoRoot: Path = Path.of("").toAbsolutePath().normalize(),
        out: PrintWriter = PrintWriter(System.out, true),
        err: PrintWriter = PrintWriter(System.err, true),
    ): Int {
        val command = parseArgs(args, defaultRepoRoot, err) ?: return 2
        return when (command) {
            CiCommand.Help -> {
                printUsage(out)
                0
            }
            is CiCommand.Route -> executeRoute(command, env, out, err)
            is CiCommand.SecurityCheckCmd -> SecurityCheck.runAll(
                repoRoot = command.repoRoot,
                env = env,
                explicitWorkflowFiles = command.workflowFiles,
                out = out,
                err = err,
            )
            is CiCommand.PruneCaches -> MasterCachePruner.execute(
                repoArg = command.repo,
                branch = command.branch,
                apply = command.apply,
                minAgeMinutes = command.minAgeMinutes,
                env = env,
                out = out,
                err = err,
            )
            is CiCommand.PerfReport -> PerfReporter.execute(
                repoArg = command.repo,
                branch = command.branch,
                runsLimit = command.runs,
                mode = command.mode,
                failOn = command.failOn,
                skipIfIdleHours = command.skipIfIdleHours,
                env = env,
                out = out,
                err = err,
            )
        }
    }

    private fun executeRoute(
        command: CiCommand.Route,
        env: Map<String, String>,
        out: PrintWriter,
        err: PrintWriter,
    ): Int {
        val eventName = env["EVENT_NAME"].orEmpty()
        val prHeadSha = env["PR_HEAD_SHA"].orEmpty()
        val diff = GitDiff.resolvePrMergeDiff(eventName, prHeadSha, command.repoRoot)
        val decision = PathRouter.classify(diff)

        val githubOutput = env["GITHUB_OUTPUT"]?.trim().orEmpty()
        if (githubOutput.isNotEmpty()) {
            val lines = decision.githubOutputPairs(command.scope).joinToString(separator = "\n", postfix = "\n") { (k, v) -> "$k=$v" }
            try {
                Files.writeString(
                    Path.of(githubOutput),
                    lines,
                    Charsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND,
                )
            } catch (failure: IOException) {
                err.println("ERROR: Failed to write GITHUB_OUTPUT ($githubOutput): ${failure.message ?: "I/O error"}")
                return 1
            }
        }
        out.println(decision.summaryLine(command.scope))
        return 0
    }

    internal fun parseArgs(
        args: Array<String>,
        defaultRepoRoot: Path,
        err: PrintWriter,
    ): CiCommand? {
        if (args.isEmpty()) {
            printUsage(err)
            return null
        }
        if (args[0] == "--help" || args[0] == "-h") {
            return CiCommand.Help
        }
        return when (args[0]) {
            "route" -> parseRouteArgs(args, defaultRepoRoot, err)
            "security-check" -> parseSecurityCheckArgs(args, defaultRepoRoot, err)
            "prune-caches" -> parsePruneCachesArgs(args, err)
            "perf-report" -> parsePerfReportArgs(args, err)
            else -> {
                err.println("Unknown subcommand: ${args[0]}")
                printUsage(err)
                null
            }
        }
    }

    private fun parseRouteArgs(
        args: Array<String>,
        defaultRepoRoot: Path,
        err: PrintWriter,
    ): CiCommand? {
        var scope: RoutingScope? = null
        var repoRoot = defaultRepoRoot
        var index = 1
        while (index < args.size) {
            when (val token = args[index]) {
                "--scope" -> {
                    val value = args.getOrNull(++index)
                    if (value == null) {
                        err.println("Missing value for --scope")
                        return null
                    }
                    scope = RoutingScope.fromCliValue(value)
                    if (scope == null) {
                        val expected = RoutingScope.entries.joinToString(", ") { it.cliValue }
                        err.println("Invalid --scope value: $value (expected one of: $expected)")
                        return null
                    }
                }
                "--repo-root" -> {
                    val value = args.getOrNull(++index)
                    if (value == null) {
                        err.println("Missing value for --repo-root")
                        return null
                    }
                    repoRoot = Path.of(value).toAbsolutePath().normalize()
                }
                else -> {
                    err.println("Unknown argument for route: $token")
                    return null
                }
            }
            index++
        }
        if (scope == null) {
            val allowed = RoutingScope.entries.joinToString("|") { it.cliValue }
            err.println("route requires --scope <$allowed>")
            return null
        }
        return CiCommand.Route(scope, repoRoot)
    }

    private fun parseSecurityCheckArgs(
        args: Array<String>,
        defaultRepoRoot: Path,
        err: PrintWriter,
    ): CiCommand? {
        var repoRoot = defaultRepoRoot
        val workflowFiles = mutableListOf<Path>()
        var index = 1
        while (index < args.size) {
            when (val token = args[index]) {
                "--repo-root" -> {
                    val value = args.getOrNull(++index)
                    if (value == null) {
                        err.println("Missing value for --repo-root")
                        return null
                    }
                    repoRoot = Path.of(value).toAbsolutePath().normalize()
                }
                else -> {
                    if (token.startsWith("--")) {
                        err.println("Unknown flag for security-check: $token")
                        return null
                    }
                    workflowFiles.add(Path.of(token))
                }
            }
            index++
        }
        return CiCommand.SecurityCheckCmd(repoRoot, workflowFiles)
    }

    private fun parsePruneCachesArgs(
        args: Array<String>,
        err: PrintWriter,
    ): CiCommand? {
        var repo: String? = null
        var branch = "master"
        var apply = false
        var minAgeMinutes = MasterCachePruner.DEFAULT_MIN_AGE_MINUTES
        var index = 1
        while (index < args.size) {
            when (val token = args[index]) {
                "--repo" -> {
                    repo = args.getOrNull(++index) ?: return failMissingArg("--repo", err)
                }
                "--branch" -> {
                    branch = args.getOrNull(++index) ?: return failMissingArg("--branch", err)
                }
                "--apply" -> apply = true
                "--dry-run" -> apply = false
                "--min-age-minutes" -> {
                    val raw = args.getOrNull(++index) ?: return failMissingArg("--min-age-minutes", err)
                    val parsed = raw.toLongOrNull()
                    if (parsed == null || parsed < 0L) {
                        err.println("Invalid --min-age-minutes: $raw")
                        return null
                    }
                    minAgeMinutes = parsed
                }
                else -> {
                    err.println("Unknown flag for prune-caches: $token")
                    return null
                }
            }
            index++
        }
        return CiCommand.PruneCaches(repo, branch, apply, minAgeMinutes)
    }

    private fun parsePerfReportArgs(
        args: Array<String>,
        err: PrintWriter,
    ): CiCommand? {
        var repo: String? = null
        var branch = "master"
        var runs = PerfReporter.DEFAULT_RUN_LIMIT
        var mode = PerfReportMode.AUTO
        var failOn = FailOnLevel.NONE
        var skipIfIdleHours: Long? = null
        var index = 1
        while (index < args.size) {
            when (val token = args[index]) {
                "--repo" -> {
                    repo = args.getOrNull(++index) ?: return failMissingArg("--repo", err)
                }
                "--branch" -> {
                    branch = args.getOrNull(++index) ?: return failMissingArg("--branch", err)
                }
                "--runs" -> {
                    val raw = args.getOrNull(++index) ?: return failMissingArg("--runs", err)
                    val parsed = raw.toIntOrNull()
                    if (parsed == null || parsed !in 1..PerfReporter.MAX_RUN_LIMIT) {
                        err.println("Invalid --runs: $raw (expected 1..${PerfReporter.MAX_RUN_LIMIT})")
                        return null
                    }
                    runs = parsed
                }
                "--mode" -> {
                    val raw = args.getOrNull(++index) ?: return failMissingArg("--mode", err)
                    mode = PerfReportMode.fromCliValue(raw) ?: run {
                        err.println("Invalid --mode: $raw (expected auto, local, or ci)")
                        return null
                    }
                }
                "--fail-on" -> {
                    val raw = args.getOrNull(++index) ?: return failMissingArg("--fail-on", err)
                    failOn = FailOnLevel.fromCliValue(raw) ?: run {
                        err.println("Invalid --fail-on: $raw (expected none, fail, or warn)")
                        return null
                    }
                }
                "--skip-if-idle-hours" -> {
                    val raw = args.getOrNull(++index) ?: return failMissingArg("--skip-if-idle-hours", err)
                    val parsed = raw.toLongOrNull()
                    if (parsed == null || parsed < 1L) {
                        err.println("Invalid --skip-if-idle-hours: $raw")
                        return null
                    }
                    skipIfIdleHours = parsed
                }
                else -> {
                    err.println("Unknown flag for perf-report: $token")
                    return null
                }
            }
            index++
        }
        return CiCommand.PerfReport(repo, branch, runs, mode, failOn, skipIfIdleHours)
    }

    private fun failMissingArg(
        flag: String,
        err: PrintWriter,
    ): Nothing? {
        err.println("Missing value for $flag")
        return null
    }

    private fun printUsage(writer: PrintWriter) {
        val allowed = RoutingScope.entries.joinToString("|") { it.cliValue }
        writer.println("Usage: mazewall-ci <route --scope $allowed | security-check | prune-caches | perf-report> [--repo-root <dir>]")
    }
}

fun main(args: Array<String>) {
    val exitCode = CiMain.run(args)
    if (exitCode != 0) {
        kotlin.system.exitProcess(exitCode)
    }
}
