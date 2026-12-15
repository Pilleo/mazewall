package io.mazewall.ci

import java.io.IOException
import java.io.PrintWriter
import java.nio.file.Files
import java.nio.file.Path

internal object SecurityCheck {
    const val FIXTURE_AUTHOR_REGEX_RAW = """Tier E Fixture|tier-e-test@example\.invalid|\bTest User\b"""
    const val BANNED_PATH_REGEX_RAW =
        """^(\.(claude|codex|grok|omo|superpowers|taskplane|taskplane-kb|skillopt-sleep|worktrees|junie|codanna|codegraph|graphify)/|docs/(superpowers|internals/evidence|internals/reviews|internals/backlog/resolved)/|presentation-output/|generated_images/|W/)"""
    const val LEGACY_FIXTURE_CUTOFF = "f860c115354ac6d5d9b5ec3ec939a92ab570254c"
    private const val ZERO_SHA = "0000000000000000000000000000000000000000"

    private val FIXTURE_AUTHOR_RE = Regex(FIXTURE_AUTHOR_REGEX_RAW)
    private val BANNED_PATH_RE = Regex(BANNED_PATH_REGEX_RAW)
    private val ALLOWED_BANNED_EXCEPTION_RE = Regex("""^\.codex/rules/""")

    fun checkFixtureAuthors(
        repoRoot: Path,
        env: Map<String, String>,
    ): List<String> {
        val eventName = env["EVENT_NAME"]?.trim().orEmpty()
        val prBase = env["PR_BASE_SHA"]?.trim().orEmpty()
        val prHead = env["PR_HEAD_SHA"]?.trim().orEmpty()
        val pushBefore = env["PUSH_BEFORE_SHA"]?.trim().orEmpty()
        val githubSha = env["GITHUB_SHA"]?.trim().orEmpty()

        val revArgs = mutableListOf<String>()
        if (eventName == "pull_request") {
            if (prBase.isEmpty() || prHead.isEmpty()) {
                return listOf("EVENT_NAME=pull_request requires both PR_BASE_SHA and PR_HEAD_SHA (fail-closed)")
            }
            revArgs.add("$prBase..$prHead")
        } else if (
            pushBefore.isNotEmpty() &&
            pushBefore != ZERO_SHA &&
            GitProcess.runGit(repoRoot, "cat-file", "-e", "$pushBefore^{commit}").exitCode == 0
        ) {
            if (githubSha.isEmpty()) {
                return listOf("GITHUB_SHA must be non-empty when checking push commit range")
            }
            revArgs.add("$pushBefore..$githubSha")
        } else {
            if (githubSha.isEmpty()) {
                return listOf("GITHUB_SHA must be non-empty when checking fallback commit")
            }
            revArgs.add("-n")
            revArgs.add("1")
            revArgs.add(githubSha)
        }

        if (GitProcess.runGit(repoRoot, "cat-file", "-e", "$LEGACY_FIXTURE_CUTOFF^{commit}").exitCode == 0) {
            revArgs.add("^$LEGACY_FIXTURE_CUTOFF")
        }

        val gitArgs = arrayOf("log", "--format=%H %an <%ae> | %cn <%ce>", *revArgs.toTypedArray())
        val outcome = GitProcess.runGit(repoRoot, *gitArgs)
        if (outcome.exitCode != 0) {
            val stderrText = decodeStrictUtf8(outcome.stderr).getOrElse { "<non-UTF-8 stderr>" }.trim()
            return listOf("git log failed while checking fixture commit authors (exit ${outcome.exitCode}): $stderrText")
        }

        val logText = decodeStrictUtf8(outcome.stdout).getOrElse {
            return listOf("non-UTF-8 git log output while checking fixture commit authors")
        }
        val badCommits = logText
            .lineSequence()
            .filter { it.isNotEmpty() && FIXTURE_AUTHOR_RE.containsMatchIn(it) }
            .toList()
        if (badCommits.isNotEmpty()) {
            return listOf("Fixture author/committer identity found in commits:\n${badCommits.joinToString("\n")}")
        }
        return emptyList()
    }

    fun checkBannedPaths(repoRoot: Path): List<String> {
        val outcome = GitProcess.runGit(repoRoot, "-c", "core.quotePath=false", "ls-files", "-z")
        if (outcome.exitCode != 0) {
            val stderrText = decodeStrictUtf8(outcome.stderr).getOrElse { "<non-UTF-8 stderr>" }.trim()
            return listOf("git ls-files failed (exit ${outcome.exitCode}): $stderrText")
        }
        val trackedPaths = splitNullDelimitedStrictUtf8(outcome.stdout).getOrElse {
            return listOf("non-UTF-8 tracked path in git index")
        }
        val banned = trackedPaths.filter { path ->
            BANNED_PATH_RE.containsMatchIn(path) && !ALLOWED_BANNED_EXCEPTION_RE.containsMatchIn(path)
        }
        if (banned.isNotEmpty()) {
            return listOf("Tracked banned local/agent or retired artifact path(s):\n${banned.joinToString("\n")}")
        }
        return emptyList()
    }

    fun checkPreCommitRegexParity(repoRoot: Path): List<String> {
        val preCommit = repoRoot.resolve("scripts/hooks/pre-commit")
        if (!Files.isRegularFile(preCommit)) {
            return listOf("Missing scripts/hooks/pre-commit")
        }
        val content = try {
            Files.readString(preCommit, Charsets.UTF_8)
        } catch (failure: IOException) {
            return listOf("Unable to read scripts/hooks/pre-commit: ${failure.message ?: "I/O error"}")
        }
        val errors = mutableListOf<String>()
        if (FIXTURE_AUTHOR_REGEX_RAW !in content) {
            errors.add("scripts/hooks/pre-commit fixture-author regex drifted from SecurityCheck")
        }
        if (BANNED_PATH_REGEX_RAW !in content) {
            errors.add("scripts/hooks/pre-commit banned-path regex drifted from SecurityCheck")
        }
        return errors
    }

    fun runAll(
        repoRoot: Path,
        env: Map<String, String>,
        explicitWorkflowFiles: List<Path>,
        out: PrintWriter,
        err: PrintWriter,
    ): Int {
        if (explicitWorkflowFiles.isNotEmpty()) {
            val (count, yamlViolations) = WorkflowValidator.validateWorkflowFiles(
                repoRoot = repoRoot,
                explicitFiles = explicitWorkflowFiles,
                verifyLocalTargetsExist = false,
            )
            if (yamlViolations.isNotEmpty()) {
                yamlViolations.forEach(err::println)
                return 1
            }
            out.println("Validated YAML syntax and pinned action references for $count workflows and actions")
            return 0
        }

        val allViolations = mutableListOf<String>()

        out.println("::group::Reject Fixture Commit Authors")
        val authorViolations = checkFixtureAuthors(repoRoot, env)
        allViolations.addAll(authorViolations)
        out.println(if (authorViolations.isEmpty()) "Fixture commit author check passed." else "Fixture commit author check FAILED.")
        out.println("::endgroup::")

        out.println("::group::Reject Banned Artifact Paths")
        val pathViolations = checkBannedPaths(repoRoot)
        allViolations.addAll(pathViolations)
        out.println(if (pathViolations.isEmpty()) "Banned path check passed." else "Banned path check FAILED.")
        out.println("::endgroup::")

        out.println("::group::Validate Workflows, Composite Actions, Policy & Hook Parity")
        val (count, yamlViolations) = WorkflowValidator.validateWorkflowFiles(repoRoot)
        val policyViolations = WorkflowValidator.validateRepoPolicy(repoRoot)
        val hookViolations = checkPreCommitRegexParity(repoRoot)
        allViolations.addAll(yamlViolations)
        allViolations.addAll(policyViolations)
        allViolations.addAll(hookViolations)
        if (yamlViolations.isEmpty() && policyViolations.isEmpty() && hookViolations.isEmpty()) {
            out.println("Validated YAML syntax and pinned action references for $count workflows and actions (policy + hook parity OK)")
        }
        out.println("::endgroup::")

        if (allViolations.isNotEmpty()) {
            for (violation in allViolations) {
                err.println("ERROR: $violation")
            }
            return 1
        }
        return 0
    }
}
