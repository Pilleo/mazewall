package dev.mazewall.ci

import java.nio.file.Path

internal sealed interface PrDiffResult {
    data class Verified(
        val paths: List<String>,
    ) : PrDiffResult

    data class FailClosed(
        val reason: String,
    ) : PrDiffResult
}

internal object GitDiff {
    fun resolvePrMergeDiff(
        eventName: String,
        prHeadSha: String,
        repoRoot: Path,
    ): PrDiffResult {
        val expectedHead = prHeadSha.trim()
        if (eventName != "pull_request" || expectedHead.isEmpty()) {
            return PrDiffResult.FailClosed("non-PR event (${eventName.ifBlank { "unknown" }})")
        }

        val revRes = GitProcess.runGit(repoRoot, "rev-list", "--parents", "-n", "1", "HEAD")
        if (revRes.exitCode != 0) {
            return PrDiffResult.FailClosed("rev-list failed")
        }

        val revText = decodeStrictUtf8(revRes.stdout).getOrElse {
            return PrDiffResult.FailClosed("non-UTF-8 rev-list output")
        }
        val tokens = revText.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (tokens.size != 3 || tokens[2] != expectedHead) {
            return PrDiffResult.FailClosed("HEAD is not verified PR merge commit")
        }

        val headSha = tokens[0]
        val parent1 = tokens[1]
        val diffRes = GitProcess.runGit(
            repoRoot,
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            parent1,
            headSha,
        )
        if (diffRes.exitCode != 0) {
            return PrDiffResult.FailClosed("git diff failed")
        }

        val changedPaths = splitNullDelimitedStrictUtf8(diffRes.stdout).getOrElse {
            return PrDiffResult.FailClosed("non-UTF-8 changed path")
        }

        for (rawPath in changedPaths) {
            if (isMalformedPath(rawPath)) {
                return PrDiffResult.FailClosed("malformed changed path")
            }
        }
        return PrDiffResult.Verified(changedPaths)
    }

    internal fun isMalformedPath(rawPath: String): Boolean = rawPath.isEmpty() || rawPath.startsWith("/") || ".." in rawPath.split("/")
}
