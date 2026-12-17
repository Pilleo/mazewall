package io.mazewall.ci

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.nio.file.Files
import java.nio.file.Path

class SecurityCheckTest {
    @Test
    fun `fixture author check catches spoofed authors and fails closed on missing ranges`(
        @TempDir tempDir: Path,
    ) {
        val repo = TestGitRepo.create(tempDir.resolve("repo"), mapOf("README.md" to "hi\n"))
        val baseSha = repo.git("rev-parse", "HEAD")

        repo.git("config", "user.name", "Testing User")
        repo.git("config", "user.email", "real@example.com")
        val cleanSha = repo.commitFile("clean.txt", "ok\n", "clean commit")

        assertEquals(
            emptyList<String>(),
            SecurityCheck.checkFixtureAuthors(
                repo.root,
                mapOf("EVENT_NAME" to "pull_request", "PR_BASE_SHA" to baseSha, "PR_HEAD_SHA" to cleanSha, "GITHUB_SHA" to cleanSha),
            ),
        )

        // Missing PR SHAs fail closed instead of inspecting only merge HEAD.
        assertTrue(
            SecurityCheck
                .checkFixtureAuthors(
                repo.root,
                mapOf("EVENT_NAME" to "pull_request", "PR_BASE_SHA" to "", "PR_HEAD_SHA" to "", "GITHUB_SHA" to cleanSha),
            ).isNotEmpty(),
        )

        // Spoofed identity caught across push, PR, and force-push / all-zeros fallback.
        repo.git("config", "user.name", "Test User")
        val badSha = repo.commitFile("bad.txt", "nope\n", "fixture commit")
        assertTrue(
            SecurityCheck
                .checkFixtureAuthors(
                repo.root,
                mapOf("EVENT_NAME" to "pull_request", "PR_BASE_SHA" to baseSha, "PR_HEAD_SHA" to badSha),
            ).isNotEmpty(),
        )
        assertTrue(
            SecurityCheck
                .checkFixtureAuthors(
                repo.root,
                mapOf("EVENT_NAME" to "push", "PUSH_BEFORE_SHA" to cleanSha, "GITHUB_SHA" to badSha),
            ).isNotEmpty(),
        )
        assertTrue(
            SecurityCheck
                .checkFixtureAuthors(
                repo.root,
                mapOf("EVENT_NAME" to "push", "PUSH_BEFORE_SHA" to "0".repeat(40), "GITHUB_SHA" to badSha),
            ).isNotEmpty(),
        )
        assertTrue(
            SecurityCheck
                .checkFixtureAuthors(
                repo.root,
                mapOf("EVENT_NAME" to "workflow_dispatch", "GITHUB_SHA" to ""),
            ).isNotEmpty(),
        )
    }

    @Test
    fun `banned path check rejects tracked agent artifacts while allowing codex rules`(
        @TempDir tempDir: Path,
    ) {
        val repo = TestGitRepo.create(
            tempDir.resolve("repo"),
            mapOf(
                "README.md" to "ok\n",
                ".codex/rules/allow.rules" to "ok\n",
            ),
        )
        assertEquals(emptyList<String>(), SecurityCheck.checkBannedPaths(repo.root))

        repo.commitFile(".superpowers/spacy dump.md", "bad\n", "banned path")
        val violations = SecurityCheck.checkBannedPaths(repo.root)
        assertTrue(violations.isNotEmpty())
        assertTrue(violations.single().contains(".superpowers/spacy dump.md"))

        assertTrue(SecurityCheck.checkBannedPaths(tempDir.resolve("missing")).isNotEmpty())
    }

    @Test
    fun `pre-commit hook regex parity detects drift`(
        @TempDir tempDir: Path,
    ) {
        val repoRoot = Path.of("").toAbsolutePath().normalize().let { cwd ->
            if (Files.isRegularFile(cwd.resolve("scripts/hooks/pre-commit"))) cwd else cwd.parent.parent
        }
        assertEquals(emptyList<String>(), SecurityCheck.checkPreCommitRegexParity(repoRoot))

        val fakeRepo = tempDir.resolve("fake")
        Files.createDirectories(fakeRepo.resolve("scripts/hooks"))
        Files.writeString(fakeRepo.resolve("scripts/hooks/pre-commit"), "echo 'drifted'\n")
        assertEquals(2, SecurityCheck.checkPreCommitRegexParity(fakeRepo).size)
    }

    @Test
    fun `runAll validates explicit workflow files and emits failure groups on synthetic repo`(
        @TempDir tempDir: Path,
    ) {
        val validWf = tempDir.resolve("valid.yml")
        Files.writeString(validWf, "name: ok\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/local\n")
        val okOut = StringWriter()
        val okErr = StringWriter()
        assertEquals(0, SecurityCheck.runAll(tempDir, emptyMap(), listOf(validWf), PrintWriter(okOut, true), PrintWriter(okErr, true)))
        assertTrue("Validated YAML syntax" in okOut.toString())

        val badWf = tempDir.resolve("bad.yml")
        Files.writeString(badWf, "name: bad\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n")
        val badOut = StringWriter()
        val badErr = StringWriter()
        assertEquals(1, SecurityCheck.runAll(tempDir, emptyMap(), listOf(badWf), PrintWriter(badOut, true), PrintWriter(badErr, true)))
        assertTrue("actions/checkout@v6" in badErr.toString())

        // Full repo run against a synthetic repo failing fixture author + missing workflows reports all groups.
        val repo = TestGitRepo.create(tempDir.resolve("repo"), mapOf("README.md" to "hi\n"))
        repo.git("config", "user.name", "Test User")
        val badSha = repo.commitFile(".superpowers/trace.md", "bad\n", "spoofed")
        val fullOut = StringWriter()
        val fullErr = StringWriter()
        val exitCode =
            SecurityCheck.runAll(
                repoRoot = repo.root,
                env = mapOf("EVENT_NAME" to "workflow_dispatch", "GITHUB_SHA" to badSha),
                explicitWorkflowFiles = emptyList(),
                out = PrintWriter(fullOut, true),
                err = PrintWriter(fullErr, true),
            )
        assertEquals(1, exitCode)
        assertTrue("::group::Reject Fixture Commit Authors" in fullOut.toString())
        assertTrue("::group::Reject Banned Artifact Paths" in fullOut.toString())
        assertTrue("::group::Validate Workflows, Composite Actions, Policy & Hook Parity" in fullOut.toString())
        assertTrue("ERROR:" in fullErr.toString())
    }
}
