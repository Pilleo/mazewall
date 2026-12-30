package io.mazewall.ci

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.nio.file.Files
import java.nio.file.Path

class CiMainTest {
    private fun runCli(
        args: Array<String>,
        env: Map<String, String> = emptyMap(),
        defaultRepoRoot: Path = Path.of("").toAbsolutePath().normalize(),
    ): Triple<Int, String, String> {
        val out = StringWriter()
        val err = StringWriter()
        val code = CiMain.run(args, env, defaultRepoRoot, PrintWriter(out, true), PrintWriter(err, true))
        return Triple(code, out.toString(), err.toString())
    }

    @Test
    fun `cli usage and argument validation exit codes match contract`() {
        val (helpCode, helpOut, _) = runCli(arrayOf("--help"))
        assertEquals(0, helpCode)
        assertTrue("Usage:" in helpOut)
        for (scope in RoutingScope.entries) {
            assertTrue(scope.cliValue in helpOut, "Missing ${scope.cliValue} from --help: $helpOut")
        }

        assertEquals(2, runCli(emptyArray()).first)
        assertEquals(2, runCli(arrayOf("unknown")).first)
        val (missingScopeCode, _, missingScopeErr) = runCli(arrayOf("route"))
        assertEquals(2, missingScopeCode)
        val (bogusScopeCode, _, bogusScopeErr) = runCli(arrayOf("route", "--scope", "bogus"))
        assertEquals(2, bogusScopeCode)
        for (scope in RoutingScope.entries) {
            assertTrue(scope.cliValue in missingScopeErr, "Missing ${scope.cliValue} from missing --scope error")
            assertTrue(scope.cliValue in bogusScopeErr, "Missing ${scope.cliValue} from invalid --scope error")
        }
        assertEquals(2, runCli(arrayOf("route", "--scope")).first)
        assertEquals(2, runCli(arrayOf("security-check", "--bogus")).first)
        assertEquals(2, runCli(arrayOf("prune-caches", "--min-age-minutes", "-1")).first)
        assertEquals(2, runCli(arrayOf("prune-caches", "--bogus")).first)
        assertEquals(2, runCli(arrayOf("perf-report", "--runs", "0")).first)
        assertEquals(2, runCli(arrayOf("perf-report", "--mode", "bogus")).first)
        assertEquals(2, runCli(arrayOf("perf-report", "--fail-on", "bogus")).first)
        assertEquals(2, runCli(arrayOf("perf-report", "--skip-if-idle-hours", "0")).first)
        assertEquals(2, runCli(arrayOf("perf-report", "--bogus")).first)
    }

    @Test
    fun `route appends github outputs and security-check validates repo and explicit files`(
        @TempDir tempDir: Path,
    ) {
        val repo = TestGitRepo.create(tempDir.resolve("repo"), mapOf("docs/a.md" to "hello\n"))
        val prHead = repo.commitOnBranch("pr") { Files.writeString(it.resolve("docs/a.md"), "edit\n") }
        repo.mergeNoFf("pr")

        val ghOut = tempDir.resolve("gh_output.txt")
        val env = mapOf(
            "EVENT_NAME" to "pull_request",
            "PR_HEAD_SHA" to prHead,
            "GITHUB_OUTPUT" to ghOut.toString(),
        )
        val (natCode, _, _) = runCli(arrayOf("route", "--scope", "native-go", "--repo-root", repo.root.toString()), env)
        assertEquals(0, natCode)

        val (confCode, _, _) = runCli(arrayOf("route", "--scope", "confined", "--repo-root", repo.root.toString()), env)
        assertEquals(0, confCode)

        val (baseCode, baseOut, _) = runCli(arrayOf("route", "--scope", "baseline-kernel", "--repo-root", repo.root.toString()), env)
        assertEquals(0, baseCode)
        assertTrue("verify_baseline=false" in baseOut)

        val (integCode, integOut, _) = runCli(arrayOf("route", "--scope", "integrations", "--repo-root", repo.root.toString()), env)
        assertEquals(0, integCode)
        assertTrue("build_logic=false" in integOut)

        val (allCode, allOut, _) = runCli(arrayOf("route", "--scope", "all", "--repo-root", repo.root.toString()), env)
        assertEquals(0, allCode)
        assertTrue("CI plan" in allOut)

        assertEquals(
            "native=false\ngo=false\njvm_enricher=false\nig_enricher=false\nrun=false\nrun=false\ntasks=\nverify_baseline=false\n" +
                "build_logic=false\nspring_demos=false\ndemos=false\nconsumers=false\ntier_e=false\nany=false\n" +
                "native_run=false\ngo_run=false\njvm_enricher_run=false\nig_enricher_run=false\nconfined_run=false\n" +
                "baseline_run=false\nbaseline_tasks=\nbaseline_verify=false\n" +
                "integrations_build_logic=false\nintegrations_spring_demos=false\nintegrations_demos=false\nintegrations_consumers=false\nintegrations_tier_e=false\nintegrations_any=false\n",
            Files.readString(ghOut),
        )

        // Unwritable GITHUB_OUTPUT (a directory) returns exit 1.
        val dirOut = Files.createDirectory(tempDir.resolve("dir_out"))
        assertEquals(
            1,
            runCli(
                arrayOf("route", "--scope", "confined", "--repo-root", repo.root.toString()),
                env + ("GITHUB_OUTPUT" to dirOut.toString()),
            ).first,
        )

        // Explicit valid & invalid YAML via security-check CLI.
        val validYaml = tempDir.resolve("valid.yml")
        Files.writeString(
            validYaml,
            "name: ok\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/local\n",
        )
        assertEquals(0, runCli(arrayOf("security-check", validYaml.toString())).first)

        val badYaml = tempDir.resolve("bad.yml")
        Files.writeString(
            badYaml,
            "name: bad\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n",
        )
        assertEquals(1, runCli(arrayOf("security-check", badYaml.toString())).first)

        val errWriter = PrintWriter(StringWriter(), true)
        val pruneCmd =
            CiMain.parseArgs(
                arrayOf("prune-caches", "--repo", "o/r", "--branch", "main", "--apply"),
                repo.root,
                errWriter,
            ) as CiCommand.PruneCaches
        assertEquals("o/r", pruneCmd.repo)
        assertEquals("main", pruneCmd.branch)
        assertTrue(pruneCmd.apply)
        assertEquals(null, pruneCmd.minAgeMinutes)

        val explicitAgeCmd =
            CiMain.parseArgs(
                arrayOf("prune-caches", "--min-age-minutes", "5"),
                repo.root,
                errWriter,
            ) as CiCommand.PruneCaches
        assertEquals(5L, explicitAgeCmd.minAgeMinutes)

        val perfCmd =
            CiMain.parseArgs(
                arrayOf("perf-report", "--repo", "o/r", "--runs", "12", "--mode", "local", "--fail-on", "warn", "--skip-if-idle-hours", "6"),
                repo.root,
                errWriter,
            ) as CiCommand.PerfReport
        assertEquals("o/r", perfCmd.repo)
        assertEquals(12, perfCmd.runs)
        assertEquals(PerfReportMode.LOCAL, perfCmd.mode)
        assertEquals(FailOnLevel.WARN, perfCmd.failOn)
        assertEquals(6L, perfCmd.skipIfIdleHours)
    }
}

internal class TestGitRepo private constructor(
    val root: Path,
) {
    fun git(vararg args: String): String {
        val process = ProcessBuilder("git", "-C", root.toString(), *args).start()
        val stdout = process.inputStream.readBytes().decodeToString()
        val stderr = process.errorStream.readBytes().decodeToString()
        val code = process.waitFor()
        check(code == 0) { "git ${args.joinToString(" ")} failed ($code): $stderr" }
        return stdout.trim()
    }

    fun commitFile(
        relPath: String,
        content: String,
        message: String,
    ): String {
        val target = root.resolve(relPath)
        Files.createDirectories(target.parent)
        Files.writeString(target, content)
        git("add", "-A")
        git("commit", "-m", message)
        return git("rev-parse", "HEAD")
    }

    fun commitOnBranch(
        branch: String,
        setup: (Path) -> Unit,
    ): String {
        git("checkout", "-b", branch)
        setup(root)
        git("add", "-A")
        git("commit", "-m", "branch change")
        val sha = git("rev-parse", "HEAD")
        git("checkout", "master")
        return sha
    }

    fun commitEmptyOnBranch(branch: String): String {
        git("checkout", "-b", branch)
        git("commit", "--allow-empty", "-m", "empty")
        val sha = git("rev-parse", "HEAD")
        git("checkout", "master")
        return sha
    }

    fun mergeNoFf(branch: String) {
        git("merge", "--no-ff", branch, "-m", "Merge $branch")
    }

    companion object {
        fun create(
            root: Path,
            baseFiles: Map<String, String>,
        ): TestGitRepo {
            Files.createDirectories(root)
            val repo = TestGitRepo(root)
            repo.git("init", "-b", "master")
            repo.git("config", "user.name", "Initial Author")
            repo.git("config", "user.email", "init@example.invalid")
            for ((rel, body) in baseFiles) {
                val target = root.resolve(rel)
                Files.createDirectories(target.parent)
                Files.writeString(target, body)
            }
            repo.git("add", ".")
            repo.git("commit", "-m", "base")
            return repo
        }
    }
}
