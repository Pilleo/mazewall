package dev.mazewall.testing.containers

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

class ContainerizedTestRunnerOwnershipTest {
    @Test
    fun `cache home query prints only the computed path without launching a container`() {
        val run = launch("podman", "--print-cache-home")

        assertEquals(0, run.exit, run.output)
        assertTrue(run.output.trim().matches(Regex("${Regex.escape(run.cacheRoot.toString())}/[0-9a-f]{12}/[0-9a-f]{12}")), run.output)
        assertFalse(run.commands.any { it.contains(" run ") }, run.commands.toString())
        assertFalse(Files.exists(run.cacheRoot), "Query must not create the cache home")
    }

    @Test
    fun `cache home query rejects Gradle arguments`() {
        for (arguments in listOf(
            arrayOf("--print-cache-home", ":platform:integrationTest"),
            arrayOf(":platform:integrationTest", "--print-cache-home"),
            arrayOf("--print-cache-home", "--print-cache-home"),
        )) {
            val run = launch("docker", *arguments)
            assertFalse(run.exit == 0, run.output)
            assertTrue("--print-cache-home" in run.output, run.output)
            assertTrue(run.commands.none { it.contains(" run ") }, run.commands.toString())
            assertFalse(Files.exists(run.cacheRoot), "Rejected query must not create cache state")
        }
    }

    @Test
    fun `cache home query rejects a relative cache base without mutation`() {
        val run = launch("podman", true, "--print-cache-home")

        assertFalse(run.exit == 0, run.output)
        assertTrue("XDG_CACHE_HOME" in run.output, run.output)
        assertTrue(run.commands.none { it.contains(" run ") }, run.commands.toString())
        assertFalse(Files.exists(run.cacheRoot), "Rejected relative base must not create cache state")
    }

    @Test
    fun `Docker launcher runs as caller and never mounts host Gradle home`() {
        val run = launch("docker")
        assertEquals(0, run.exit, run.output)
        assertTrue(run.commands.any { it.contains("--user ${run.uid}:${run.gid}") }, run.commands.toString())
        assertTrue(run.commands.any { it.contains("--userns host") }, run.commands.toString())
        assertFalse(run.commands.any { it.contains("${System.getProperty("user.home")}/.gradle") }, run.commands.toString())
        assertTrue(run.commands.any { it.contains("GRADLE_USER_HOME=/container-gradle-home") }, run.commands.toString())
        assertTrue(run.commands.any { it.contains("./gradlew :profiler:test --no-daemon --stacktrace") }, run.commands.toString())
    }

    @Test
    fun `Podman launcher maps caller identity with keep-id`() {
        val run = launch("podman")
        assertEquals(0, run.exit, run.output)
        assertTrue(run.commands.any { it.contains("--userns keep-id") }, run.commands.toString())
        assertTrue(run.commands.any { it.contains("--user ${run.uid}:${run.gid}") }, run.commands.toString())
    }

    @Test
    fun `Docker launcher fails post-run when foreign output appears and preserves primary failure exit`() {
        val runOnSuccess = launchWithPostRunForeignOutput("docker", containerExit = 0)
        assertEquals(1, runOnSuccess.exit, runOnSuccess.output)
        assertTrue("Post-run ownership verification failed: non-caller-owned generated build output" in runOnSuccess.output, runOnSuccess.output)

        val runOnFailure = launchWithPostRunForeignOutput("docker", containerExit = 23)
        assertEquals(23, runOnFailure.exit, runOnFailure.output)
        assertTrue("Post-run ownership verification failed: non-caller-owned generated build output" in runOnFailure.output, runOnFailure.output)
    }

    private data class LaunchResult(
        val exit: Int,
        val output: String,
        val commands: List<String>,
        val uid: String,
        val gid: String,
        val cacheRoot: Path,
    )

    private fun launch(
        engine: String,
        vararg arguments: String,
    ): LaunchResult = launch(engine, false, *arguments)

    private fun launch(
        engine: String,
        relativeCacheHome: Boolean,
        vararg arguments: String,
    ): LaunchResult = launchInternal(engine, relativeCacheHome, postRunContaminate = false, containerExit = 0, *arguments)

    private fun launchWithPostRunForeignOutput(
        engine: String,
        containerExit: Int,
    ): LaunchResult = launchInternal(engine, relativeCacheHome = false, postRunContaminate = true, containerExit = containerExit, ":profiler:test")

    private fun launchInternal(
        engine: String,
        relativeCacheHome: Boolean,
        postRunContaminate: Boolean,
        containerExit: Int,
        vararg arguments: String,
    ): LaunchResult {
        val root = generateSequence(Path.of("").toAbsolutePath()) { it.parent }
            .first { Files.exists(it.resolve("scripts/run_containerized_tests.sh")) }
        val scratch = Files.createTempDirectory("mazewall-launcher-test-")
        try {
            val project = scratch.resolve("project")
            Files.createDirectories(project.resolve("scripts"))
            Files.createDirectories(project.resolve("gradle/wrapper"))
            Files.createDirectories(project.resolve("infra/dev"))
            Files.createDirectories(project.resolve("enforcer/build"))
            Files.copy(root.resolve("scripts/run_containerized_tests.sh"), project.resolve("scripts/run_containerized_tests.sh"))
            Files.copy(root.resolve("scripts/confined_build_lane.sh"), project.resolve("scripts/confined_build_lane.sh"))
            Files.copy(root.resolve("gradle/wrapper/gradle-wrapper.properties"), project.resolve("gradle/wrapper/gradle-wrapper.properties"))
            Files.copy(root.resolve("infra/dev/Containerfile"), project.resolve("infra/dev/Containerfile"))
            val marker = project.resolve("enforcer/build/contaminated.marker")
            val enforcerBuild = project.resolve("enforcer/build")
            if (postRunContaminate) {
                val findStub = scratch.resolve("find")
                Files.writeString(
                    findStub,
                    """#!/bin/bash
if [ "${'$'}1" = "$enforcerBuild" ] && [ -f "$marker" ]; then
  printf '%s\n' "$enforcerBuild/root-owned-file"
  exit 0
fi
exec /usr/bin/find "${'$'}@"
""",
                )
                findStub.toFile().setExecutable(true)
            }
            val fake = scratch.resolve(engine)
            Files.writeString(
                fake,
                """#!/bin/bash
printf '%s\n' "${'$'}*" >> "${'$'}MAZEWALL_FAKE_LOG"
case "${'$'}*" in
  'context inspect '* ) printf '%s\n' 'unix:///var/run/docker.sock' ;;
  *'--format'* ) printf '%s\n' false ;;
  *'image inspect'* | *'image exists'* ) exit 0 ;;
  *'run '* )
    for arg in "${'$'}@"; do
      case "${'$'}arg" in
        *':/mazewall-ownership-probe'*)
          host="${'$'}{arg%%:*}"
          printf owned > "${'$'}host/owned"
          ;;
      esac
    done
    case " ${'$'}* " in
      *' ./gradlew '* )
        if [ -n "${'$'}{MAZEWALL_CONTAMINATE_MARKER:-}" ]; then
          printf 'root\n' > "${'$'}MAZEWALL_CONTAMINATE_MARKER"
          exit "${'$'}{MAZEWALL_CONTAINER_EXIT:-0}"
        fi
        ;;
    esac
    ;;
esac
""",
            )
            fake.toFile().setExecutable(true)
            val log = scratch.resolve("commands.log")
            val env = ProcessBuilder("bash", "scripts/run_containerized_tests.sh", *(arguments.ifEmpty { arrayOf(":profiler:test") }))
                .directory(project.toFile())
                .redirectErrorStream(true)
                .apply {
                    environment()["PATH"] = "$scratch:${System.getenv("PATH")}"
                    environment()["MAZEWALL_CONTAINER_ENGINE"] = engine
                    environment()["XDG_CACHE_HOME"] = if (relativeCacheHome) "relative-cache" else scratch.resolve("container-cache").toString()
                    environment()["MAZEWALL_FAKE_LOG"] = log.toString()
                    if (postRunContaminate) {
                        environment()["MAZEWALL_CONTAMINATE_MARKER"] = marker.toString()
                        environment()["MAZEWALL_CONTAINER_EXIT"] = containerExit.toString()
                    }
                    environment().remove("MAZEWALL_DOCKER_HOST")
                    environment().remove("DOCKER_CONTEXT")
                    environment().remove("DOCKER_HOST")
                    environment().remove("CONTAINER_CONNECTION")
                    environment().remove("CONTAINER_HOST")
                }.start()
            assertTrue(env.waitFor(15, TimeUnit.SECONDS), "runner must be bounded")

            fun id(flag: String) =
                ProcessBuilder("id", flag)
                .start()
                .inputStream
                .bufferedReader()
                .readText()
                .trim()
            return LaunchResult(
                env.exitValue(),
                env.inputStream.bufferedReader().readText(),
                if (Files.exists(log)) Files.readAllLines(log) else emptyList(),
                id("-u"),
                id("-g"),
                scratch.resolve("container-cache/mazewall/container-gradle/$engine").resolve(id("-u")),
            )
        } finally {
            scratch.toFile().deleteRecursively()
        }
    }
}
