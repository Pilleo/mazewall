package io.mazewall.verification

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.COPY_ATTRIBUTES
import java.time.Duration
import java.util.concurrent.TimeUnit

// Nested Gradle consumer verification invocations need extra headroom under parallel load.
@Tag("build-logic")
@Timeout(value = 10, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SAME_THREAD)
class CiEfficiencyTest {
    @TempDir private lateinit var root: Path

    @Test fun `runner image export refuses missing failed and empty archives`() {
        val core = steps("core-quality")
        val script = script(core.getValue("Save All Podman Images to Cache Folder"))
        val bin = Files.createDirectory(root.resolve("bin"))
        val podman = Files.writeString(
            bin.resolve("podman"),
            """
            #!/bin/sh
            set -eu
            case "${'$'}1 ${'$'}2" in
                'image exists')
                    case "${'$'}3" in mazewall-test-runner|localhost/mazewall-test-runner) test "${'$'}MODE" != missing ;; *) exit 1 ;; esac ;;
                'save -o')
                    test "${'$'}MODE" != failed || exit 23
                    if [ "${'$'}MODE" = empty ]; then : > "${'$'}3"; else printf 'owned runner archive' > "${'$'}3"; fi ;;
                *) exit 64 ;;
            esac
            """.trimIndent() + "\n",
        )
        assertTrue(podman.toFile().setExecutable(true))
        val failures = mutableListOf<String>()
        for (mode in listOf("missing", "failed", "empty", "valid")) {
            val workspace = Files.createDirectory(root.resolve(mode))
            val exports = "export PATH=\"\$1:\$PATH\" GITHUB_WORKSPACE=\"\$2\" MODE=\"\$3\"\n"
            val result = command(
                listOf("bash", "-euo", "pipefail", "-c", exports + script.replace("\${{ github.workspace }}", workspace.toString()), "image-fixture", bin.toString(), workspace.toString(), mode),
                workspace,
            )
            if ((result.exitCode == 0) != (mode == "valid")) failures += "$mode export returned ${result.exitCode}"
            if (mode == "valid") assertTrue(Files.size(workspace.resolve(".cache/podman-image/mazewall-test-runner.tar")) > 0)
        }
        assertTrue(failures.isEmpty(), failures.joinToString("\n"))
        val condition = core
            .getValue("Upload Podman Image Cache")
            .lineSequence()
            .map(String::trim)
            .first { it.startsWith("if: ") }
            .removePrefix("if: ")
        val verified = condition
            .replace("success()", "'success' == 'success'")
            .replace("github.event_name", "'push'")
            .replace("github.ref_name", "'master'")
            .replace("github.event.repository.default_branch", "'master'")
        for (hit in listOf("true", "false", "")) {
            for (outcome in listOf("success", "failure", "cancelled", "skipped", "")) {
                val expression = verified
                    .replace("steps.core_ownership.outcome", "'success'")
                .replace("steps.cache-podman.outputs.cache-hit", "'$hit'")
                .replace("steps.runner_image_export.outcome", "'$outcome'")
                assertFalse("steps." in expression || "github." in expression)
            val saved = command(listOf("bash", "-euc", "[[ $expression ]]"), root).exitCode == 0
            assertEquals(hit != "true" && outcome == "success", saved, "Cache hit='$hit', export='$outcome'")
        }
        }
        val coldImage = verified
            .replace("steps.core_ownership.outcome", "'success'")
            .replace("steps.cache-podman.outputs.cache-hit", "'false'")
            .replace("steps.runner_image_export.outcome", "'success'")
        for ((from, to) in listOf("'push'" to "'pull_request'", "'master' ==" to "'feature' ==", "'success' ==" to "'failure' ==")) {
            val invalid = coldImage.replaceFirst(from, to)
            assertFalse(invalid == coldImage)
            assertFalse(command(listOf("bash", "-euc", "[[ $invalid ]]"), root).exitCode == 0)
        }
    }

    @Test fun `optional adapter cache proof restores its graph without reexecuting build tasks`() {
        val project = Files.createDirectory(root.resolve("adapters"))
        Files.writeString(project.resolve("gradle.properties"), "org.gradle.configuration-cache=true\norg.gradle.workers.max=1\n")
        val modules = listOf("integrations:koog", "integrations:spring:mazewall-spring-boot", "integrations:spring:mazewall-spring-boot-starter")
        Files.writeString(project.resolve("settings.gradle"), "rootProject.name='adapter-cache-fixture'\ninclude " + modules.joinToString(",") { "':$it'" } + "\n")
        modules.forEach { Files.createDirectories(project.resolve(it.replace(':', '/'))) }
        Files.writeString(
            project.resolve("build.gradle"),
            """
            def observed = providers.fileContents(layout.projectDirectory.file('generated.flag')).asText.orElse('absent').get()
            abstract class CountRuns extends DefaultTask {
                @OutputFile abstract RegularFileProperty getCounter()
                @OutputFile abstract RegularFileProperty getGenerated()
                @TaskAction void count() {
                    counter.get().asFile.append('executed\n')
                    generated.get().asFile.text = 'created'
                }
            }
            allprojects {
                tasks.register('build', CountRuns) {
                    counter.set(rootProject.layout.projectDirectory.file(project.path.replace(':', '-') + '.count'))
                    generated.set(rootProject.layout.projectDirectory.file('generated.flag'))
                    outputs.upToDateWhen { false }
                    outputs.cacheIf { false }
                }
            }
            """.trimIndent(),
        )
        copyWrapper(project)
        var proof = ""
        val selected = setOf(
            "Build Optional Adapters With Strict Dependency and Configuration Cache Checks",
            "Prime Optional Adapter Post-Build Configuration Cache",
            "Prove Optional Adapter Configuration Cache Reuse",
        )
        for ((name, step) in steps("optional-integrations")) {
            if (name !in selected) continue
            val result = command(listOf("bash", "-euo", "pipefail", "-c", script(step)), project)
            assertEquals(0, result.exitCode, result.stdout + result.stderr)
            if (name == "Prove Optional Adapter Configuration Cache Reuse") proof = result.stdout
        }
        assertTrue("Configuration cache entry reused" in proof, proof)
        for (module in modules) assertEquals("executed\n", Files.readString(project.resolve("-${module.replace(':', '-')}.count")))
        assertFalse(Files.exists(project.resolve("-.count")), "Unselected root work must not execute")
    }

    @Test fun `Core configuration cache proof preserves dry run failures through tee`() {
        val project = Files.createDirectory(root.resolve("core-proof"))
        copyWrapper(project)
        val proof = script(steps("core-quality").getValue("Prove configuration-cache reuse"))
        Files.createDirectories(project.resolve("build/reports/ci-resources"))
        Files.writeString(
            project.resolve("gradlew"),
            """
            #!/bin/sh
            n=0; [ -f calls ] && n=${'$'}(cat calls); n=${'$'}((n + 1)); echo "${'$'}n" > calls
            [ "${'$'}n" = 2 ] && echo 'Configuration cache entry reused'
            case "${'$'}FAIL_PHASE:${'$'}n" in prime:1|replay:2) echo "failure-${'$'}n" >&2; exit 23;; esac
            """.trimIndent() + "\n",
        )
        assertTrue(project.resolve("gradlew").toFile().setExecutable(true))

        fun run(phase: String): ConsumerCommandResult =
            command(
                listOf(
                    "bash",
                    "-ec",
                    "export FAIL_PHASE=$phase\n" + proof.replace("./gradlew", project.resolve("gradlew").toString()),
                ),
                project,
            )

        for (phase in listOf("prime", "replay")) {
            Files.deleteIfExists(project.resolve("calls"))
            val result = run(phase)
            assertEquals(23, result.exitCode, result.stdout + result.stderr)
            assertTrue("failure-" in result.stdout + result.stderr)
        }
        Files.deleteIfExists(project.resolve("calls"))
        val clean = run("none")
        assertEquals(0, clean.exitCode, clean.stdout + clean.stderr)
        assertEquals("2", Files.readString(project.resolve("calls")).trim())
        assertTrue("Configuration cache entry reused" in clean.stdout)
    }

    @Test fun `Core host graph runs actions once and dry run replay reuses its actual graph`() {
        val project = Files.createDirectory(root.resolve("core-graph"))
        Files.writeString(project.resolve("settings.gradle"), "rootProject.name='core-graph-fixture'\n")
        Files.writeString(project.resolve("gradle.properties"), "org.gradle.workers.max=1\n")
        Files.writeString(
            project.resolve("build.gradle"),
            """
            def observed = providers.fileContents(layout.projectDirectory.file('generated.flag')).asText.orElse('absent').get()
            abstract class CountRuns extends DefaultTask {
              @OutputFile abstract RegularFileProperty getCounter()
              @TaskAction void run() { counter.get().asFile.append('executed\n'); project.file('generated.flag').text = 'observed' }
            }
            ['unitCheck', 'verifyGradleReproducibility'].each { name -> tasks.register(name, CountRuns) { counter.set(layout.projectDirectory.file("${'$'}{name}.count")); outputs.upToDateWhen { false }; outputs.cacheIf { false } } }
            """.trimIndent(),
        )
        copyWrapper(project)
        val core = steps("core-quality")
        val host = script(core.getValue("Run Host-Safe Unit and Reproducibility Gates"))
        val proof = script(core.getValue("Prove configuration-cache reuse"))
        val hostResult = command(
            listOf("bash", "-ec", host.replace("./gradlew", project.resolve("gradlew").toString())),
            project,
        )
        assertEquals(0, hostResult.exitCode, hostResult.stdout + hostResult.stderr)
        val proofResult = command(
            listOf("bash", "-ec", proof.replace("./gradlew", project.resolve("gradlew").toString())),
            project,
        )
        assertEquals(0, proofResult.exitCode, proofResult.stdout + proofResult.stderr)
        for (name in listOf("unitCheck", "verifyGradleReproducibility")) {
            assertEquals("executed\n", Files.readString(project.resolve("$name.count")))
        }
        assertTrue("Configuration cache entry reused" in proofResult.stdout, proofResult.stdout)
    }

    @Test fun `owned child coverage agent cache identity follows bytes rather than Gradle home`() {
        val project = Files.createDirectory(root.resolve("coverage"))
        Files.writeString(project.resolve("settings.gradle"), "rootProject.name='coverage-cache-fixture'\nbuildCache { local { directory = file('owned-cache') } }\n")
        val input = Files
            .readString(Path.of("build.gradle.kts"))
            .substringAfter("val agent = files(configurations.named(\"jacocoAgent\"))")
            .substringAfter("unitTest.configure {")
            .substringBefore("outputs.dir(childExecutionDirectory)")
            .trimIndent()
        Files.writeString(
            project.resolve("build.gradle"),
            """
            @CacheableTask abstract class Capture extends DefaultTask {
                @OutputFile abstract RegularFileProperty getReceipt()
                @TaskAction void capture() { receipt.get().asFile.text = 'qualified' }
            }
            def agent = files(providers.gradleProperty('agentJar').get())
            def unitTest = tasks.register('capture', Capture) { receipt.set(layout.buildDirectory.file('receipt.txt')) }
            unitTest.configure {
                $input
            }
            """.trimIndent(),
        )
        copyWrapper(project)
        val hostAgent = Files.createDirectories(root.resolve("host-gradle-home")).resolve("agent.jar")
        val containerAgent = Files.createDirectories(root.resolve("container-gradle-home")).resolve("agent.jar")
        Files.writeString(hostAgent, "same coverage agent bytes")
        Files.copy(hostAgent, containerAgent)
        val receipt = project.resolve("build/receipt.txt")

        fun capture(agent: Path): ConsumerCommandResult {
            val result =
                command(
                    listOf(
                        project.resolve("gradlew").toString(),
                        "-p",
                        project.toString(),
                        "capture",
                        "-PagentJar=$agent",
                        "--build-cache",
                        "--no-configuration-cache",
                        "--no-daemon",
                        "--max-workers=1",
                        "--console=plain",
                    ),
                    project,
                )
            assertEquals(0, result.exitCode, result.stdout + result.stderr)
            assertEquals("qualified", Files.readString(receipt))
            return result
        }
        capture(hostAgent)
        Files.delete(receipt)
        val moved = capture(containerAgent)
        assertTrue(":capture FROM-CACHE" in moved.stdout, moved.stdout)
        Files.writeString(containerAgent, "different coverage agent bytes")
        Files.delete(receipt)
        assertFalse(":capture FROM-CACHE" in capture(containerAgent).stdout)
    }

    private fun copyWrapper(project: Path) {
        for (name in listOf("gradlew", "gradle/wrapper/gradle-wrapper.jar", "gradle/wrapper/gradle-wrapper.properties")) {
            val target = project.resolve(name)
            Files.createDirectories(target.parent)
            Files.copy(Path.of(name), target, COPY_ATTRIBUTES)
        }
    }

    private fun command(
        arguments: List<String>,
        project: Path,
    ): ConsumerCommandResult = ConsumerFixture.command(arguments, project, Files.createTempDirectory(root, "evidence-"), "command", Duration.ofMinutes(5))

    private fun steps(job: String): Map<String, String> {
        val workflow = Files.readString(Path.of(".github/workflows/ci.yml"))
        val block = Regex("(?ms)^    $job:\\n.*?(?=^    [a-zA-Z0-9_-]+:|\\z)").find(workflow)?.value ?: error("Missing job $job")
        return block.split("\n            - name: ").drop(1).associateBy { it.substringBefore('\n') }
    }

    private fun script(step: String): String {
        val lines = step
            .substringAfter("run: ", "")
            .lineSequence()
            .drop(1)
            .takeWhile { it.isBlank() || it.startsWith("                  ") }
        return if ("run: >-" in step) lines.joinToString(" ") { it.trim() } else lines.joinToString("\n") { it.removePrefix("                  ") }
    }
}
