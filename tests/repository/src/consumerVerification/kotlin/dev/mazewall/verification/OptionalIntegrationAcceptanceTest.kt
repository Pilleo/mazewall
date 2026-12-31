package dev.mazewall.verification

import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.concurrent.TimeUnit
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

internal fun withOptionalPublicationChecksums(
    metadata: String,
    repository: Path,
    version: String,
    modules: List<String> = listOf("platform", "enforcer", "mazewall-spring-boot", "mazewall-spring-boot-starter"),
): String {
    require(Regex("0\\.1\\.0-integration\\.[a-f0-9]{12}").matches(version)) { "Exact producer revision coordinate required" }
    check("version=\"$version\"" !in metadata && metadata.split("</components>").size == 2) { "New coordinate and intact verification metadata required" }
    val additions = buildString {
        for (module in modules) {
            appendLine("<component group=\"dev.mazewall\" name=\"$module\" version=\"$version\">")
            for (extension in listOf("jar", "pom", "module")) {
                val name = "$module-$version.$extension"
                val artifact = repository.resolve("dev/mazewall/$module/$version/$name")
                require(Files.isRegularFile(artifact)) { "Missing exact publication bytes: $artifact" }
                val sha = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(artifact)).joinToString("") { "%02x".format(it) }
                appendLine("<artifact name=\"$name\"><sha256 value=\"$sha\" origin=\"Exact committed producer publication\"/></artifact>")
            }
            appendLine("</component>")
        }
    }
    // Add only this producer's fixed coordinates; all historical and external approvals stay byte-identical.
    return metadata.replace("</components>", additions + "</components>")
}

/** Real source-bound publications and consumers; fixture approval is never production authority. */
@Tag("optional-integration")
class OptionalIntegrationAcceptanceTest {
    @Test
    @Timeout(value = 60, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SAME_THREAD)
    fun `optional integrations ship real finished Spring consumers`() {
        val original = Path.of(System.getProperty("consumerWorkspace"))
        SharedVerificationLock.acquire(SharedVerificationLock.resolve(original, System.getProperty("verificationLock"))).use {
            val before = ConsumerFixture.snapshot(original)
            val evidence = ConsumerFixture.optionalIntegrationEvidence(original)
            println("OPTIONAL_INTEGRATION_EVIDENCE $evidence")
            try {
                val root = ConsumerFixture.checkout(original, evidence)
                val completed = ConsumerFixture.producerReports(root, evidence).use {
                var sequence = 0

                fun run(
                    label: String,
                    arguments: List<String>,
                    timeout: Duration = Duration.ofMinutes(8),
                ): String {
                    val result = ConsumerFixture.command(arguments, root, evidence, "%02d-%s".format(++sequence, label), timeout)
                    val output = result.stdout + result.stderr
                    check(result.exitCode == 0) { "$label failed (${result.exitCode}); evidence=$evidence\n${output.takeLast(12_000)}" }
                    println("OPTIONAL_INTEGRATION_CASE_OK $label")
                    return output
                }

                val revision = run("producer-revision", listOf("git", "rev-parse", "HEAD")).trim()
                val producerScopes = listOf(
                    "platform",
                    "enforcer",
                    "profiler",
                    "kernelhound",
                    "portals",
                    "integrations",
                    "build-logic",
                    "test-support",
                    "gradle",
                    "build.gradle.kts",
                    "settings.gradle.kts",
                    "gradle.properties",
                    "demos/spring-report-api",
                    "tests/repository/src/consumerVerification",
                    "tests/consumers/spring-jdbc",
                    ".github/workflows/ci.yml",
                )
                run("committed-producer", listOf("git", "diff", "--exit-code", revision, "--") + producerScopes)
                val unknown = run("identified-producer", listOf("git", "ls-files", "--others", "--exclude-standard", "--") + producerScopes)
                check(unknown.isBlank()) { "Commit the actual producer inputs before exact-publication acceptance: $unknown" }
                val version = "0.1.0-integration.${revision.take(12)}"
                val repository = root.resolve("build/optional-integration-repository")
                val properties = listOf("-PconsumerVersion=$version", "-PconsumerRepository=$repository")
                val gradle = listOf(root.resolve("gradlew").toString(), "--console=plain", "--max-workers=1", "--no-configuration-cache", "--build-cache")
                val stage =
                    gradle +
                        listOf(
                            "-I",
                            root.resolve("tests/consumers/stage.init.gradle").toString(),
                            "-PincludeSpringIntegration=true",
                        ) +
                        properties +
                        listOf(
                            ":integrations:spring:mazewall-spring-boot:test",
                            ":demos:cli-demo:test",
                            "--tests",
                            "*OwnedDemoRuntimeAwaitTest",
                            "--tests",
                            "*WorkspaceExampleTest",
                            ":demos:cli-demo:runWorkspaceExample",
                        ) +
                        listOf(
                            ":platform",
                            ":enforcer",
                            ":integrations:spring:mazewall-spring-boot",
                            ":integrations:spring:mazewall-spring-boot-starter",
                        ).map { "$it:publishAllPublicationsToConsumerBaselineRepository" }
                run("real-producer-publications", stage, Duration.ofMinutes(15))
                PitchExamplesAcceptance.run(root, repository, version, evidence)
                run(
                    "ordinary-jar-jdbc-security",
                    gradle +
                        listOf("-p", root.resolve("tests/consumers/spring-jdbc").toString(), "-PuseStarter=true") +
                        properties +
                        listOf("verifyNative", "verifySecurityNative", "verifyRecordNative", "presentationTest"),
                )
                run(
                    "finished-boot-showcase",
                    gradle + listOf("-p", root.resolve("demos/spring-boot-sandbox").toString()) + properties + listOf("test", "bootJar", "presentationTest"),
                )
                val hostReport = root.resolve("demos/spring-boot-sandbox/build/test-results/test/TEST-demo.boot.ReportServiceTest.xml")
                check(Files.isRegularFile(hostReport)) { "Ordinary ReportService host tests did not execute" }
                val factory = DocumentBuilderFactory.newInstance()
                factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
                factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
                val report = factory
                    .newDocumentBuilder()
                    .parse(hostReport.toFile())
                    .documentElement
                check(
                    report.tagName == "testsuite" &&
                        report.getAttribute("name") == "demo.boot.ReportServiceTest" &&
                        report.getAttribute("tests") == "2" &&
                        report.getElementsByTagName("testcase").length == 2 &&
                        listOf("failures", "errors", "skipped").all { report.getAttribute(it) == "0" },
                ) {
                    "Both ordinary ReportService host contracts must execute without skips/failures"
                }
                println("OPTIONAL_INTEGRATION_CASE_OK ordinary-spring-report-host-tests")
                run(
                    "finished-boot-ownership-and-negative-controls",
                    ConsumerFixture.stagedGradle(root) +
                        listOf("consumerNativeCheck", "--tests", "*SpringBoot*", "-PconsumerRevision=$revision") +
                        properties +
                        listOf(
                            "-PconsumerBootJar=${root.resolve("demos/spring-boot-sandbox/build/libs/report-application.jar")}",
                            "-PconsumerEvidence=${root.resolve("build/optional-boot-acceptance")}",
                        ),
                    Duration.ofMinutes(15),
                )
                "OPTIONAL_INTEGRATION_ACCEPTANCE_PASS producer=$revision version=$version evidence=$evidence"
                }
                println(completed)
            } finally {
                val after = ConsumerFixture.snapshot(original)
                check(before == after) {
                    val changed = (before.keys + after.keys).filter { before[it] != after[it] }.sorted()
                    "Optional integration acceptance changed the operator checkout: $changed"
                }
            }
        }
    }
}
