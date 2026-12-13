package io.mazewall.build;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import org.gradle.testkit.runner.BuildResult;
import org.gradle.testkit.runner.GradleRunner;
import org.gradle.testkit.runner.TaskOutcome;

/** Executes the actual root source-quality convention, including its real analysis plugins. */
final class RootVerificationFunctionalTest {
    private RootVerificationFunctionalTest() {}

    static void verify(Path rootBuild) {
        try {
            Path repository = rootBuild.getParent();
            Path fixture = Files.createTempDirectory("root-verification-");
            System.out.println("Root verification fixture: " + fixture);
            Files.createDirectory(fixture.resolve("empty-plugin-repository"));
            Path fixtureTestKit = fixtureTestKit(fixture, "root-verification");
            write(fixture, "settings.gradle.kts", """
                pluginManagement {
                    repositories { maven { url = uri(rootDir.resolve("empty-plugin-repository")) } }
                }
                rootProject.name = "root-verification-fixture"
                include(":integrations:spring:java-leaf", ":integrations:spring:starter", ":integrations:koog", ":core", ":portals:leaf", ":demosupport")
                """);
            write(fixture, "gradle/libs.versions.toml",
                Files.readString(repository.resolve("gradle/libs.versions.toml")));
            Files.copy(repository.resolve("gradle/verification-metadata.xml"),
                fixture.resolve("gradle/verification-metadata.xml"));
            write(fixture, "config/spotbugs/exclude.xml",
                Files.readString(repository.resolve("config/spotbugs/exclude.xml")));
            try (var patches = Files.list(repository.resolve("config/spotbugs/patches"))) {
                for (Path patch : patches.toList()) {
                    write(fixture, "config/spotbugs/patches/" + patch.getFileName(), Files.readString(patch));
                }
            }
            write(fixture, "config/detekt/fixture.yml", """
                exceptions:
                  active: true
                  severity: error
                  NotImplementedDeclaration:
                    active: true
                """);
            String source = Files.readString(rootBuild);
            write(fixture, "build.gradle.kts", """
                import org.gradle.api.publish.PublishingExtension
                import java.util.jar.JarFile
                plugins {
                    java
                    id("org.jetbrains.kotlin.jvm") apply false
                    id("dev.detekt")
                    id("com.github.spotbugs")
                    id("io.mazewall.spotbugs-toolchain")
                    id("org.jlleitschuh.gradle.ktlint") apply false
                }
                allprojects {
                    repositories { mavenCentral() }
                    plugins.withId("jacoco") {
                        extensions.configure<org.gradle.testing.jacoco.plugins.JacocoPluginExtension> {
                            toolVersion = rootProject.extensions
                                .getByType<org.gradle.api.artifacts.VersionCatalogsExtension>()
                                .named("libs").findVersion("jacoco").get().requiredVersion
                        }
                    }
                    plugins.withId("org.jlleitschuh.gradle.ktlint") {
                        extensions.configure<org.jlleitschuh.gradle.ktlint.KtlintExtension> {
                            """ + ktlintVersionSetting(source) + """
                        }
                    }
                }
                """ + dependencyPreparationTask() + """
                """ + convention(source) + """
                // Existing cross-module build scripts query Java providers before child evaluation.
                val earlyCoreJar = project(":core").tasks.named("jar")
                subprojects {
                    plugins.withId("dev.detekt") {
                        detekt {
                            config.setFrom(rootProject.files("config/detekt/fixture.yml"))
                        }
                    }
                }
                """ + aggregate(source, "unitCheck") + aggregate(source, "kernelCheck"));
            write(fixture, "integrations/spring/java-leaf/build.gradle.kts", """
                plugins { `java-library` }
                dependencies { testImplementation("junit:junit:4.13.2") }
                tasks.register("verifyCoverageSelection") {
                    doLast {
                        val unitReport = tasks.named<org.gradle.testing.jacoco.tasks.JacocoReport>("jacocoTestReport").get()
                        val combined = tasks.named<org.gradle.testing.jacoco.tasks.JacocoReport>("jacocoCombinedReport").get()
                        val unitGate = tasks.named<org.gradle.testing.jacoco.tasks.JacocoCoverageVerification>("jacocoTestCoverageVerification").get()
                        val kernelGate = tasks.named<org.gradle.testing.jacoco.tasks.JacocoCoverageVerification>("jacocoKernelCoverageVerification").get()
                        check(unitReport.classDirectories.files.isNotEmpty())
                        check(unitReport.classDirectories.files == combined.classDirectories.files)
                        check(unitReport.classDirectories.files == unitGate.classDirectories.files)
                        check(combined.classDirectories.files == kernelGate.classDirectories.files)
                        check(unitReport.executionData.files == unitGate.executionData.files)
                        check(combined.executionData.files == kernelGate.executionData.files)
                        check(unitReport.executionData.files.none { it.name.startsWith("integrationTest") })
                    }
                }
                """);
            write(fixture, "integrations/spring/starter/build.gradle.kts", "plugins { `java-library` }\n");
            write(fixture, "integrations/spring/java-leaf/src/main/java/io/mazewall/Answer.java", """
                package io.mazewall;
                public final class Answer {
                    public static int value() { return 42; }
                }
                """);
            write(fixture, "integrations/spring/java-leaf/src/test/java/io/mazewall/AnswerTest.java", """
                package io.mazewall;
                public class AnswerTest {
                    @org.junit.Test public void answers() {
                        org.junit.Assert.assertEquals(42, Answer.value());
                    }
                }
                """);
            for (String leaf : List.of("integrations/koog", "core", "portals/leaf")) {
                write(fixture, leaf + "/build.gradle.kts", "plugins {\n    id(\"org.jetbrains.kotlin.jvm\")\n    id(\"org.jlleitschuh.gradle.ktlint\")\n}\n");
                write(fixture, leaf + "/src/main/kotlin/io/mazewall/Answer.kt", """
                    package io.mazewall

                    object Answer {
                        fun value(): Int = 42
                    }
                    """);
            }
            write(fixture, "core/src/main/kotlin/io/mazewall/enforcer/api/Platform.kt", """
                package io.mazewall.enforcer.api

                object Platform {
                    var isCpuCetSupportedOverride: Boolean? = null
                }
                """);
            write(fixture, "core/src/main/kotlin/io/mazewall/platform/native/LinuxNative.kt", """
                package io.mazewall.platform.native

                object LinuxNative {
                    private var engine: Any? = null

                    fun setEngine(value: Any) {
                        engine = value
                    }

                    fun resetToDefault() {
                        engine = null
                    }

                    fun currentEngine(): Any? = engine
                }
                """);
            write(fixture, "core/src/main/kotlin/io/mazewall/enforcer/diagnostics/MazewallEvents.kt", """
                package io.mazewall.enforcer.diagnostics

                object MazewallEvents {
                    var failOnListenerError: Boolean = false
                }
                """);
            write(fixture, "core/src/main/kotlin/io/mazewall/profiler/internal/engine/ProfilerDaemon.kt", """
                package io.mazewall.profiler.internal.engine

                object ProfilerDaemon {
                    var runner: Any? = null
                }
                """);
            write(fixture, "core/src/main/kotlin/io/mazewall/profiler/iterative/IterativeProfiler.kt", """
                package io.mazewall.profiler.iterative

                object IterativeProfiler {
                    var taskExecutor: Any? = null
                }
                """);
            write(fixture, "portals/build.gradle.kts", "plugins { base }\n");
            write(fixture, "demosupport/build.gradle.kts", "plugins { `java-library` }\n");
            write(fixture, "demosupport/src/main/java/io/mazewall/Support.java", """
                package io.mazewall;
                public final class Support {
                    public static boolean available() { return true; }
                }
                """);

            prepareFixtureDependencies(fixtureRunner(fixture, fixtureTestKit).withPluginClasspath());
            BuildResult selected = run(fixture, fixtureTestKit, false,
                ":integrations:build", ":core:build", ":portals:build", ":demosupport:build", ":unitCheck", ":kernelCheck",
                ":integrations:spring:java-leaf:verifyCoverageSelection");
            assertQuality(selected);
            Path combined = fixture.resolve("integrations/spring/java-leaf/build/reports/jacoco/jacocoCombinedReport/jacocoCombinedReport.xml");
            String combinedXml = Files.readString(combined);
            if (!combinedXml.contains("name=\"io/mazewall/Answer\"")) {
                throw new AssertionError("Custom combined report lost executable main denominator: " + combinedXml);
            }
            Path leafBuild = fixture.resolve("integrations/spring/java-leaf/build.gradle.kts");
            String passingBuild = Files.readString(leafBuild);
            try {
                Files.writeString(leafBuild, passingBuild + """
                    val regressionClasspath = configurations.named("testRuntimeClasspath")
                    tasks.register("writeExpectedAuxClasspath") {
                        val paths = regressionClasspath.get()
                        doLast { layout.buildDirectory.file("expected-auxclasspath.txt").get().asFile.writeText(paths.files.joinToString("\\n") { it.absolutePath }) }
                    }
                    tasks.named<com.github.spotbugs.snom.SpotBugsTask>("spotbugsMain") {
                        (javaClass.getMethod("getAuxclasspathFile").invoke(this) as org.gradle.api.file.RegularFileProperty)
                            .set(layout.buildDirectory.file("custom-auxclasspath.txt"))
                        auxClassPaths.setFrom(regressionClasspath)
                        dependsOn("writeExpectedAuxClasspath")
                    }
                    """);
                Path aux = fixture.resolve("integrations/spring/java-leaf/build/custom-auxclasspath.txt");
                Files.writeString(aux, "/stale/valid-looking.jar\n".repeat(2000) + "STALE_TAIL");
                BuildResult rerun = run(fixture, fixtureTestKit, false, ":integrations:spring:java-leaf:spotbugsMain", "--rerun");
                outcome(rerun, ":integrations:spring:java-leaf:spotbugsMain", TaskOutcome.SUCCESS);
                VerifySpotBugsReport.validate(fixture.resolve("integrations/spring/java-leaf/build/reports/spotbugs/main.xml"));
                String expected = Files.readString(fixture.resolve("integrations/spring/java-leaf/build/expected-auxclasspath.txt"));
                String actual = Files.readString(aux);
                if (expected.isEmpty() || !actual.equals(expected)) {
                    throw new AssertionError("Auxclasspath differs: expected bytes=" + expected.length()
                        + ", actual bytes=" + actual.length() + ", stale tail=" + actual.contains("STALE_TAIL")
                        + ", fixture=" + fixture);
                }
                System.out.println("Auxclasspath regression: expected=" + expected.length() + ", actual=" + actual.length()
                    + ", stale tail=" + actual.contains("STALE_TAIL"));
                Files.writeString(leafBuild, passingBuild + """
                    tasks.named<com.github.spotbugs.snom.SpotBugsTask>("spotbugsMain") {
                        (javaClass.getMethod("getAuxclasspathFile").invoke(this) as org.gradle.api.file.RegularFileProperty)
                            .set(layout.buildDirectory.file("custom-auxclasspath.txt"))
                        auxClassPaths.setFrom(configurations.named("testRuntimeClasspath"))
                    }
                    """);
                for (String marker : List.of("Configuration cache entry stored.", "Reusing configuration cache.")) {
                    Files.writeString(aux, "/stale/valid-looking.jar\n".repeat(2000) + "STALE_TAIL");
                    BuildResult cached = run(fixture, fixtureTestKit, false, ":integrations:spring:java-leaf:spotbugsMain", "--rerun", "--configuration-cache");
                    outcome(cached, ":integrations:spring:java-leaf:spotbugsMain", TaskOutcome.SUCCESS);
                    contains(cached, marker);
                    String rewritten = Files.readString(aux);
                    if (!rewritten.equals(expected)) throw new AssertionError("Cached auxclasspath differs: " + fixture);
                    System.out.println("Cached auxclasspath regression: " + marker + " bytes=" + rewritten.length());
                }
            } finally {
                Files.writeString(leafBuild, passingBuild);
            }
            Files.writeString(leafBuild, """
                tasks.named<org.gradle.testing.jacoco.tasks.JacocoCoverageVerification>("jacocoKernelCoverageVerification") {
                    violationRules { rule { limit { minimum = "0.99".toBigDecimal() } } }
                }
                """, java.nio.file.StandardOpenOption.APPEND);
            BuildResult coverageFailure = run(fixture, fixtureTestKit, true,
                ":integrations:spring:java-leaf:jacocoKernelCoverageVerification");
            outcome(coverageFailure, ":integrations:spring:java-leaf:jacocoKernelCoverageVerification", TaskOutcome.FAILED);
            if (!coverageFailure.getOutput().contains("instructions covered ratio")) {
                throw new AssertionError("Expected genuine inadequate coverage rejection: " + coverageFailure.getOutput());
            }
            Files.writeString(leafBuild, passingBuild);
            Files.writeString(leafBuild, """
                tasks.named<org.gradle.testing.jacoco.tasks.JacocoCoverageVerification>("jacocoTestCoverageVerification") {
                    violationRules { rule { limit { minimum = "0.99".toBigDecimal() } } }
                }
                """, java.nio.file.StandardOpenOption.APPEND);
            BuildResult hostCoverageFailure = run(fixture, fixtureTestKit, true, ":unitCheck");
            outcome(hostCoverageFailure, ":integrations:spring:java-leaf:jacocoTestCoverageVerification", TaskOutcome.FAILED);
            Files.writeString(leafBuild, passingBuild);
            // Grouping projects never acquire fake source sets, analyzers or coverage gates.
            for (String group : List.of(":integrations", ":integrations:spring", ":portals")) {
                for (String task : List.of("compileJava", "test", "spotbugsMain", "detektMain", "jacocoTestReport")) {
                    absent(selected, group + ":" + task);
                }
            }
            absent(selected, ":integrations:spring:java-leaf:detektMain");
            absent(selected, ":integrations:spring:starter:detektMain");
            outcome(selected, ":integrations:spring:starter:spotbugsMain", TaskOutcome.NO_SOURCE);
            if (selected.task(":integrations:spring:starter:check") == null) {
                throw new AssertionError("Lost source-free Java starter check");
            }

            for (String namespace : List.of("io.mazewall", "io.mazewall.nested", "demo.vulnapp", "demo.vulnapp.nested")) {
                String brokenPath = "integrations/spring/java-leaf/src/main/java/"
                    + namespace.replace('.', '/') + "/Broken.java";
                write(fixture, brokenPath, """
                    package %s;
                    public final class Broken {
                        public static String value() {
                            Object value = null;
                            return value.toString();
                        }
                    }
                    """.formatted(namespace));
                BuildResult javaFailure = run(fixture, fixtureTestKit, true, ":unitCheck");
                outcome(javaFailure, ":integrations:spring:java-leaf:spotbugsMain", TaskOutcome.FAILED);
                Files.delete(fixture.resolve(brokenPath));
            }

            String eventSeam = Files.readString(fixture.resolve(
                    "core/src/main/kotlin/io/mazewall/enforcer/diagnostics/MazewallEvents.kt"));
            write(fixture, "core/src/main/kotlin/io/mazewall/enforcer/diagnostics/MazewallEvents.kt",
                    eventSeam.replace("var failOnListenerError: Boolean = false",
                            "var failOnListenerError: Boolean = false\n    var unrelatedState: Boolean = false"));
            BuildResult unlistedState = run(fixture, fixtureTestKit, true, ":core:spotbugsMain");
            outcome(unlistedState, ":core:spotbugsMain", TaskOutcome.FAILED);
            if (!Files.readString(fixture.resolve("core/build/reports/spotbugs/main.xml")).contains("unrelatedState")) {
                throw new AssertionError("Exact-field exception hid unrelated singleton state: " + unlistedState.getOutput());
            }
            write(fixture, "core/src/main/kotlin/io/mazewall/enforcer/diagnostics/MazewallEvents.kt", eventSeam);

            Path javaBuild = fixture.resolve("integrations/spring/java-leaf/build.gradle.kts");
            String javaBuildSource = Files.readString(javaBuild);
            write(fixture, "integrations/spring/java-leaf/src/main/java/io/mazewall/OptionalDependency.java",
                    "package io.mazewall; public class OptionalDependency {}\n");
            write(fixture, "integrations/spring/java-leaf/src/main/java/io/mazewall/MissingUse.java",
                    "package io.mazewall; public class MissingUse { public Object create() { return new OptionalDependency(); } }\n");
            Files.writeString(javaBuild, javaBuildSource + """
                tasks.withType<com.github.spotbugs.snom.SpotBugsTask>().configureEach {
                    dependsOn("classes")
                    classes = files(layout.buildDirectory.file("classes/java/main/io/mazewall/MissingUse.class"))
                    auxClassPaths.setFrom(configurations.named("compileClasspath"))
                }
                """);
            BuildResult incomplete = run(fixture, fixtureTestKit, true, ":integrations:spring:java-leaf:spotbugsMain");
            outcome(incomplete, ":integrations:spring:java-leaf:spotbugsMain", TaskOutcome.FAILED);
            contains(incomplete, "Incomplete SpotBugs analysis");
            if (!Files.readString(fixture.resolve("integrations/spring/java-leaf/build/reports/spotbugs/main.xml"))
                    .contains("<MissingClass>io.mazewall.OptionalDependency</MissingClass>")) {
                throw new AssertionError("Missing-class control did not reach real analysis");
            }
            Files.writeString(javaBuild, javaBuildSource);
            Files.delete(fixture.resolve("integrations/spring/java-leaf/src/main/java/io/mazewall/OptionalDependency.java"));
            Files.delete(fixture.resolve("integrations/spring/java-leaf/src/main/java/io/mazewall/MissingUse.java"));

            Path coreBuild = fixture.resolve("core/build.gradle.kts");
            String coreBuildSource = Files.readString(coreBuild);
            Files.writeString(coreBuild, coreBuildSource + """
                dependencies { compileOnly("com.google.code.findbugs:jsr305:3.0.2") }
                tasks.withType<com.github.spotbugs.snom.SpotBugsTask>().configureEach {
                    reportLevel.set(com.github.spotbugs.snom.Confidence.LOW)
                }
                """);
            write(fixture, "core/src/main/java/io/mazewall/ReachableAnalyzerControls.java", """
                package io.mazewall;
                public final class ReachableAnalyzerControls {
                    private ReachableAnalyzerControls() {}
                    public static int impossibleChar(char value) { if (value > 65535) return 5; return 2; }
                    public static int contradictoryRange(int value) {
                        if (value > 0) { if (value < 0) return 5; return 2; } return 3;
                    }
                    public static void discardedArray() { int[] values = new int[1]; values[0] = 1; }
                    public static void discardedBuilder() { StringBuilder value = new StringBuilder(); value.append("unused"); }
                    public static String impossibleCast(Object value) {
                        if (value instanceof Integer) return (String) value; return "";
                    }
                    public static int needsValue(@javax.annotation.Nonnull String value) { return value.length(); }
                    public static int nullArgument() { return needsValue(null); }
                }
                """);
            BuildResult reachable = run(fixture, fixtureTestKit, true, ":core:spotbugsMain");
            outcome(reachable, ":core:spotbugsMain", TaskOutcome.FAILED);
            Path controlReport = fixture.resolve("core/build/reports/spotbugs/main.xml");
            VerifySpotBugsReport.validate(controlReport);
            String controlXml = Files.readString(controlReport);
            for (String type : List.of("UC_USELESS_CONDITION", "UC_USELESS_CONDITION_TYPE", "UC_USELESS_OBJECT",
                    "BC_IMPOSSIBLE_CAST", "NP_NONNULL_PARAM_VIOLATION")) {
                if (!controlXml.contains("type=\"" + type + "\"")) throw new AssertionError("Analyzer patch lost reachable control: " + type);
            }
            try (var overlay = new java.util.zip.ZipFile(fixture.resolve("build/tools/spotbugs/mazewall-spotbugs-tool-only.jar").toFile())) {
                var classes = overlay.stream().map(java.util.zip.ZipEntry::getName).filter(name -> name.endsWith(".class")).toList();
                var families = List.of("edu/umd/cs/findbugs/classfile/engine/bcel/ValueRangeAnalysisFactory",
                        "edu/umd/cs/findbugs/ba/deref/UnconditionalValueDerefAnalysis",
                        "edu/umd/cs/findbugs/detect/FindUselessObjects", "edu/umd/cs/findbugs/detect/FindBadCast2");
                if (classes.size() != 22 || classes.stream().anyMatch(name -> families.stream()
                        .noneMatch(family -> name.equals(family + ".class") || name.startsWith(family + "$")))) {
                    throw new AssertionError("Unexpected analyzer overlay classes: " + classes);
                }
                if (overlay.getEntry("META-INF/spotbugs-LICENSE.html") == null
                        || overlay.stream().filter(entry -> entry.getName().endsWith(".java")).count() != 4) {
                    throw new AssertionError("Analyzer source/license provenance is incomplete");
                }
            }
            Files.writeString(coreBuild, coreBuildSource);
            Files.delete(fixture.resolve("core/src/main/java/io/mazewall/ReachableAnalyzerControls.java"));

            Path javaTest = fixture.resolve("integrations/spring/java-leaf/src/test/java/io/mazewall/AnswerTest.java");
            String passingTest = Files.readString(javaTest);
            Files.writeString(javaTest, passingTest.replace("assertEquals(42,", "assertEquals(0,"));
            BuildResult testFailure = run(fixture, fixtureTestKit, true, ":unitCheck");
            outcome(testFailure, ":integrations:spring:java-leaf:test", TaskOutcome.FAILED);
            Files.writeString(javaTest, passingTest);

            write(fixture, "integrations/koog/src/main/kotlin/io/mazewall/Broken.kt", """
                package io.mazewall

                fun broken(): Int {
                    TODO("unfinished implementation")
                }
                """);
            BuildResult kotlinFailure = run(fixture, fixtureTestKit, true, ":unitCheck");
            outcome(kotlinFailure, ":integrations:koog:detektMain", TaskOutcome.FAILED);
            Files.delete(fixture.resolve("integrations/koog/src/main/kotlin/io/mazewall/Broken.kt"));
            write(fixture, "core/src/main/kotlin/io/mazewall/Answer.kt", "package io.mazewall\nobject Answer{fun value():Int=42}\n");
            BuildResult styleFailure = run(fixture, fixtureTestKit, true, ":unitCheck");
            outcome(styleFailure, ":core:ktlintMainSourceSetCheck", TaskOutcome.FAILED);
            System.out.println("Root verification: implicit/explicit groups, Java tests/SpotBugs, Kotlin Detekt, core and lazy aggregates passed.");
        } catch (Exception failure) {
            throw new AssertionError("Production root verification wiring failed", failure);
        }
    }

    private static void assertQuality(BuildResult result) {
        outcome(result, ":integrations:spring:java-leaf:test", TaskOutcome.SUCCESS);
        for (String leaf : List.of(":integrations:spring:java-leaf", ":integrations:koog", ":core", ":portals:leaf", ":demosupport")) {
            outcome(result, leaf + ":spotbugsMain", TaskOutcome.SUCCESS);
            for (String task : List.of("build", "check", "unitCheck", "kernelCheck")) {
                if (result.task(leaf + ":" + task) == null) {
                    throw new AssertionError("Lost real child gate: " + leaf + ":" + task);
                }
            }
        }
        for (String leaf : List.of(":integrations:koog", ":core", ":portals:leaf")) {
            outcome(result, leaf + ":detektMain", TaskOutcome.SUCCESS);
        }
        for (String nonKotlin : List.of(":integrations", ":integrations:spring", ":integrations:spring:java-leaf",
                ":integrations:spring:starter", ":portals", ":demosupport")) {
            if (result.task(nonKotlin + ":detektMain") != null) {
                throw new AssertionError("Unexpected Kotlin analysis in " + nonKotlin);
            }
        }
    }

    /** Real failed Tests, extracted root wiring, and the production collector, including CC reuse. */
    static void verifyFailureTriage(Path rootBuild) {
        try {
            Path repository = rootBuild.getParent();
            Path fixture = Files.createTempDirectory("root-failure-triage-");
            System.out.println("Root failure triage fixture: " + fixture);
            Path fixtureTestKit = fixtureTestKit(fixture, "");
            write(fixture, "settings.gradle.kts", """
                rootProject.name = "failure-triage-fixture"
                include(":leaf", ":peer", ":unused", ":profiler")
                if ("prepareFixtureDependencies" !in gradle.startParameter.taskNames) {
                    check(gradle.startParameter.isOffline) { "Failure-triage controls must run offline" }
                }
                """);
            write(fixture, "gradle.properties", "org.gradle.caching=true\n");
            write(fixture, "gradle/libs.versions.toml", Files.readString(repository.resolve("gradle/libs.versions.toml")));
            Files.copy(repository.resolve("gradle/verification-metadata.xml"),
                fixture.resolve("gradle/verification-metadata.xml"));
            write(fixture, "buildSrc/build.gradle", "plugins { id 'java-gradle-plugin' }\n");
            write(fixture, "buildSrc/src/main/java/io/mazewall/build/TestFailureTriage.java",
                Files.readString(repository.resolve("buildSrc/src/main/java/io/mazewall/build/TestFailureTriage.java")));
            write(fixture, "buildSrc/src/main/java/io/mazewall/build/TriageArguments.java",
                Files.readString(repository.resolve("buildSrc/src/main/java/io/mazewall/build/TriageArguments.java")));
            String source = Files.readString(rootBuild);
            int start = source.indexOf("\nval triageRuntimeClasspath =");
            int end = source.indexOf("\n// Resolves the hooks directory", start);
            if (start < 0 || end < 0) throw new AssertionError("Missing production triage wiring");
            String build = """
                import io.mazewall.build.TriageArguments
                plugins { java; alias(libs.plugins.kotlin) apply false }
                allprojects { repositories { mavenCentral() } }
                tasks.register("nonTestFailure") { doLast { throw GradleException("CONTROLLED_NON_TEST_FAILURE") } }
                """ + dependencyPreparationTask() + source.substring(start, end);
            write(fixture, "build.gradle.kts", build);
            write(fixture, "profiler/build.gradle.kts", """
                plugins { alias(libs.plugins.kotlin) }
                val triageSourceSet = sourceSets.create("triage")
                dependencies {
                    "triageImplementation"(libs.kotlinxSerialization)
                }
                val triageJar = tasks.register<Jar>("triageJar") {
                    archiveClassifier.set("triage")
                    from(triageSourceSet.output)
                }
                configurations.create("triageRuntimeElements") {
                    isCanBeConsumed = true
                    isCanBeResolved = false
                    extendsFrom(configurations.getByName(triageSourceSet.runtimeClasspathConfigurationName))
                    outgoing.artifact(triageJar)
                }
                """);
            Path triageSources = repository.resolve("profiler/src/triage/kotlin/io/mazewall/profiler/triage");
            try (var files = Files.list(triageSources)) {
                for (Path file : files.filter(path -> path.toString().endsWith(".kt")).toList()) {
                    write(fixture, "profiler/src/triage/kotlin/io/mazewall/profiler/triage/" + file.getFileName(), Files.readString(file));
                }
            }
            write(fixture, "leaf/build.gradle.kts", """
                plugins { java }
                dependencies { testImplementation("junit:junit:4.13.2") }
                tasks.test {
                    val modeFile = layout.projectDirectory.file("mode.txt").asFile
                    inputs.file(modeFile)
                    systemProperty("modeFile", modeFile.absolutePath)
                    onlyIf {
                        if (modeFile.readText() == "predicate") throw GradleException("CONTROLLED_TEST_PREDICATE_FAILURE")
                        true
                    }
                    doFirst {
                        if (modeFile.readText() == "prexml") throw GradleException("CONTROLLED_TEST_PRE_XML_FAILURE")
                    }
                }
                """);
            write(fixture, "leaf/src/test/java/ControlledTest.java", """
                public class ControlledTest {
                    @org.junit.Test public void controlled() throws Exception {
                        String mode = java.nio.file.Files.readString(java.nio.file.Path.of(System.getProperty("modeFile")));
                        if (mode.equals("crash")) Runtime.getRuntime().halt(17);
                        org.junit.Assert.assertEquals("pass", mode);
                    }
                }
                """);
            write(fixture, "peer/build.gradle.kts", "plugins { java }\ndependencies { testImplementation(\"junit:junit:4.13.2\") }\n");
            write(fixture, "peer/src/test/java/PeerTest.java", """
                public class PeerTest {
                    @org.junit.Test public void succeeds() throws Exception { Thread.sleep(300); }
                }
                """);
            write(fixture, "unused/build.gradle.kts", "plugins { java }\n");

            prepareFixtureDependencies(fixtureRunner(fixture, fixtureTestKit));
            write(fixture, "leaf/mode.txt", "fail");
            BuildResult first = triageRun(fixture, fixtureTestKit, "cc-first", true, true, false, ":leaf:test");
            xmlCounts(fixture, 1, 1);
            contains(first, "Configuration cache entry stored.");
            BuildResult reused = triageRun(fixture, fixtureTestKit, "cc-reuse", true, true, false, ":leaf:test");
            xmlCounts(fixture, 1, 1);
            contains(reused, "Reusing configuration cache.");

            // Stale results from an unselected Test must not trigger this invocation's collector.
            write(fixture, "unused/build/test-results/test/TEST-stale.xml", "<testsuite tests=\"1\" failures=\"1\"/>\n");
            write(fixture, "leaf/mode.txt", "pass");
            BuildResult success = triageRun(fixture, fixtureTestKit, "success-after-failure", false, false, false, ":leaf:test");
            xmlCounts(fixture, 1, 0);
            contains(success, "Reusing configuration cache.");
            BuildResult unchanged = triageRun(fixture, fixtureTestKit, "up-to-date-with-stale-xml", false, false, false, ":leaf:test");
            outcome(unchanged, ":leaf:test", TaskOutcome.UP_TO_DATE);
            contains(unchanged, "Reusing configuration cache.");
            BuildResult noSource = triageRun(fixture, fixtureTestKit, "no-source-with-stale-xml", false, false, false, ":unused:test");
            outcome(noSource, ":unused:test", TaskOutcome.NO_SOURCE);

            for (String mode : List.of("prexml", "predicate", "crash")) {
                Path xml = fixture.resolve("leaf/build/test-results/test/TEST-ControlledTest.xml");
                Files.deleteIfExists(xml);
                write(fixture, "leaf/mode.txt", mode);
                BuildResult failed = triageRun(fixture, fixtureTestKit, mode, true, true, false, ":leaf:test");
                contains(failed, "Reusing configuration cache.");
                if (mode.equals("crash")) {
                    contains(failed, "non-zero exit value 17");
                } else {
                    contains(failed, mode.equals("prexml") ? "CONTROLLED_TEST_PRE_XML_FAILURE" : "CONTROLLED_TEST_PREDICATE_FAILURE");
                    if (Files.exists(xml)) throw new AssertionError("Pre-XML failure unexpectedly published Test XML");
                }
            }
            write(fixture, "leaf/mode.txt", "fail");
            // Require a current successful sibling event, even with a populated shared build cache.
            BuildResult siblings = triageRun(fixture, fixtureTestKit, "parallel-siblings", true, true, true, ":leaf:test", ":peer:test", "--rerun");
            outcome(siblings, ":peer:test", TaskOutcome.SUCCESS);
            BuildResult nonTest = triageRun(fixture, fixtureTestKit, "non-test-failure", true, false, true, ":nonTestFailure", ":runTriage");
            contains(nonTest, "CONTROLLED_NON_TEST_FAILURE");

            // Force event delivery to lag behind the barrier task, using the production handler.
            write(fixture, "buildSrc/src/main/java/io/mazewall/build/DelayedFailureEvents.java", """
                package io.mazewall.build;
                public abstract class DelayedFailureEvents extends TestFailureTriage.FailureEvents {
                    private final java.util.concurrent.CountDownLatch waiterAcquired = new java.util.concurrent.CountDownLatch(1);
                    private volatile Thread waiter;

                    @Override public boolean awaitFailure() {
                        waiter = Thread.currentThread();
                        waiterAcquired.countDown();
                        return super.awaitFailure();
                    }

                    public static void awaitActualWait(Thread target, long timeoutMillis) {
                        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
                        do {
                            StackTraceElement[] stack = target.getStackTrace();
                            boolean productionWait = java.util.Arrays.stream(stack).anyMatch(frame ->
                                frame.getClassName().equals(TestFailureTriage.FailureEvents.class.getName())
                                    && frame.getMethodName().equals("awaitFailure"));
                            boolean latchWait = java.util.Arrays.stream(stack).anyMatch(frame ->
                                frame.getClassName().equals("java.util.concurrent.CountDownLatch")
                                    && frame.getMethodName().equals("await"));
                            if (target.getState() == Thread.State.TIMED_WAITING && productionWait && latchWait) {
                                System.out.println("TRIAGE_ACTUAL_WAIT_ENTERED thread=" + target.threadId()
                                    + " state=TIMED_WAITING stack=" + java.util.Arrays.toString(stack));
                                return;
                            }
                            try { Thread.sleep(10); }
                            catch (InterruptedException failure) {
                                Thread.currentThread().interrupt();
                                throw new org.gradle.api.GradleException("Interrupted awaiting fixture actual wait entry", failure);
                            }
                        } while (System.nanoTime() < deadline);
                        throw new org.gradle.api.GradleException("FIXTURE_HANDSHAKE_TIMEOUT: no production latch wait on acquired thread "
                            + target.threadId() + " state=" + target.getState());
                    }

                    @Override public void onFinish(org.gradle.tooling.events.FinishEvent event) {
                        if (event instanceof org.gradle.tooling.events.task.TaskFinishEvent task
                                && task.getDescriptor().getTaskPath().equals(":leaf:test")) {
                            try {
                                if (!waiterAcquired.await(10, java.util.concurrent.TimeUnit.SECONDS)) {
                                    throw new org.gradle.api.GradleException("FIXTURE_HANDSHAKE_TIMEOUT: finalizer thread not acquired");
                                }
                            } catch (InterruptedException failure) {
                                Thread.currentThread().interrupt();
                                throw new org.gradle.api.GradleException("Interrupted acquiring fixture finalizer thread", failure);
                            }
                            // Withhold this event and the serial barrier event until the real production latch blocks.
                            awaitActualWait(waiter, 10_000);
                            System.out.println("DELAYED_TEST_EVENT_DELIVERED");
                        }
                        super.onFinish(event);
                    }
                }
                """);
            write(fixture, "build.gradle.kts", build.replace("\nval triageRuntimeClasspath =", """

                gradle.sharedServices.registerIfAbsent("mazewallTestFailures", io.mazewall.build.DelayedFailureEvents::class.java) {
                    parameters.testTaskPaths.set(listOf(":leaf:test", ":peer:test", ":unused:test", ":profiler:test"))
                    parameters.barrierTaskPath.set(":testFailureEventsReady")
                }
                val triageRuntimeClasspath =""") + """

                tasks.named("testFailureEventsReady") { doLast { println("TRIAGE_BARRIER_EXECUTED") } }
                tasks.register("rejectHandshakeTimeout") {
                    doLast {
                        println("FIXTURE_PRE_AWAIT_MARKER")
                        io.mazewall.build.DelayedFailureEvents.awaitActualWait(Thread.currentThread(), 100)
                    }
                }
                """);
            // Compile the collector against the changed fixture buildSrc before withholding Test events.
            fixtureRunner(fixture, fixtureTestKit)
                .withArguments(":profiler:triageJar", "--offline", "--no-configuration-cache", "--max-workers=2", "--stacktrace").build();
            for (String label : List.of("delayed-cc-first", "delayed-cc-reuse", "delayed-no-cc")) {
                BuildResult delayed = label.equals("delayed-no-cc")
                    ? triageRun(fixture, fixtureTestKit, label, true, true, false, ":leaf:test", "--no-configuration-cache")
                    : triageRun(fixture, fixtureTestKit, label, true, true, false, ":leaf:test");
                if (!label.equals("delayed-no-cc")) {
                    contains(delayed, label.endsWith("first") ? "Configuration cache entry stored." : "Reusing configuration cache.");
                }
                xmlCounts(fixture, 1, 1);
                String output = delayed.getOutput();
                int barrier = output.indexOf("TRIAGE_BARRIER_EXECUTED");
                int waiting = output.indexOf("TRIAGE_ACTUAL_WAIT_ENTERED");
                int delivered = output.indexOf("DELAYED_TEST_EVENT_DELIVERED");
                int collector = output.indexOf("==> Initiating mazewall local diagnostic triage...");
                if (!(barrier >= 0 && waiting > barrier && delivered > waiting && collector > delivered)) {
                    throw new AssertionError("Did not exercise/drain asynchronous Test completion before triage: " + fixture);
                }
            }
            BuildResult handshakeTimeout = triageRun(fixture, fixtureTestKit, "handshake-timeout", true, true, false,
                ":leaf:test", ":rejectHandshakeTimeout", "--continue");
            outcome(handshakeTimeout, ":rejectHandshakeTimeout", TaskOutcome.FAILED);
            contains(handshakeTimeout, "FIXTURE_PRE_AWAIT_MARKER");
            contains(handshakeTimeout, "FIXTURE_HANDSHAKE_TIMEOUT: no production latch wait on acquired thread");
            xmlCounts(fixture, 1, 1);
            System.out.println("Failure triage: 14 executable cases passed; production JSON, cached failure/success/staleness, pre-XML/crash, siblings, actual wait-entry delivery and explicit handshake timeout.");
        } catch (Exception failure) {
            throw new AssertionError("Production failure-triage wiring failed", failure);
        }
    }

    private static BuildResult triageRun(Path fixture, Path fixtureTestKit, String label, boolean fail, boolean triage, boolean parallel, String... tasks) throws Exception {
        Path report = fixture.resolve("build/triage_report.json");
        Files.deleteIfExists(report);
        var arguments = new ArrayList<>(List.of(tasks));
        if (!arguments.contains("--no-configuration-cache")) arguments.add("--configuration-cache");
        arguments.addAll(List.of("--offline", "--max-workers=2", "--stacktrace"));
        if (parallel) arguments.addAll(List.of("--parallel", "--continue"));
        write(fixture, "evidence/" + label + ".argv", String.join("\n", arguments) + "\n");
        GradleRunner runner = fixtureRunner(fixture, fixtureTestKit).withArguments(arguments);
        BuildResult result = fail ? runner.buildAndFail() : runner.build();
        write(fixture, "evidence/" + label + ".log", result.getOutput());
        contains(result, fail ? "BUILD FAILED" : "BUILD SUCCESSFUL");
        outcome(result, ":runTriage", triage ? TaskOutcome.SUCCESS : TaskOutcome.SKIPPED);
        if (List.of(tasks).contains(":leaf:test")) {
            if (fail) outcome(result, ":leaf:test", TaskOutcome.FAILED);
            else if (result.task(":leaf:test") == null || !List.of(TaskOutcome.SUCCESS, TaskOutcome.UP_TO_DATE)
                    .contains(result.task(":leaf:test").getOutcome())) {
                throw new AssertionError("Controlled successful Test did not succeed");
            }
        }
        if (triage) {
            contains(result, "==> Local diagnostic triage complete.");
            var json = (java.util.Map<?, ?>) new groovy.json.JsonSlurper().parse(report.toFile());
            var diagnostics = (java.util.Map<?, ?>) json.get("diagnostics");
            if (!(json.get("timestamp") instanceof Number) || diagnostics.size() != 5
                    || !String.valueOf(diagnostics.get("jvm_thread_dump")).contains("Self snapshot: collector PID")) {
                throw new AssertionError("Missing real production diagnostic evidence: " + report);
            }
            Files.copy(report, fixture.resolve("evidence/" + label + ".triage.json"));
        } else if (Files.exists(report) || result.getOutput().contains("==> Initiating mazewall local diagnostic triage...")) {
            throw new AssertionError("Unexpected automatic diagnostics for " + label);
        }
        Path xml = fixture.resolve("leaf/build/test-results/test/TEST-ControlledTest.xml");
        if (Files.exists(xml)) Files.copy(xml, fixture.resolve("evidence/" + label + ".xml"));
        write(fixture, "evidence/" + label + ".result", "build=" + (fail ? "FAILED" : "SUCCESSFUL")
            + "\ntriage=" + result.task(":runTriage").getOutcome() + "\n");
        System.out.println("Failure triage " + label + ": " + (fail ? "failed build retained" : "successful build")
            + ", collector " + result.task(":runTriage").getOutcome());
        return result;
    }

    private static void xmlCounts(Path fixture, int tests, int failures) throws Exception {
        var document = javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(fixture.resolve("leaf/build/test-results/test/TEST-ControlledTest.xml").toFile());
        var suite = document.getDocumentElement();
        if (!suite.getAttribute("tests").equals(String.valueOf(tests))
                || !suite.getAttribute("failures").equals(String.valueOf(failures)) || !suite.getAttribute("skipped").equals("0")) {
            throw new AssertionError("Unexpected controlled Test XML counts");
        }
    }

    private static void contains(BuildResult result, String text) {
        if (!result.getOutput().contains(text)) throw new AssertionError("Missing Gradle evidence: " + text + "\n" + result.getOutput());
    }

    private static void outcome(BuildResult result, String task, TaskOutcome expected) {
        if (result.task(task) == null || result.task(task).getOutcome() != expected) {
            throw new AssertionError("Expected " + expected + " for " + task + "\n" + result.getOutput());
        }
    }

    private static void absent(BuildResult result, String task) {
        if (result.task(task) != null) throw new AssertionError("Fabricated source-module gate: " + task);
    }

    static void verifyEscapedClasspathLocation() {
        try {
            Path directory = Files.createTempDirectory("testkit-classpath-").resolve("classes with spaces #");
            String resource = ClasspathLocationFixture.class.getName().replace('.', '/') + ".class";
            Path bytecode = directory.resolve(resource);
            Files.createDirectories(bytecode.getParent());
            try (var input = ClasspathLocationFixture.class.getClassLoader().getResourceAsStream(resource)) {
                if (input == null) throw new AssertionError("Missing classpath location fixture");
                Files.copy(input, bytecode);
            }
            try (var loader = new java.net.URLClassLoader(new java.net.URL[] {directory.toUri().toURL()}, null)) {
                Class<?> fixture = loader.loadClass(ClasspathLocationFixture.class.getName());
                Path actual = classpathEntry(fixture).toPath();
                if (!actual.equals(directory)) throw new AssertionError("TestKit classpath URL was not decoded: " + actual);
            } finally {
                try (var files = Files.walk(directory.getParent())) {
                    for (Path file : files.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(file);
                }
            }
        } catch (Exception failure) {
            throw new AssertionError("Escaped TestKit classpath verification failed", failure);
        }
    }

    private static final class ClasspathLocationFixture {}

    private static java.io.File classpathEntry(Class<?> type) throws java.net.URISyntaxException {
        return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toFile();
    }

    private static Path fixtureTestKit(Path fixture, String relativeHome) throws java.io.IOException {
        boolean cold = Boolean.getBoolean("mazewall.test.coldFixtureDependencies");
        if (cold && Boolean.getBoolean("mazewall.test.outerOffline")) {
            throw new IllegalStateException("Cold fixture dependency preparation requires repository access. Omit outer --offline.");
        }
        Path home = cold
            ? Files.createDirectory(fixture.resolve("test-kit"))
            : Files.createDirectories(Path.of(System.getProperty("org.gradle.testkit.dir")).resolve(relativeHome));
        System.out.println("Fixture TestKit home: " + home);
        return home;
    }

    private static GradleRunner fixtureRunner(Path fixture, Path testKit) {
        GradleRunner runner = GradleRunner.create().withProjectDir(fixture.toFile()).withTestKitDir(testKit.toFile());
        if (Boolean.getBoolean("mazewall.test.coldFixtureDependencies")) {
            var environment = new HashMap<>(System.getenv());
            environment.remove("GRADLE_USER_HOME");
            environment.remove("GRADLE_RO_DEP_CACHE");
            runner.withEnvironment(environment);
        }
        return runner;
    }

    private static void prepareFixtureDependencies(GradleRunner runner) {
        String offline = System.getProperty("mazewall.test.outerOffline");
        if (!"true".equals(offline) && !"false".equals(offline)) {
            throw new IllegalStateException("Missing or invalid outer Gradle offline mode");
        }
        var arguments = new ArrayList<>(List.of(
                "prepareFixtureDependencies", "--max-workers=2", "--stacktrace", "--no-configuration-cache"));
        if (Boolean.parseBoolean(offline)) arguments.add("--offline");
        BuildResult result = runner.withArguments(arguments).forwardOutput().build();
        outcome(result, ":prepareFixtureDependencies", TaskOutcome.SUCCESS);
    }

    private static BuildResult run(Path fixture, Path testKit, boolean fail, String... tasks) {
        var arguments = new ArrayList<>(List.of(tasks));
        arguments.addAll(List.of("--offline", "--max-workers=2", "--stacktrace"));
        if (!arguments.contains("--configuration-cache")) arguments.add("--no-configuration-cache");
        GradleRunner runner = fixtureRunner(fixture, testKit).withPluginClasspath().withArguments(arguments).forwardOutput();
        return fail ? runner.buildAndFail() : runner.build();
    }

    private static String dependencyPreparationTask() {
        return """
                tasks.register("prepareFixtureDependencies") {
                    doLast {
                        var count = 0
                        rootProject.allprojects.sortedBy { it.path }.forEach { project ->
                            project.extensions.findByType(org.gradle.testing.jacoco.plugins.JacocoPluginExtension::class.java)?.let {
                                check(it.toolVersion == rootProject.extensions
                                    .getByType<org.gradle.api.artifacts.VersionCatalogsExtension>()
                                    .named("libs").findVersion("jacoco").get().requiredVersion)
                            }
                            // Prepare fixture build and analysis inputs, not the unused Kotlin ABI validation compatibility backend.
                            project.configurations.filter {
                                val name = it.name
                                it.isCanBeResolved && (
                                    name in setOf("compileClasspath", "runtimeClasspath", "annotationProcessor",
                                        "detekt", "detektPlugins", "jacocoAgent", "jacocoAnt", "spotbugs",
                                        "spotbugsPlugins", "spotbugsPatchCompiler", "spotbugsPatchedSources", "spotbugsSlf4j") ||
                                    name.endsWith("CompileClasspath") || name.endsWith("RuntimeClasspath") ||
                                    name.endsWith("AnnotationProcessor") || name.startsWith("kotlinCompiler") ||
                                    name.startsWith("ktlint")
                                )
                            }.sortedBy { it.name }.forEach { configuration ->
                                println("Preparing fixture configuration ${project.path}:${configuration.name}")
                                configuration.resolve()
                                count++
                            }
                        }
                        println("Prepared $count fixture configurations")
                        check(count > 0)
                    }
                }
            """;
    }

    private static String convention(String source) {
        int start = source.indexOf("\nsubprojects {", source.indexOf("\ndetekt {"));
        int end = source.indexOf("\n}", start);
        if (start < 0 || end < 0) throw new AssertionError("Missing production source-quality convention");
        return source.substring(start, end + 2) + "\n";
    }

    private static String ktlintVersionSetting(String source) {
        var match = java.util.regex.Pattern.compile(
                "configure<org\\.jlleitschuh\\.gradle\\.ktlint\\.KtlintExtension>\\s*\\{\\s*(version\\.set\\(\"[^\"]+\"\\))")
                .matcher(source);
        if (!match.find()) throw new AssertionError("Missing production ktlint version setting");
        String setting = match.group(1);
        if (match.find()) throw new AssertionError("Ambiguous production ktlint version setting");
        return setting;
    }

    private static String aggregate(String source, String task) {
        int start = source.lastIndexOf("\ntasks.register(\"" + task + "\") {");
        int end = source.indexOf("\n}", start);
        if (start < 0 || end < 0) throw new AssertionError("Missing production aggregate: " + task);
        return source.substring(start, end + 2) + "\n";
    }

    private static void write(Path root, String name, String content) throws Exception {
        Path target = root.resolve(name);
        Files.createDirectories(target.getParent());
        Files.writeString(target, content, StandardCharsets.UTF_8);
    }
}
