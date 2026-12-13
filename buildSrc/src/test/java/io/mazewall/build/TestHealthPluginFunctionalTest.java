package io.mazewall.build;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.gradle.testkit.runner.BuildResult;
import org.gradle.testkit.runner.GradleRunner;
import org.gradle.testkit.runner.TaskOutcome;

/** TestKit contract for the real test-health convention used by the root build. */
public final class TestHealthPluginFunctionalTest {
    private TestHealthPluginFunctionalTest() {}

    public static void main(String[] args) throws Exception {
        verifyMalformedAggregate();
        verifyRelocatedCache();
    }

    static void verify() {
        try {
            verifyMalformedAggregate();
            Path root = Files.createTempDirectory("test-health-plugin-");
            Files.writeString(root.resolve("settings.gradle"), "rootProject.name = 'fixture'\n");
            Files.writeString(root.resolve("build.gradle"), """
                plugins {
                    id 'java'
                    id 'io.mazewall.test-health'
                }
                repositories { mavenCentral() }
                dependencies {
                    testImplementation 'org.junit.jupiter:junit-jupiter:5.10.2'
                    testRuntimeOnly 'org.junit.platform:junit-platform-launcher:1.10.2'
                }
                tasks.withType(Test).configureEach {
                    useJUnitPlatform()
                    forkEvery = 1
                }
                tasks.register('secondTest', Test) {
                    testClassesDirs = sourceSets.test.output.classesDirs
                    classpath = sourceSets.test.runtimeClasspath
                    useJUnitPlatform()
                }
                tasks.register('freshTest', Test) {
                    testClassesDirs = sourceSets.test.output.classesDirs
                    classpath = sourceSets.test.runtimeClasspath
                    useJUnitPlatform { includeTags 'needs-fresh-jvm' }
                    doFirst new io.mazewall.build.FreshJvmClassFilterAction()
                }
                ['integrationTest', 'integrationTestFreshJvm'].each { name ->
                    tasks.register(name, Test) {
                        testClassesDirs = sourceSets.test.output.classesDirs
                        classpath = sourceSets.test.runtimeClasspath
                        filter { includeTestsMatching 'fixture.FirstTest' }
                    }
                }
                """, StandardCharsets.UTF_8);
            write(root, "src/test/java/fixture/FirstTest.java", testSource("FirstTest"));
            write(root, "src/test/java/fixture/SecondTest.java", testSource("SecondTest"));
            write(root, "src/test/java/io/mazewall/enforcer/api/NeedsFreshJvm.java", """
                package io.mazewall.enforcer.api;
                import java.lang.annotation.*;
                import org.junit.jupiter.api.Tag;
                @Inherited @Retention(RetentionPolicy.RUNTIME) @Target({ElementType.TYPE, ElementType.METHOD})
                @Tag("needs-fresh-jvm") public @interface NeedsFreshJvm {}
                """);
            write(root, "src/test/java/fixture/FreshTest.java", """
                package fixture;
                import io.mazewall.enforcer.api.NeedsFreshJvm;
                import org.junit.jupiter.api.*;
                import org.junit.jupiter.api.extension.*;
                import org.junit.jupiter.params.ParameterizedTest;
                import org.junit.jupiter.params.provider.ValueSource;
                import java.util.stream.Stream;
                abstract class FreshBase {
                    @NeedsFreshJvm @ParameterizedTest @ValueSource(strings = {"a", "b"}) void parameterized(String value) {}
                    @NeedsFreshJvm @RepeatedTest(2) void repeated() {}
                    @NeedsFreshJvm @TestTemplate @ExtendWith(Contexts.class) void template() {}
                }
                class Contexts implements TestTemplateInvocationContextProvider {
                    public boolean supportsTestTemplate(ExtensionContext context) { return true; }
                    public Stream<TestTemplateInvocationContext> provideTestTemplateInvocationContexts(ExtensionContext context) {
                        return Stream.of(new TestTemplateInvocationContext() {});
                    }
                }
                public class FreshTest extends FreshBase {
                    @Nested class Inner {
                        @NeedsFreshJvm @Test void nested() {}
                    }
                }
                """);
            write(root, "src/test/java/fixture/InheritedNestedTest.java", """
                package fixture;
                import io.mazewall.enforcer.api.NeedsFreshJvm;
                import org.junit.jupiter.api.*;
                abstract class AbstractNestedBase {
                    @Nested class InheritedInner {
                        @NeedsFreshJvm @Test void inheritedNested() {}
                    }
                }
                public class InheritedNestedTest extends AbstractNestedBase {}
                """);
            Path fragments = Files.createDirectories(root.resolve("build/reports/test-health/fragments"));
            Files.writeString(fragments.resolve("stale.json"), "{\"invocationToken\":\"stale\",\"taskPath\":\":stale\",\"executionStatus\":\"completed\"}");

            BuildResult first = run(root, "test", "secondTest", "aggregateTestHealth");
            equal(TaskOutcome.SUCCESS, first.task(":aggregateTestHealth").getOutcome());
            String aggregate = Files.readString(root.resolve("build/reports/test-health/test-tier-health.json"));
            equal(false, aggregate.contains(":stale"));
            equal(true, aggregate.contains("\"taskPath\":\":test\""));
            equal(true, aggregate.contains("\"taskPath\":\":secondTest\""));
            long fragmentCount;
            try (var paths = Files.list(fragments)) {
                fragmentCount = paths.filter(path -> path.toString().endsWith(".json")).count();
            }
            equal(true, fragmentCount >= 4L);

            try (var paths = Files.list(fragments)) {
                for (Path fragment : paths.filter(path -> path.toString().endsWith(".json")).toList()) {
                    String contents = Files.readString(fragment);
                    equal(true, contents.contains("\"invocationToken\":"));
                    equal(true, contents.contains("\"executionStatus\":\"completed\""));
                }
            }

            BuildResult staleOnly = GradleRunner.create().withProjectDir(root.toFile())
                .withPluginClasspath(pluginClasspath()).withArguments("aggregateTestHealth").buildAndFail();
            equal(true, staleOnly.getOutput().contains("missing current tasks"));
            equal(false, Files.exists(root.resolve("build/reports/test-health/test-tier-health.json")));

            BuildResult second = run(root, "test", "secondTest", "aggregateTestHealth");
            equal(TaskOutcome.UP_TO_DATE, second.task(":test").getOutcome());
            equal(TaskOutcome.UP_TO_DATE, second.task(":secondTest").getOutcome());
            aggregate = Files.readString(root.resolve("build/reports/test-health/test-tier-health.json"));
            equal(true, aggregate.contains("\"freshForks\": [\n    \n  ]"));
            equal(true, aggregate.contains("\":test\""));
            equal(true, aggregate.contains("\":secondTest\""));

            BuildResult kernelFirst = run(root, "test", "integrationTest", "integrationTestFreshJvm", "--build-cache");
            equal(TaskOutcome.UP_TO_DATE, kernelFirst.task(":test").getOutcome());
            equal(TaskOutcome.SUCCESS, kernelFirst.task(":integrationTest").getOutcome());
            equal(TaskOutcome.SUCCESS, kernelFirst.task(":integrationTestFreshJvm").getOutcome());
            BuildResult kernelSecond = run(root, "test", "integrationTest", "integrationTestFreshJvm", "--build-cache");
            equal(TaskOutcome.UP_TO_DATE, kernelSecond.task(":test").getOutcome());
            equal(TaskOutcome.UP_TO_DATE, kernelSecond.task(":integrationTest").getOutcome());
            equal(TaskOutcome.UP_TO_DATE, kernelSecond.task(":integrationTestFreshJvm").getOutcome());
            BuildResult kernelForced = run(root, "integrationTest", "integrationTestFreshJvm", "-Pmazewall.freshKernelEvidence=true", "--build-cache");
            equal(TaskOutcome.SUCCESS, kernelForced.task(":integrationTest").getOutcome());
            equal(TaskOutcome.SUCCESS, kernelForced.task(":integrationTestFreshJvm").getOutcome());
            for (String directory : List.of("build/test-results", "build/reports/tests")) {
                Path outputs = root.resolve(directory);
                try (var paths = Files.walk(outputs)) {
                    for (Path path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(path);
                }
            }
            BuildResult kernelAfterDeletion = run(root, "integrationTest", "integrationTestFreshJvm", "--build-cache");
            equal(TaskOutcome.SUCCESS, kernelAfterDeletion.task(":integrationTest").getOutcome());
            equal(TaskOutcome.SUCCESS, kernelAfterDeletion.task(":integrationTestFreshJvm").getOutcome());

            BuildResult fresh = run(root, "freshTest");
            equal(TaskOutcome.SUCCESS, fresh.task(":freshTest").getOutcome());
            String freshXml = Files.readString(root.resolve("build/test-results/freshTest/TEST-fixture.FreshTest.xml"));
            equal(true, freshXml.contains("tests=\"5\""));
            String nestedXml = Files.readString(root.resolve("build/test-results/freshTest/TEST-fixture.FreshTest$Inner.xml"));
            equal(true, nestedXml.contains("tests=\"1\""));
            // Use an explicit subclass filter: selecting the lexical abstract base
            // cannot launch the inherited nested test in JUnit.
            BuildResult inheritedNested = run(root, "freshTest", "--tests", "fixture.InheritedNestedTest");
            equal(TaskOutcome.SUCCESS, inheritedNested.task(":freshTest").getOutcome());
            String inheritedNestedXml = Files.readString(root.resolve(
                "build/test-results/freshTest/TEST-fixture.AbstractNestedBase$InheritedInner.xml"));
            equal(true, inheritedNestedXml.contains("tests=\"1\""));
            BuildResult unmatched = GradleRunner.create().withProjectDir(root.toFile())
                .withPluginClasspath(pluginClasspath()).withArguments("freshTest", "--tests", "fixture.MissingTest")
                .buildAndFail();
            equal(true, unmatched.getOutput().contains("No tests found"));
            verifyRelocatedCache();
        } catch (Exception failure) {
            throw new AssertionError("Test-health Gradle wiring contract failed", failure);
        }
    }

    private static void verifyMalformedAggregate() throws Exception {
        Path root = Files.createTempDirectory("test-health-malformed-");
        try {
            Path fragments = Files.createDirectory(root.resolve("fragments"));
            Path report = root.resolve("aggregate.json");
            String invocation = "current";
            Files.writeString(fragments.resolve("valid.json"),
                "{\"invocationToken\":\"current\",\"taskPath\":\":test\",\"executionStatus\":\"completed\"}");
            TestHealthAggregateAction.aggregate(fragments.toFile(), report.toFile(), List.of(":test"), invocation);
            equal(true, Files.isRegularFile(report));

            for (String invalid : List.of(
                    "",
                    "{}",
                    "{\"invocationToken\":\"current\",\"taskPath\":\":test\",\"executionStatus\":\"completed\",\"unfinished\":",
                    "{\"nested\":{\"invocationToken\":\"current\",\"taskPath\":\":test\",\"executionStatus\":\"completed\"}}")) {
                Files.writeString(fragments.resolve("malformed.json"), invalid);
                try {
                    TestHealthAggregateAction.aggregate(fragments.toFile(), report.toFile(), List.of(":test"), invocation);
                    throw new AssertionError("The aggregator accepted a malformed fragment");
                } catch (IllegalArgumentException expected) {
                    equal(true, expected.getMessage().contains("Malformed test-health fragment"));
                }
                if (Files.exists(report)) throw new AssertionError("Malformed input left the old aggregate visible");
            }

            Path extra = fragments.resolve("malformed.json");
            String valid = Files.readString(fragments.resolve("valid.json"));
            Files.writeString(extra, valid.replace(":test", ":unknown"));
            try {
                TestHealthAggregateAction.aggregate(fragments.toFile(), report.toFile(), List.of(":test"), invocation);
                throw new AssertionError("Unknown task appeared in a fresh aggregate");
            } catch (IllegalArgumentException expected) {
                equal(true, expected.getMessage().contains(":unknown"));
            }
            equal(false, Files.exists(report));

            Files.writeString(extra, valid);
            TestHealthAggregateAction.aggregate(fragments.toFile(), report.toFile(), List.of(":test"), invocation);
            equal(2L, Files.readString(report).lines().filter(line -> line.contains("\"executionStatus\"")).count());

            int maxBytes = 8 * 1024 * 1024;
            String exact = valid + " ".repeat(maxBytes - valid.length());
            Files.writeString(extra, exact);
            TestHealthAggregateAction.aggregate(fragments.toFile(), report.toFile(), List.of(":test"), invocation);
            equal(2L, Files.readString(report).lines().filter(line -> line.contains("\"executionStatus\"")).count());

            Files.writeString(extra, exact + " ");
            try {
                TestHealthAggregateAction.aggregate(fragments.toFile(), report.toFile(), List.of(":test"), invocation);
                throw new AssertionError("An oversized test-health fragment was accepted");
            } catch (IllegalArgumentException expected) {
                equal(true, expected.getMessage().contains("exceeds 8388608 bytes"));
                equal(true, expected.getMessage().contains(extra.getFileName().toString()));
            }
            equal(false, Files.exists(report));

            Files.write(extra, new byte[] {(byte) 0xC3, 0x28});
            try {
                TestHealthAggregateAction.aggregate(fragments.toFile(), report.toFile(), List.of(":test"), invocation);
                throw new AssertionError("Invalid UTF-8 test-health fragment was accepted");
            } catch (IllegalArgumentException expected) {
                equal(true, expected.getMessage().contains("invalid UTF-8"));
                equal(true, expected.getMessage().contains(extra.getFileName().toString()));
            }
            equal(false, Files.exists(report));
        } finally {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }

    private static void verifyRelocatedCache() throws Exception {
        Path fixtures = Files.createTempDirectory("test-health-relocation-");
        Path sharedCache = fixtures.resolve("cache");
        Path second = null;
        for (String checkout : List.of("first", "second")) {
            Path project = Files.createDirectory(fixtures.resolve(checkout));
            Files.writeString(project.resolve("settings.gradle"), "rootProject.name='relocated-health'\nbuildCache { local { directory = file('" + sharedCache + "') } }\n");
            Files.writeString(project.resolve("build.gradle"), """
                plugins { id 'java'; id 'io.mazewall.test-health' }
                repositories { mavenCentral() }
                dependencies {
                    testImplementation 'org.junit.jupiter:junit-jupiter:5.10.2'
                    testRuntimeOnly 'org.junit.platform:junit-platform-launcher:1.10.2'
                }
                tasks.withType(Test).configureEach { useJUnitPlatform() }
                ['integrationTest', 'integrationTestFreshJvm'].each { name ->
                    tasks.register(name, Test) {
                        testClassesDirs = sourceSets.test.output.classesDirs
                        classpath = sourceSets.test.runtimeClasspath
                    }
                }
                """);
            write(project, "src/test/java/fixture/FirstTest.java", testSource("FirstTest"));
            BuildResult result = run(project, "test", "aggregateTestHealth", "--build-cache", "--max-workers=1");
            equal(checkout.equals("first") ? TaskOutcome.SUCCESS : TaskOutcome.FROM_CACHE, result.task(":test").getOutcome());
            if (checkout.equals("second")) second = project;
        }
        Path project = java.util.Objects.requireNonNull(second);
        Path report = project.resolve("build/reports/test-health/test-tier-health.json");
        String cached = Files.readString(report);
        equal(true, cached.matches("(?s).*\\\"freshForks\\\"\\s*:\\s*\\[\\s*].*"));
        equal(true, cached.matches("(?s).*\\\"currentTasks\\\"\\s*:\\s*\\[\\s*].*"));
        equal(true, cached.contains("\":test\""));
        run(project, "test", "--max-workers=1");
        if (Files.exists(report)) throw new AssertionError("A direct test kept the old health summary");
        run(project, "check", "--max-workers=1");
        equal(true, Files.readString(report).contains("\"currentTasks\""));

        var kernelArguments = new String[] {
            "test", "integrationTest", "integrationTestFreshJvm", "aggregateTestHealth", "--build-cache", "--max-workers=1"
        };
        assertFreshKernelResults(run(project, kernelArguments));
        assertReusedKernelResults(run(project, kernelArguments));
        for (String task : List.of("integrationTest", "integrationTestFreshJvm")) {
            for (String location : List.of("build/test-results/", "build/reports/tests/")) {
                try (var paths = Files.walk(project.resolve(location + task))) {
                    for (Path path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(path);
                }
            }
        }
        assertFreshKernelResults(run(project, kernelArguments));
        String fresh = Files.readString(report);
        equal(true, fresh.contains("\"currentTasks\": [\":integrationTest\", \":integrationTestFreshJvm\"]"));
        equal(true, fresh.contains("\"executionStatus\":\"completed\""));
        System.out.println("TEST_HEALTH_RELOCATION_OK cached host results are not fresh forks; integration tasks are never restored from cache and unchanged environment reuses local results");
    }

    private static void assertFreshKernelResults(BuildResult result) {
        equal(TaskOutcome.UP_TO_DATE, result.task(":test").getOutcome());
        equal(TaskOutcome.SUCCESS, result.task(":integrationTest").getOutcome());
        equal(TaskOutcome.SUCCESS, result.task(":integrationTestFreshJvm").getOutcome());
    }

    private static void assertReusedKernelResults(BuildResult result) {
        equal(TaskOutcome.UP_TO_DATE, result.task(":test").getOutcome());
        equal(TaskOutcome.UP_TO_DATE, result.task(":integrationTest").getOutcome());
        equal(TaskOutcome.UP_TO_DATE, result.task(":integrationTestFreshJvm").getOutcome());
    }

    private static BuildResult run(Path root, String... arguments) {
        var env = new java.util.HashMap<>(System.getenv());
        env.remove("CI");
        env.remove("GITHUB_ACTIONS");
        return GradleRunner.create()
            .withProjectDir(root.toFile())
            .withPluginClasspath(pluginClasspath())
            .withEnvironment(env)
            .withArguments(arguments)
            .forwardOutput()
            .build();
    }

    static List<java.io.File> pluginClasspath() {
        var entries = new ArrayList<java.io.File>();
        for (String entry : System.getProperty("java.class.path").split(java.io.File.pathSeparator)) {
            if (entry.contains("buildSrc/build/classes/java/main") || entry.contains("buildSrc/build/resources/main")) {
                entries.add(new java.io.File(entry));
            }
        }
        if (entries.isEmpty()) {
            try {
                entries.add(Path.of(TestHealthPlugin.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toFile());
            } catch (Exception failure) {
                throw new AssertionError("Cannot locate test-health plugin classpath", failure);
            }
        }
        return List.copyOf(entries);
    }

    private static String testSource(String name) {
        return """
            package fixture;
            import java.nio.file.*;
            import org.junit.jupiter.api.Test;
            public class %s {
                @Test void writesForkEvidence() throws Exception {
                    String directory = System.getProperty("io.mazewall.testHealth.fragmentDir");
                    String taskPath = System.getProperty("io.mazewall.testHealth.taskPath");
                    String invocationToken = System.getProperty("io.mazewall.testHealth.invocationToken");
                    String task = System.getProperty("io.mazewall.testHealth.task");
                    Path target = Path.of(directory, task + "-" + ProcessHandle.current().pid() + "-%s.json");
                    Files.createDirectories(target.getParent());
                    Files.writeString(target, "{\\\"invocationToken\\\":\\\"" + invocationToken
                        + "\\\",\\\"module\\\":\\\":\\\",\\\"task\\\":\\\"" + task
                        + "\\\",\\\"taskPath\\\":\\\"" + taskPath + "\\\",\\\"fork\\\":\\\""
                        + ProcessHandle.current().pid() + "\\\",\\\"executionStatus\\\":\\\"completed\\\"}");
                }
            }
            """.formatted(name, name);
    }

    private static void write(Path root, String relative, String value) throws Exception {
        Path target = root.resolve(relative);
        Files.createDirectories(target.getParent());
        Files.writeString(target, value, StandardCharsets.UTF_8);
    }

    private static void equal(Object expected, Object actual) {
        if (!expected.equals(actual)) throw new AssertionError("Expected " + expected + ", got " + actual);
    }
}
