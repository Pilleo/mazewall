package io.mazewall.sbob.maven;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@Tag("sbob-maven-consumer")
class SbobMavenPluginFunctionalTest {
    @TempDir
    Path tempDir;

    @Test
    void runsOfflineXrayAndXrayDiffAgainstPublishedPlugin() throws Exception {
        String mavenRepo = requiredProperty("sbob.maven.repo");
        String cliJar = requiredProperty("sbob.cli.jar");
        String java25Home = requiredProperty("sbob.java25.home");
        String pluginVersion = requiredProperty("sbob.plugin.version");
        String mavenExecutable = System.getProperty("sbob.maven.executable", "/usr/share/maven/bin/mvn");

        Path projectDir = tempDir.resolve("consumer");
        Files.createDirectories(projectDir);
        Files.writeString(
                projectDir.resolve("pom.xml"),
                "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n"
                        + "  <modelVersion>4.0.0</modelVersion>\n"
                        + "  <groupId>com.example</groupId>\n"
                        + "  <artifactId>sbob-maven-consumer</artifactId>\n"
                        + "  <version>1.0.0</version>\n"
                        + "  <packaging>pom</packaging>\n"
                        + "</project>\n",
                StandardCharsets.UTF_8);

        Path safeJar = buildSingleClassJar(
                projectDir.resolve("safe.jar"),
                "com/example/SafeApp.java",
                "com/example/SafeApp.class",
                "package com.example;\npublic final class SafeApp { public String hello() { return \"ok\"; } }\n");
        Path escalatedJar = buildSingleClassJar(
                projectDir.resolve("escalated.jar"),
                "com/example/EscalatedApp.java",
                "com/example/EscalatedApp.class",
                "package com.example;\npublic final class EscalatedApp {\n"
                        + "  public Process run() throws Exception { return Runtime.getRuntime().exec(\"echo hi\"); }\n"
                        + "}\n");

        Path settingsXml = projectDir.resolve("settings.xml");
        String repoUri = escapeXml(Path.of(mavenRepo).toUri().toASCIIString());
        Files.writeString(
                settingsXml,
                "<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\">\n"
                        + "  <mirrors>\n"
                        + "    <mirror>\n"
                        + "      <id>sbob-consumer-only</id>\n"
                        + "      <mirrorOf>*</mirrorOf>\n"
                        + "      <url>" + repoUri + "</url>\n"
                        + "    </mirror>\n"
                        + "  </mirrors>\n"
                        + "  <profiles>\n"
                        + "    <profile>\n"
                        + "      <id>sbob-consumer</id>\n"
                        + "      <pluginRepositories>\n"
                        + "        <pluginRepository>\n"
                        + "          <id>sbob-consumer-only</id>\n"
                        + "          <url>" + repoUri + "</url>\n"
                        + "          <snapshots><enabled>true</enabled></snapshots>\n"
                        + "          <releases><enabled>true</enabled></releases>\n"
                        + "        </pluginRepository>\n"
                        + "      </pluginRepositories>\n"
                        + "    </profile>\n"
                        + "  </profiles>\n"
                        + "  <activeProfiles>\n"
                        + "    <activeProfile>sbob-consumer</activeProfile>\n"
                        + "  </activeProfiles>\n"
                        + "</settings>\n",
                StandardCharsets.UTF_8);
        Path localCache = tempDir.resolve("m2-local");
        Files.createDirectories(localCache);

        Path sarifFile = projectDir.resolve("target/sbob/xray/xray-report.sarif");
        String pluginGoalPrefix = "io.mazewall.sbob:sbob-maven-plugin:" + pluginVersion + ":";

        MvnResult xrayResult = runMaven(
                mavenExecutable,
                projectDir,
                List.of(
                        "-B",
                        "-s", settingsXml.toString(),
                        "-Dmaven.repo.local=" + localCache,
                        pluginGoalPrefix + "xray",
                        "-Dsbob.cliJar=" + cliJar,
                        "-Dsbob.javaHome=" + java25Home,
                        "-Dsbob.targetJar=" + safeJar,
                        "-Dsbob.sarifReportFile=" + sarifFile));
        assertEquals(0, xrayResult.exitCode(), "xray failed:\n" + xrayResult.output());
        assertNonEmpty(projectDir.resolve("target/sbob/xray/xray-report.json"));
        assertNonEmpty(projectDir.resolve("target/sbob/xray/xray-report.md"));
        assertNonEmpty(projectDir.resolve("target/sbob/xray/xray-report.html"));
        assertNonEmpty(sarifFile);

        Path baseline = projectDir.resolve("sbob-xray-baseline.json");
        MvnResult bootstrapResult = runMaven(
                mavenExecutable,
                projectDir,
                List.of(
                        "-B",
                        "-s", settingsXml.toString(),
                        "-Dmaven.repo.local=" + localCache,
                        pluginGoalPrefix + "xray-diff",
                        "-Dsbob.cliJar=" + cliJar,
                        "-Dsbob.javaHome=" + java25Home,
                        "-Dsbob.baselineFile=" + baseline,
                        "-Dsbob.targetJar=" + safeJar,
                        "-Dsbob.updateBaseline=true"));
        assertEquals(0, bootstrapResult.exitCode(), "baseline bootstrap failed:\n" + bootstrapResult.output());
        assertNonEmpty(baseline);

        MvnResult escalationResult = runMaven(
                mavenExecutable,
                projectDir,
                List.of(
                        "-B",
                        "-s", settingsXml.toString(),
                        "-Dmaven.repo.local=" + localCache,
                        pluginGoalPrefix + "xray-diff",
                        "-Dsbob.cliJar=" + cliJar,
                        "-Dsbob.javaHome=" + java25Home,
                        "-Dsbob.baselineFile=" + baseline,
                        "-Dsbob.targetJar=" + escalatedJar,
                        "-Dsbob.failOnEscalation=true"));
        assertNotEquals(0, escalationResult.exitCode(), "Expected escalation failure:\n" + escalationResult.output());
        assertTrue(escalationResult.output().contains("exit code 14") || escalationResult.output().toLowerCase().contains("escalat"),
                "Expected escalation diagnostic in Maven output:\n" + escalationResult.output());
    }

    private static String escapeXml(String raw) {
        return raw.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private Path buildSingleClassJar(Path jarPath, String sourceRel, String classRel, String sourceCode) throws IOException {
        Path work = Files.createTempDirectory(tempDir, "javac-");
        Path sourceFile = work.resolve(sourceRel);
        Files.createDirectories(sourceFile.getParent());
        Files.writeString(sourceFile, sourceCode, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertTrue(compiler != null, "System JavaCompiler is required for functional test fixture");
        int rc = compiler.run(null, null, null, "--release", "17", "-d", work.toString(), sourceFile.toString());
        assertEquals(0, rc, "Failed compiling fixture " + sourceRel);
        Path classFile = work.resolve(classRel);
        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(jarPath));
                InputStream in = Files.newInputStream(classFile)) {
            jos.putNextEntry(new JarEntry(classRel));
            in.transferTo(jos);
            jos.closeEntry();
        }
        return jarPath;
    }

    private static MvnResult runMaven(String executable, Path workDir, List<String> args) throws IOException, InterruptedException {
        List<String> command = new java.util.ArrayList<>(args.size() + 1);
        command.add(executable);
        command.addAll(args);
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.directory(workDir.toFile());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output;
        try (InputStream in = process.getInputStream()) {
            output = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        int exitCode = process.waitFor();
        return new MvnResult(exitCode, output);
    }

    private static void assertNonEmpty(Path path) throws IOException {
        assertTrue(Files.isRegularFile(path), "Missing expected file: " + path);
        assertTrue(Files.size(path) > 0L, "Expected non-empty file: " + path);
    }

    private static String requiredProperty(String name) {
        String value = System.getProperty(name);
        assertTrue(value != null && !value.isBlank(), "Missing required system property: " + name);
        return value;
    }

    private record MvnResult(int exitCode, String output) {}
}
