package dev.mazewall.sbob.maven;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.mazewall.sbob.maven.internal.SbobCliProcessRunner;
import dev.mazewall.sbob.maven.internal.SbobCliRuntimeResolver;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.artifact.DefaultArtifact;
import org.apache.maven.artifact.handler.DefaultArtifactHandler;
import org.apache.maven.model.Build;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.plugin.logging.Log;
import org.apache.maven.project.MavenProject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SbobMavenMojosTest {
    @TempDir
    Path tempDir;

    @Test
    void skipTrueDoesNotInvokeResolverOrProcess() throws Exception {
        List<List<String>> captured = new ArrayList<>();
        SbobXrayMojo mojo = new TestXrayMojo(captured, 0);
        mojo.skip = true;
        mojo.execute();
        assertTrue(captured.isEmpty());
    }

    @Test
    void xrayMojoBuildsClasspathFileAndDefaultOutputs() throws Exception {
        List<List<String>> captured = new ArrayList<>();
        SbobXrayMojo mojo = new TestXrayMojo(captured, 0);
        mojo.project = createProjectWithArtifacts();
        mojo.entryClass = "com.example.App";
        mojo.appPackages = "com.example, org.example.sub\n";
        mojo.extraSinks = "sinks1.tsv,sinks2.tsv";
        mojo.maxWitnesses = 5;
        mojo.targetJdkHome = tempDir.resolve("jdk").toFile();
        mojo.allowPartial = true;
        mojo.sarifReportFile = tempDir.resolve("xray.sarif").toFile();
        mojo.textReportFile = tempDir.resolve("xray.txt").toFile();

        mojo.execute();
        assertEquals(1, captured.size());
        List<String> cmd = captured.get(0);
        assertEquals(List.of("/fake/sbob", "xray"), cmd.subList(0, 2));
        assertTrue(cmd.contains("--classpath-file"));
        assertTrue(cmd.contains("--allow-partial"));
        assertTrue(cmd.contains("--entry-class"));
        assertTrue(cmd.contains("com.example.App"));
        assertTrue(cmd.contains("com.example"));
        assertTrue(cmd.contains("org.example.sub"));
        assertTrue(cmd.contains("--extra-sinks"));
        assertTrue(cmd.contains("sinks1.tsv"));
        assertTrue(cmd.contains("--max-witnesses"));
        assertTrue(cmd.contains("5"));
        assertTrue(cmd.contains("--target-jdk-home"));
        assertTrue(cmd.contains("--sarif-out"));
        assertTrue(cmd.contains("--text-out"));
        assertTrue(cmd.stream().anyMatch(s -> s.endsWith("xray-report.json")));
        assertTrue(cmd.stream().anyMatch(s -> s.endsWith("xray-report.md")));
        assertTrue(cmd.stream().anyMatch(s -> s.endsWith("xray-report.html")));

        Path cpFile = tempDir.resolve("target/sbob/xray/classpath.txt");
        String cpContent = Files.readString(cpFile);
        assertTrue(cpContent.startsWith("# subject=com.example:demo\n"));
        assertTrue(cpContent.contains("app.jar"));
        assertTrue(cpContent.contains("compile-dep.jar"));
        assertTrue(cpContent.contains("runtime-dep.jar"));
        assertFalse(cpContent.contains("test-dep.jar"));
    }

    @Test
    void xrayMojoValidatesMutualExclusionAndExplicitTargets() throws Exception {
        List<List<String>> captured = new ArrayList<>();
        SbobXrayMojo mojo = new TestXrayMojo(captured, 0);
        mojo.targetJar = tempDir.resolve("a.jar").toFile();
        mojo.gav = "g:a:1.0.0";
        assertThrows(MojoExecutionException.class, mojo::execute);

        mojo.gav = null;
        mojo.maxWitnesses = -1;
        assertThrows(MojoExecutionException.class, mojo::execute);

        mojo.maxWitnesses = null;
        mojo.execute();
        assertTrue(captured.get(0).contains("--jar"));

        mojo.targetJar = null;
        mojo.targetDir = tempDir.toFile();
        mojo.execute();
        assertTrue(captured.get(1).contains("--dir"));

        mojo.targetDir = null;
        mojo.image = tempDir.resolve("img.tar").toFile();
        mojo.execute();
        assertTrue(captured.get(2).contains("--image"));

        mojo.image = null;
        mojo.gav = "com.google.code.gson:gson:2.11.0";
        mojo.execute();
        assertTrue(captured.get(3).contains("--gav"));
    }

    @Test
    void xrayDiffMojoChecksFlagsAndBuildsArguments() throws Exception {
        List<List<String>> captured = new ArrayList<>();
        SbobXrayDiffMojo mojo = new TestDiffMojo(captured, 0);
        mojo.project = createProjectWithArtifacts();
        mojo.updateBaseline = true;
        mojo.failOnEscalation = true;
        assertThrows(MojoExecutionException.class, mojo::execute);

        mojo.updateBaseline = false;
        mojo.targetJar = tempDir.resolve("a.jar").toFile();
        mojo.candidateFile = tempDir.resolve("cand.json").toFile();
        assertThrows(MojoExecutionException.class, mojo::execute);

        mojo.targetJar = null;
        mojo.policyFile = tempDir.resolve("policy.yaml").toFile();
        mojo.diffSarifFile = tempDir.resolve("diff.sarif").toFile();
        mojo.diffTextFile = tempDir.resolve("diff.txt").toFile();
        mojo.githubSummaryFile = tempDir.resolve("summary.md").toFile();
        mojo.writeCandidateFile = tempDir.resolve("raw-cand.json").toFile();
        mojo.execute();
        List<String> cmd = captured.get(0);
        assertEquals("xray-diff", cmd.get(1));
        assertTrue(cmd.contains("--baseline"));
        assertTrue(cmd.contains("--candidate"));
        assertTrue(cmd.contains("--policy"));
        assertTrue(cmd.contains("--fail-on-escalation"));
        assertTrue(cmd.contains("--sarif-out"));
        assertTrue(cmd.contains("--text-out"));
        assertTrue(cmd.contains("--github-summary"));
        assertTrue(cmd.contains("--write-candidate"));
        assertTrue(cmd.stream().anyMatch(s -> s.endsWith("xray-diff.html")));
    }

    @Test
    void xrayCompareMojoRoutesReportsJarsAndGavsAndChecksMinimum() throws Exception {
        List<List<String>> captured = new ArrayList<>();
        SbobXrayCompareMojo mojo = new TestCompareMojo(captured, 0);
        mojo.compareTargets = "only-one.jar";
        assertThrows(MojoExecutionException.class, mojo::execute);

        mojo.compareTargets = "a.json\nb.jar";
        mojo.compareGavs = "com.google.code.gson:gson:2.11.0";
        mojo.compareTextFile = tempDir.resolve("cmp.txt").toFile();
        mojo.execute();
        List<String> cmd = captured.get(0);
        assertEquals("xray-compare", cmd.get(1));
        assertTrue(cmd.contains("--report"));
        assertTrue(cmd.contains("a.json"));
        assertTrue(cmd.contains("--jar"));
        assertTrue(cmd.contains("b.jar"));
        assertTrue(cmd.contains("--gav"));
        assertTrue(cmd.contains("com.google.code.gson:gson:2.11.0"));
        assertTrue(cmd.contains("--text-out"));
        assertTrue(cmd.stream().anyMatch(s -> s.endsWith("xray-compare.html")));
    }

    @Test
    void mapsExitCodesDeterministically() {
        assertThrows(MojoFailureException.class, () -> AbstractSbobXrayMojo.mapExitCode(14, "xray-diff", "escalated"));
        assertThrows(MojoFailureException.class, () -> AbstractSbobXrayMojo.mapExitCode(21, "xray", "partial"));
        assertThrows(MojoExecutionException.class, () -> AbstractSbobXrayMojo.mapExitCode(18, "xray", "bad config"));
        assertThrows(MojoExecutionException.class, () -> AbstractSbobXrayMojo.mapExitCode(2, "xray", ""));
    }

    @Test
    void processRunnerCapturesStdoutAndStderr() throws IOException {
        Path script = tempDir.resolve("echo.sh");
        Files.writeString(script, "#!/bin/sh\necho hello-out\necho hello-err >&2\nexit 0\n");
        script.toFile().setExecutable(true);
        Log log = new org.apache.maven.plugin.logging.SystemStreamLog();
        SbobCliProcessRunner.ProcessResult result = new SbobCliProcessRunner()
                .run(List.of(script.toString()), tempDir, log);
        assertEquals(0, result.exitCode());
        assertEquals("hello-out", result.stdoutTail());
        assertEquals("hello-err", result.stderrTail());
    }

    @Test
    void xrayDiffMojoCoversAllCandidateSelectionsAndClasspathFallback() throws Exception {
        List<List<String>> captured = new ArrayList<>();
        SbobXrayDiffMojo mojo = new TestDiffMojo(captured, 0);
        Path targetDir = tempDir.resolve("diff-target");
        Path classesDir = targetDir.resolve("classes");
        Files.createDirectories(classesDir);
        MavenProject project = new MavenProject();
        project.setGroupId("com.example\n");
        project.setArtifactId("diff-app\t");
        Build build = new Build();
        build.setDirectory(targetDir.toString());
        build.setOutputDirectory(classesDir.toString());
        project.setBuild(build);
        mojo.project = project;

        // Default runtime classpath fallback with outputDirectory and control-char header sanitization
        mojo.updateBaseline = true;
        mojo.execute();
        List<String> cpCmd = captured.get(0);
        assertTrue(cpCmd.contains("--classpath-file"));
        assertTrue(cpCmd.contains("--update-baseline"));
        String cpText = Files.readString(targetDir.resolve("sbob/xray/classpath.txt"));
        assertTrue(cpText.startsWith("# subject=com.example :diff-app\n"));
        assertTrue(cpText.contains(classesDir.toAbsolutePath().normalize().toString()));

        // Explicit targetDir, image, gav
        mojo.updateBaseline = false;
        mojo.targetDir = tempDir.toFile();
        mojo.execute();
        assertTrue(captured.get(1).contains("--dir"));

        mojo.targetDir = null;
        mojo.image = tempDir.resolve("img.tar").toFile();
        mojo.execute();
        assertTrue(captured.get(2).contains("--image"));

        mojo.image = null;
        mojo.gav = "org.example:lib:1.0";
        mojo.execute();
        assertTrue(captured.get(3).contains("--gav"));

        // Explicit targetJar alone, and mutual exclusion between targetJar and gav
        mojo.gav = null;
        mojo.targetJar = tempDir.resolve("cand.jar").toFile();
        mojo.execute();
        assertTrue(captured.get(4).contains("--jar"));

        mojo.gav = "org.example:lib:1.0";
        assertThrows(MojoExecutionException.class, mojo::execute);
    }

    @Test
    void writeRuntimeClasspathFileRejectsSymlinkAndFiltersMissingArtifacts() throws Exception {
        Path targetDir = tempDir.resolve("sym-target");
        Path cpDir = targetDir.resolve("sbob/xray");
        Files.createDirectories(cpDir);
        Path realFile = touchFile(tempDir.resolve("real.txt"));
        Files.createSymbolicLink(cpDir.resolve("classpath.txt"), realFile);

        List<List<String>> captured = new ArrayList<>();
        SbobXrayMojo mojo = new TestXrayMojo(captured, 0);
        MavenProject project = new MavenProject();
        Build build = new Build();
        build.setDirectory(targetDir.toString());
        project.setBuild(build);
        mojo.project = project;
        assertThrows(MojoExecutionException.class, mojo::execute);

        Files.delete(cpDir.resolve("classpath.txt"));
        Path danglingTarget = tempDir.resolve("must-not-exist.txt");
        Files.createSymbolicLink(cpDir.resolve("classpath.txt"), danglingTarget);
        assertThrows(MojoExecutionException.class, mojo::execute);
        assertFalse(Files.exists(danglingTarget));

        Files.delete(cpDir.resolve("classpath.txt"));
        Files.delete(cpDir);
        Path outsideParent = Files.createDirectories(tempDir.resolve("outside-cp-parent"));
        Files.createSymbolicLink(cpDir, outsideParent);
        assertThrows(MojoExecutionException.class, mojo::execute);
        assertFalse(Files.exists(outsideParent.resolve("classpath.txt")));

        Files.delete(cpDir);
        Files.createDirectories(cpDir);
        Path sbobDir = targetDir.resolve("sbob");
        Files.delete(cpDir);
        Files.delete(sbobDir);
        Files.createSymbolicLink(sbobDir, outsideParent);
        assertThrows(MojoExecutionException.class, mojo::execute);
        assertFalse(Files.exists(outsideParent.resolve("xray/classpath.txt")));

        Files.delete(sbobDir);
        Files.createDirectories(cpDir);
        Set<Artifact> artifacts = new LinkedHashSet<>();
        artifacts.add(null);
        artifacts.add(artifact("org.x", "no-file", "1.0", "compile", null));
        artifacts.add(artifact("org.y", "missing", "1.0", "runtime", tempDir.resolve("nope.jar").toFile()));
        project.setArtifacts(artifacts);
        mojo.execute();
        assertTrue(captured.get(0).contains("--classpath-file"));
        assertEquals(0, AbstractSbobXrayMojo.splitList("  , \n ").size());
    }

    @Test
    void writeRuntimeClasspathFileSkipsDanglingSymlinkAndRejectsNewlinePath() throws Exception {
        Path targetDir = tempDir.resolve("nl-target");
        Files.createDirectories(targetDir);
        Path dangling = targetDir.resolve("dangling.jar");
        Files.createSymbolicLink(dangling, tempDir.resolve("does-not-exist.jar"));
        Path depDir = targetDir.resolve("dep-classes");
        Files.createDirectories(depDir);

        List<List<String>> captured = new ArrayList<>();
        SbobXrayMojo mojo = new TestXrayMojo(captured, 0);
        MavenProject project = new MavenProject();
        Build build = new Build();
        build.setDirectory(targetDir.toString());
        project.setBuild(build);
        Set<Artifact> artifacts = new LinkedHashSet<>();
        artifacts.add(artifact("org.x", "dangling", "1.0", "compile", dangling.toFile()));
        artifacts.add(artifact("org.y", "dir", "1.0", "runtime", depDir.toFile()));
        project.setArtifacts(artifacts);
        mojo.project = project;
        mojo.execute();

        String cpText = Files.readString(targetDir.resolve("sbob/xray/classpath.txt"));
        assertFalse(cpText.contains("dangling.jar"));
        assertTrue(cpText.contains("dep-classes"));

        Path newlineJar = touchFile(targetDir.resolve("bad\nname.jar"));
        Set<Artifact> nlArtifacts = new LinkedHashSet<>();
        nlArtifacts.add(artifact("org.z", "nl", "1.0", "compile", newlineJar.toFile()));
        project.setArtifacts(nlArtifacts);
        assertThrows(MojoExecutionException.class, mojo::execute);
    }

    private MavenProject createProjectWithArtifacts() throws IOException {
        Path targetDir = tempDir.resolve("target");
        Files.createDirectories(targetDir);
        Path appJar = touchFile(targetDir.resolve("app.jar"));
        Path compileDep = touchFile(tempDir.resolve("compile-dep.jar"));
        Path runtimeDep = touchFile(tempDir.resolve("runtime-dep.jar"));
        Path testDep = touchFile(tempDir.resolve("test-dep.jar"));

        MavenProject project = new MavenProject();
        project.setGroupId("com.example");
        project.setArtifactId("demo");
        project.setVersion("1.0.0");
        project.setFile(tempDir.resolve("pom.xml").toFile());
        Build build = new Build();
        build.setDirectory(targetDir.toString());
        build.setOutputDirectory(targetDir.resolve("classes").toString());
        project.setBuild(build);
        project.setArtifact(artifact("com.example", "demo", "1.0.0", "compile", appJar.toFile()));

        Set<Artifact> deps = new LinkedHashSet<>();
        deps.add(artifact("org.a", "c", "1.0", "compile", compileDep.toFile()));
        deps.add(artifact("org.b", "r", "1.0", "runtime", runtimeDep.toFile()));
        deps.add(artifact("org.c", "t", "1.0", "test", testDep.toFile()));
        project.setArtifacts(deps);
        return project;
    }

    private static Artifact artifact(String g, String a, String v, String scope, File file) {
        DefaultArtifact artifact = new DefaultArtifact(g, a, v, scope, "jar", null, new DefaultArtifactHandler("jar"));
        artifact.setFile(file);
        return artifact;
    }

    private static Path touchFile(Path path) throws IOException {
        Files.createDirectories(path.getParent());
        Files.writeString(path, "x");
        return path;
    }

    private static final class TestXrayMojo extends SbobXrayMojo {
        private final List<List<String>> captured;
        private final int exitCode;

        TestXrayMojo(List<List<String>> captured, int exitCode) {
            this.captured = captured;
            this.exitCode = exitCode;
        }

        @Override
        protected SbobCliRuntimeResolver.ResolvedCliCommand resolveCliCommand() {
            return new SbobCliRuntimeResolver.ResolvedCliCommand(List.of("/fake/sbob"), "fake");
        }

        @Override
        protected SbobCliProcessRunner createProcessRunner() {
            return fakeRunner(captured, exitCode);
        }
    }

    private static final class TestDiffMojo extends SbobXrayDiffMojo {
        private final List<List<String>> captured;
        private final int exitCode;

        TestDiffMojo(List<List<String>> captured, int exitCode) {
            this.captured = captured;
            this.exitCode = exitCode;
        }

        @Override
        protected SbobCliRuntimeResolver.ResolvedCliCommand resolveCliCommand() {
            return new SbobCliRuntimeResolver.ResolvedCliCommand(List.of("/fake/sbob"), "fake");
        }

        @Override
        protected SbobCliProcessRunner createProcessRunner() {
            return fakeRunner(captured, exitCode);
        }
    }

    private static final class TestCompareMojo extends SbobXrayCompareMojo {
        private final List<List<String>> captured;
        private final int exitCode;

        TestCompareMojo(List<List<String>> captured, int exitCode) {
            this.captured = captured;
            this.exitCode = exitCode;
        }

        @Override
        protected SbobCliRuntimeResolver.ResolvedCliCommand resolveCliCommand() {
            return new SbobCliRuntimeResolver.ResolvedCliCommand(List.of("/fake/sbob"), "fake");
        }

        @Override
        protected SbobCliProcessRunner createProcessRunner() {
            return fakeRunner(captured, exitCode);
        }
    }

    @Test
    void xrayAggregateMojoDiscoversReactorReportsValidatesPathsAndPassesCycloneDx() throws Exception {
        List<List<String>> captured = new ArrayList<>();
        SbobXrayAggregateMojo mojo = new TestAggregateMojo(captured, 0);
        Path rootDir = Files.createDirectories(tempDir.resolve("reactor-root"));
        Path modADir = Files.createDirectories(rootDir.resolve("mod-a"));
        Path modBDir = Files.createDirectories(rootDir.resolve("mod-b"));
        Path repA = Files.createDirectories(modADir.resolve("target/sbob/xray")).resolve("xray-report.json");
        Path repB = Files.createDirectories(modBDir.resolve("target/sbob/xray")).resolve("xray-report.json");
        Files.writeString(repA, "{}");
        Files.writeString(repB, "{}");

        MavenProject root = new MavenProject();
        root.setGroupId("com.example");
        root.setArtifactId("reactor");
        root.setFile(rootDir.resolve("pom.xml").toFile());
        Build rootBuild = new Build();
        rootBuild.setDirectory(rootDir.resolve("target").toString());
        root.setBuild(rootBuild);

        MavenProject modA = new MavenProject();
        modA.setFile(modADir.resolve("pom.xml").toFile());
        Build buildA = new Build();
        buildA.setDirectory(modADir.resolve("target").toString());
        modA.setBuild(buildA);

        MavenProject modB = new MavenProject();
        modB.setFile(modBDir.resolve("pom.xml").toFile());
        Build buildB = new Build();
        buildB.setDirectory(modBDir.resolve("target").toString());
        modB.setBuild(buildB);

        mojo.project = root;
        mojo.reactorProjects = List.of(root, modA, modB);
        mojo.aggregateCycloneDxFile = rootDir.resolve("target/sbob/xray/agg.cdx.json").toFile();
        mojo.aggregateSarifFile = rootDir.resolve("target/sbob/xray/agg.sarif").toFile();
        mojo.execute();

        assertEquals(1, captured.size());
        List<String> cmd = captured.get(0);
        assertEquals(List.of("/fake/sbob", "xray-aggregate", "--subject=com.example:reactor"), cmd.subList(0, 3));
        assertTrue(cmd.contains(repA.toAbsolutePath().normalize().toString()));
        assertTrue(cmd.contains(repB.toAbsolutePath().normalize().toString()));
        assertTrue(cmd.contains("--cyclonedx-out"));
        assertTrue(cmd.contains("--sarif-out"));

        SbobXrayAggregateMojo escapeMojo = new TestAggregateMojo(captured, 0);
        escapeMojo.reactorProjects = List.of(modA);
        escapeMojo.moduleReportRelativePath = "../outside.json";
        assertThrows(MojoExecutionException.class, escapeMojo::execute);

        SbobXrayAggregateMojo emptyMojo = new TestAggregateMojo(captured, 0);
        emptyMojo.reactorProjects = List.of(root);
        assertThrows(MojoExecutionException.class, emptyMojo::execute);

        Path symlinkReport = modADir.resolve("symlink-report.json");
        Files.createSymbolicLink(symlinkReport, repA);
        SbobXrayAggregateMojo symlinkMojo = new TestAggregateMojo(captured, 0);
        symlinkMojo.reportFiles = symlinkReport.toString();
        assertThrows(MojoExecutionException.class, symlinkMojo::execute);

        Path realSub = Files.createDirectories(modADir.resolve("real-sub"));
        Files.writeString(realSub.resolve("xray-report.json"), "{}");
        Files.createSymbolicLink(modADir.resolve("link-sub"), realSub);
        SbobXrayAggregateMojo intermediateSymMojo = new TestAggregateMojo(captured, 0);
        intermediateSymMojo.reactorProjects = List.of(modA);
        intermediateSymMojo.moduleReportRelativePath = "link-sub/xray-report.json";
        assertThrows(MojoExecutionException.class, intermediateSymMojo::execute);

        Files.createDirectories(modADir.resolve("dir-as-report.json"));
        SbobXrayAggregateMojo dirReportMojo = new TestAggregateMojo(captured, 0);
        dirReportMojo.reactorProjects = List.of(modA);
        dirReportMojo.moduleReportRelativePath = "dir-as-report.json";
        assertThrows(MojoExecutionException.class, dirReportMojo::execute);

        SbobXrayAggregateMojo explicitMojo = new TestAggregateMojo(captured, 0);
        explicitMojo.project = root;
        explicitMojo.reportFiles = "mod-a/target/sbob/xray/xray-report.json," + repB;
        explicitMojo.subjectName = "custom\nname";
        explicitMojo.extraSinks = tempDir.resolve("extra.tsv").toString();
        explicitMojo.targetJdkHome = tempDir.toFile();
        explicitMojo.maxWitnesses = 0;
        assertThrows(MojoExecutionException.class, explicitMojo::execute);

        explicitMojo.maxWitnesses = 3;
        explicitMojo.execute();
        List<String> explicitCmd = captured.get(1);
        assertEquals("--subject=custom name", explicitCmd.get(2));
        assertFalse(explicitCmd.contains("--extra-sinks"));
        assertFalse(explicitCmd.contains("--target-jdk-home"));
        assertTrue(explicitCmd.contains("--max-witnesses"));

        SbobXrayAggregateMojo partialFailMojo = new TestAggregateMojo(captured, 21);
        partialFailMojo.reportFiles = repA.toString();
        assertThrows(MojoFailureException.class, partialFailMojo::execute);

        List<List<String>> xrayCaptured = new ArrayList<>();
        SbobXrayMojo xrayMojo = new TestXrayMojo(xrayCaptured, 0);
        xrayMojo.targetJar = repA.toFile();
        xrayMojo.cycloneDxReportFile = tempDir.resolve("xray.cdx.json").toFile();
        xrayMojo.execute();
        assertTrue(xrayCaptured.get(0).contains("--cyclonedx-out"));
    }

    private static final class TestAggregateMojo extends SbobXrayAggregateMojo {
        private final List<List<String>> captured;
        private final int exitCode;

        TestAggregateMojo(List<List<String>> captured, int exitCode) {
            this.captured = captured;
            this.exitCode = exitCode;
        }

        @Override
        protected SbobCliRuntimeResolver.ResolvedCliCommand resolveCliCommand() {
            return new SbobCliRuntimeResolver.ResolvedCliCommand(List.of("/fake/sbob"), "fake");
        }

        @Override
        protected SbobCliProcessRunner createProcessRunner() {
            return fakeRunner(captured, exitCode);
        }
    }

    private static SbobCliProcessRunner fakeRunner(List<List<String>> captured, int exitCode) {
        return new SbobCliProcessRunner() {
            @Override
            public ProcessResult run(List<String> command, Path workingDirectory, Log log) {
                captured.add(command);
                return new ProcessResult(exitCode, "ok", "");
            }
        };
    }
}
