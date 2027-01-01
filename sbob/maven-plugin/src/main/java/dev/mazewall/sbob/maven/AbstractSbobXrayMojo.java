package dev.mazewall.sbob.maven;

import dev.mazewall.sbob.maven.internal.SbobCliProcessRunner;
import dev.mazewall.sbob.maven.internal.SbobCliRuntimeResolver;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.project.MavenProject;
import org.apache.maven.toolchain.ToolchainManager;
import org.eclipse.aether.RepositorySystem;

/**
 * Shared base Mojo for SBoB Dependency X-Ray Maven goals delegating execution to {@code sbob-cli}.
 *
 * <p>Field names match {@code META-INF/maven/plugin.xml} entries 1-to-1 for Plexus injection without runtime
 * annotation scanning.
 */
public abstract class AbstractSbobXrayMojo extends AbstractMojo {
    private static final int EXIT_ESCALATION = 14;
    private static final int EXIT_INTEGRITY_OR_PARTIAL = 21;
    private static final Set<String> RUNTIME_SCOPES = Set.of("compile", "runtime", "system");

    protected RepositorySystem repositorySystem;
    protected ToolchainManager toolchainManager;

    protected MavenProject project;
    protected MavenSession session;

    protected String cliExecutable;
    protected File cliJar;
    protected String cliJarSha256;
    protected String javaHome;
    protected String releaseBaseUrl = SbobCliRuntimeResolver.DEFAULT_RELEASE_BASE_URL;
    protected String cliArchiveSha256;
    protected boolean skip;
    protected boolean allowPartial;
    protected String entryClass;
    protected String appPackages;
    protected String extraSinks;
    protected Integer maxWitnesses;
    protected File targetJdkHome;

    @Override
    public final void execute() throws MojoExecutionException, MojoFailureException {
        if (skip) {
            getLog().info("Skipping sbob:" + goalName() + " (skip=true).");
            return;
        }
        List<String> subcommandArgs = buildCliArguments();
        SbobCliRuntimeResolver.ResolvedCliCommand resolved = resolveCliCommand();
        List<String> command = new ArrayList<>(resolved.commandPrefix().size() + subcommandArgs.size());
        command.addAll(resolved.commandPrefix());
        command.addAll(subcommandArgs);
        getLog().info("Running sbob:" + goalName() + " via " + resolved.sourceDescription());
        Path workDir = project != null && project.getBasedir() != null ? project.getBasedir().toPath() : null;
        SbobCliProcessRunner.ProcessResult result;
        try {
            result = createProcessRunner().run(command, workDir, getLog());
        } catch (IOException ex) {
            throw new MojoExecutionException("Failed to execute sbob-cli for goal sbob:" + goalName() + ": " + ex.getMessage(), ex);
        }
        mapExitCode(result.exitCode(), goalName(), formatOutputTail(result));
    }

    protected abstract String goalName();

    protected abstract List<String> buildCliArguments() throws MojoExecutionException;

    protected SbobCliRuntimeResolver createRuntimeResolver() {
        return new SbobCliRuntimeResolver();
    }

    protected SbobCliProcessRunner createProcessRunner() {
        return new SbobCliProcessRunner();
    }

    protected SbobCliRuntimeResolver.ResolvedCliCommand resolveCliCommand() throws MojoExecutionException {
        SbobCliRuntimeResolver.ResolverConfig config = new SbobCliRuntimeResolver.ResolverConfig(
                cliExecutable,
                cliJar,
                cliJarSha256,
                javaHome,
                releaseBaseUrl,
                cliArchiveSha256,
                SbobCliRuntimeResolver.readBundledPluginVersion(),
                project,
                session,
                repositorySystem,
                toolchainManager,
                getLog());
        return createRuntimeResolver().resolve(config);
    }

    protected Path resolveBuildOutputDir() {
        if (project != null && project.getBuild() != null && isNonBlank(project.getBuild().getDirectory())) {
            return Path.of(project.getBuild().getDirectory(), "sbob", "xray");
        }
        return Path.of("target", "sbob", "xray");
    }

    protected Path resolveFileOrDefault(File configured, String defaultFileName) {
        if (configured != null) {
            return configured.toPath();
        }
        return resolveBuildOutputDir().resolve(defaultFileName);
    }

    protected Path writeRuntimeClasspathFile() throws MojoExecutionException {
        Path classpathFile = resolveBuildOutputDir().resolve("classpath.txt");
        if (Files.isSymbolicLink(classpathFile)) {
            throw new MojoExecutionException("Refusing to overwrite symlinked classpath file: " + classpathFile);
        }
        String subject = sanitizeHeaderValue(
                (project != null && isNonBlank(project.getGroupId()) ? project.getGroupId() : "unknown")
                        + ":"
                        + (project != null && isNonBlank(project.getArtifactId()) ? project.getArtifactId() : "project"));
        TreeSet<String> entries = new TreeSet<>();
        if (project != null) {
            Artifact projectArtifact = project.getArtifact();
            File mainFile = projectArtifact != null ? projectArtifact.getFile() : null;
            if (mainFile != null && Files.isRegularFile(mainFile.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                addClasspathEntry(entries, mainFile.toPath());
            } else if (project.getBuild() != null && isNonBlank(project.getBuild().getOutputDirectory())) {
                Path classesDir = Path.of(project.getBuild().getOutputDirectory());
                if (Files.isDirectory(classesDir, LinkOption.NOFOLLOW_LINKS)) {
                    addClasspathEntry(entries, classesDir);
                }
            }
            Set<Artifact> artifacts = project.getArtifacts();
            if (artifacts != null) {
                for (Artifact artifact : artifacts) {
                    if (artifact == null || artifact.getFile() == null) {
                        continue;
                    }
                    String scope = artifact.getScope() == null ? "compile" : artifact.getScope().toLowerCase(Locale.ROOT);
                    if (!RUNTIME_SCOPES.contains(scope)) {
                        continue;
                    }
                    Path artifactPath = artifact.getFile().toPath();
                    if (Files.isRegularFile(artifactPath, LinkOption.NOFOLLOW_LINKS)
                            || Files.isDirectory(artifactPath, LinkOption.NOFOLLOW_LINKS)) {
                        addClasspathEntry(entries, artifactPath);
                    }
                }
            }
        }
        StringBuilder content = new StringBuilder();
        content.append("# subject=").append(subject).append('\n');
        for (String entry : entries) {
            content.append(entry).append('\n');
        }
        try {
            Path parent = classpathFile.getParent();
            if (parent != null) {
                ensureSafeOutputParent(parent);
            }
            if (Files.isSymbolicLink(classpathFile)) {
                throw new IOException("Refusing to overwrite symlinked classpath file: " + classpathFile);
            }
            Files.writeString(
                    classpathFile,
                    content.toString(),
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS);
            return classpathFile;
        } catch (IOException ex) {
            throw new MojoExecutionException("Failed to write runtime classpath file " + classpathFile + ": " + ex.getMessage(), ex);
        }
    }

    private void ensureSafeOutputParent(Path parent) throws IOException {
        Path buildRoot = (project != null && project.getBuild() != null && isNonBlank(project.getBuild().getDirectory()))
                ? Path.of(project.getBuild().getDirectory())
                : Path.of("target");
        if (Files.isSymbolicLink(buildRoot)) {
            throw new IOException("Refusing to write classpath file under symlinked build directory: " + buildRoot);
        }
        if (Files.exists(buildRoot, LinkOption.NOFOLLOW_LINKS)
                && !Files.isDirectory(buildRoot, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Build directory is not a non-symlink directory: " + buildRoot);
        }
        Files.createDirectories(buildRoot);
        Path normRoot = buildRoot.toAbsolutePath().normalize();
        Path normParent = parent.toAbsolutePath().normalize();
        if (!normParent.startsWith(normRoot)) {
            if (Files.isSymbolicLink(parent)) {
                throw new IOException("Refusing to write classpath file under symlinked directory: " + parent);
            }
            Files.createDirectories(parent);
            if (Files.isSymbolicLink(parent) || !Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Classpath output parent is not a non-symlink directory: " + parent);
            }
            return;
        }
        Path current = normRoot;
        for (Path segment : normRoot.relativize(normParent)) {
            current = current.resolve(segment);
            if (Files.isSymbolicLink(current)) {
                throw new IOException("Refusing to write classpath file under symlinked directory: " + current);
            }
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                Files.createDirectory(current);
            } else if (!Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Classpath output parent is not a non-symlink directory: " + current);
            }
        }
    }

    protected void appendCommonOptions(List<String> args, boolean includeReachabilityOptions) throws MojoExecutionException {
        appendCommonOptions(args, includeReachabilityOptions, true);
    }

    protected void appendCommonOptions(
            List<String> args,
            boolean includeReachabilityOptions,
            boolean includeScanOptions) throws MojoExecutionException {
        if (allowPartial) {
            args.add("--allow-partial");
        }
        if (includeReachabilityOptions) {
            if (isNonBlank(entryClass)) {
                args.add("--entry-class");
                args.add(entryClass.trim());
            }
            for (String pkg : splitList(appPackages)) {
                args.add("--app-package");
                args.add(pkg);
            }
        }
        if (includeScanOptions) {
            for (String sinkFile : splitList(extraSinks)) {
                args.add("--extra-sinks");
                args.add(sinkFile);
            }
        }
        if (maxWitnesses != null) {
            if (maxWitnesses < 1) {
                throw new MojoExecutionException("maxWitnesses must be a positive integer (got " + maxWitnesses + ").");
            }
            args.add("--max-witnesses");
            args.add(Integer.toString(maxWitnesses));
        }
        if (includeScanOptions && targetJdkHome != null) {
            args.add("--target-jdk-home");
            args.add(targetJdkHome.toPath().toAbsolutePath().normalize().toString());
        }
    }

    protected void appendOptionalOutput(List<String> args, String flag, File file) {
        if (file != null) {
            args.add(flag);
            args.add(file.toPath().toAbsolutePath().normalize().toString());
        }
    }

    protected void appendPathOption(List<String> args, String flag, Path path) {
        args.add(flag);
        args.add(path.toAbsolutePath().normalize().toString());
    }

    protected static List<String> splitList(String raw) {
        if (!isNonBlank(raw)) {
            return List.of();
        }
        List<String> values = new ArrayList<>();
        for (String token : raw.split("[,\\r\\n]+")) {
            String trimmed = token.trim();
            if (!trimmed.isEmpty()) {
                values.add(trimmed);
            }
        }
        return values;
    }

    protected static boolean isNonBlank(String value) {
        return value != null && !value.trim().isEmpty();
    }

    static void mapExitCode(int exitCode, String goal, String outputTail)
            throws MojoExecutionException, MojoFailureException {
        if (exitCode == 0) {
            return;
        }
        String suffix = outputTail.isEmpty() ? "" : ": " + outputTail;
        if (exitCode == EXIT_ESCALATION || exitCode == EXIT_INTEGRITY_OR_PARTIAL) {
            throw new MojoFailureException("sbob:" + goal + " failed with exit code " + exitCode + suffix);
        }
        throw new MojoExecutionException("sbob:" + goal + " failed with exit code " + exitCode + suffix);
    }

    private static String formatOutputTail(SbobCliProcessRunner.ProcessResult result) {
        if (isNonBlank(result.stderrTail())) {
            return result.stderrTail().trim();
        }
        if (isNonBlank(result.stdoutTail())) {
            return result.stdoutTail().trim();
        }
        return "";
    }

    private static void addClasspathEntry(TreeSet<String> entries, Path path) throws MojoExecutionException {
        String normalized = path.toAbsolutePath().normalize().toString();
        if (normalized.indexOf('\n') >= 0 || normalized.indexOf('\r') >= 0) {
            throw new MojoExecutionException("Refusing classpath entry path containing newline characters.");
        }
        entries.add(normalized);
    }

    private static String sanitizeHeaderValue(String raw) {
        StringBuilder cleaned = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            cleaned.append(Character.isISOControl(ch) ? ' ' : ch);
        }
        return cleaned.toString().trim();
    }
}
