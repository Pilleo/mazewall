package dev.mazewall.sbob.maven;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.TreeSet;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.project.MavenProject;

/**
 * Maven aggregator goal {@code sbob:xray-aggregate}: merges module X-Ray JSON reports via {@code sbob-cli}.
 */
public class SbobXrayAggregateMojo extends AbstractSbobXrayMojo {
    static final String DEFAULT_MODULE_REPORT_RELATIVE_PATH = "target/sbob/xray/xray-report.json";

    protected List<MavenProject> reactorProjects;
    protected String reportFiles;
    protected String moduleReportRelativePath = DEFAULT_MODULE_REPORT_RELATIVE_PATH;
    protected String subjectName;
    protected File aggregateJsonFile;
    protected File aggregateMarkdownFile;
    protected File aggregateHtmlFile;
    protected File aggregateSarifFile;
    protected File aggregateCycloneDxFile;
    protected File aggregateTextFile;

    @Override
    protected String goalName() {
        return "xray-aggregate";
    }

    @Override
    protected List<String> buildCliArguments() throws MojoExecutionException {
        TreeSet<Path> resolvedReports = collectReportFiles();
        if (resolvedReports.isEmpty()) {
            throw new MojoExecutionException(
                    "No subproject X-Ray JSON reports found; run sbob:xray first or specify -Dsbob.reportFiles=...");
        }
        List<String> args = new ArrayList<>();
        args.add("xray-aggregate");
        args.add("--subject=" + resolveSubjectName());
        for (Path reportPath : resolvedReports) {
            appendPathOption(args, "--report", reportPath);
        }
        appendCommonOptions(args, false, false);
        appendPathOption(args, "--json-out", resolveFileOrDefault(aggregateJsonFile, "xray-aggregate.json"));
        appendPathOption(args, "--markdown-out", resolveFileOrDefault(aggregateMarkdownFile, "xray-aggregate.md"));
        appendPathOption(args, "--html-out", resolveFileOrDefault(aggregateHtmlFile, "xray-aggregate.html"));
        appendOptionalOutput(args, "--sarif-out", aggregateSarifFile);
        appendOptionalOutput(args, "--cyclonedx-out", aggregateCycloneDxFile);
        appendOptionalOutput(args, "--text-out", aggregateTextFile);
        return args;
    }

    private TreeSet<Path> collectReportFiles() throws MojoExecutionException {
        if (isNonBlank(reportFiles)) {
            return collectExplicitReportFiles();
        }
        return collectReactorReportFiles();
    }

    private TreeSet<Path> collectExplicitReportFiles() throws MojoExecutionException {
        TreeSet<Path> result = new TreeSet<>();
        Path projectBase = (project != null && project.getBasedir() != null)
                ? project.getBasedir().toPath().toAbsolutePath().normalize()
                : null;
        for (String raw : splitList(reportFiles)) {
            Path parsed;
            try {
                parsed = Path.of(raw);
            } catch (InvalidPathException ex) {
                throw new MojoExecutionException("Invalid reportFiles entry '" + raw + "': " + ex.getMessage(), ex);
            }
            Path unresolved = (!parsed.isAbsolute() && projectBase != null)
                    ? projectBase.resolve(parsed)
                    : parsed.toAbsolutePath();
            validateNoSymlinkBeforeDotDot(unresolved, raw, "reportFiles");
            Path candidate = unresolved.normalize();
            if (!parsed.isAbsolute() && projectBase != null) {
                validateIntermediateSymlinksUnderBase(projectBase, candidate, "reportFiles");
            } else {
                Path parent = candidate.getParent();
                if (parent != null && Files.isSymbolicLink(parent)) {
                    throw new MojoExecutionException("Refusing symlinked parent directory in reportFiles: " + parent);
                }
            }
            validateExistingRegularReport(candidate, "reportFiles");
            result.add(candidate);
        }
        return result;
    }

    private TreeSet<Path> collectReactorReportFiles() throws MojoExecutionException {
        TreeSet<Path> result = new TreeSet<>();
        if (reactorProjects == null || reactorProjects.isEmpty()) {
            return result;
        }
        String relConfig = isNonBlank(moduleReportRelativePath)
                ? moduleReportRelativePath.trim()
                : DEFAULT_MODULE_REPORT_RELATIVE_PATH;
        Path relPath = validateRelativeReportPath(relConfig);
        boolean usingDefaultRel = DEFAULT_MODULE_REPORT_RELATIVE_PATH.equals(relConfig.replace('\\', '/'));
        for (MavenProject module : reactorProjects) {
            if (module == null || module.getBasedir() == null) {
                continue;
            }
            Path baseDir = module.getBasedir().toPath().toAbsolutePath().normalize();
            Path reportPath = resolveModuleReportPath(module, baseDir, relPath, usingDefaultRel);
            validateIntermediateSymlinksUnderBase(baseDir, reportPath, "module report");
            if (Files.isSymbolicLink(reportPath)) {
                throw new MojoExecutionException("Refusing symlinked module X-Ray report: " + reportPath);
            }
            if (Files.exists(reportPath, LinkOption.NOFOLLOW_LINKS)) {
                if (!Files.isRegularFile(reportPath, LinkOption.NOFOLLOW_LINKS)) {
                    throw new MojoExecutionException("Module X-Ray report path is not a regular file: " + reportPath);
                }
                result.add(reportPath);
            }
        }
        return result;
    }

    private static Path resolveModuleReportPath(
            MavenProject module,
            Path baseDir,
            Path relPath,
            boolean usingDefaultRel) throws MojoExecutionException {
        if (usingDefaultRel && module.getBuild() != null && isNonBlank(module.getBuild().getDirectory())) {
            Path buildDir = Path.of(module.getBuild().getDirectory());
            Path resolvedBuildDir = buildDir.isAbsolute() ? buildDir : baseDir.resolve(buildDir);
            validateNoSymlinkBeforeDotDot(resolvedBuildDir, module.getBuild().getDirectory(), "module build directory");
            return resolvedBuildDir.normalize().resolve("sbob").resolve("xray").resolve("xray-report.json");
        }
        Path candidate = baseDir.resolve(relPath).normalize();
        if (!candidate.startsWith(baseDir)) {
            throw new MojoExecutionException(
                    "moduleReportRelativePath escapes module base directory: " + relPath);
        }
        return candidate;
    }

    private static void validateIntermediateSymlinksUnderBase(
            Path baseDir,
            Path candidate,
            String source) throws MojoExecutionException {
        if (!candidate.startsWith(baseDir)) {
            return;
        }
        Path relative = baseDir.relativize(candidate);
        Path cursor = baseDir;
        for (Path segment : relative) {
            cursor = cursor.resolve(segment);
            if (Files.isSymbolicLink(cursor)) {
                throw new MojoExecutionException("Refusing symlink in " + source + " path: " + cursor);
            }
        }
    }

    private static void validateNoSymlinkBeforeDotDot(
            Path absPath,
            String raw,
            String source) throws MojoExecutionException {
        Path root = absPath.getRoot();
        Deque<Path> stack = new ArrayDeque<>();
        for (Path part : absPath) {
            String segment = part.toString();
            if (".".equals(segment)) {
                continue;
            }
            if ("..".equals(segment)) {
                Path popped = stack.pollLast();
                if (popped != null && Files.isSymbolicLink(popped)) {
                    throw new MojoExecutionException(
                            "Refusing to traverse symlinked ancestor before '..' in " + source + ": " + raw);
                }
            } else {
                Path parent = stack.peekLast();
                Path next = (parent != null ? parent : root);
                stack.addLast(next != null ? next.resolve(part) : part);
            }
        }
    }

    private static Path validateRelativeReportPath(String raw) throws MojoExecutionException {
        Path rel;
        try {
            rel = Path.of(raw);
        } catch (InvalidPathException ex) {
            throw new MojoExecutionException("Invalid moduleReportRelativePath '" + raw + "': " + ex.getMessage(), ex);
        }
        if (rel.isAbsolute()) {
            throw new MojoExecutionException("moduleReportRelativePath must be relative: " + raw);
        }
        Path normalized = rel.normalize();
        if (normalized.isAbsolute() || normalized.toString().isEmpty() || normalized.startsWith("..")) {
            throw new MojoExecutionException("moduleReportRelativePath must stay within module base directory: " + raw);
        }
        return normalized;
    }

    private static void validateExistingRegularReport(Path path, String source) throws MojoExecutionException {
        if (Files.isSymbolicLink(path)) {
            throw new MojoExecutionException("Refusing symlinked X-Ray report in " + source + ": " + path);
        }
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new MojoExecutionException("Missing or non-regular X-Ray report in " + source + ": " + path);
        }
    }

    private String resolveSubjectName() {
        if (isNonBlank(subjectName)) {
            return sanitizeInline(subjectName);
        }
        if (project != null) {
            String group = isNonBlank(project.getGroupId()) ? project.getGroupId() : "unknown";
            String artifact = isNonBlank(project.getArtifactId()) ? project.getArtifactId() : "aggregate";
            return sanitizeInline(group + ":" + artifact);
        }
        return "aggregate";
    }

    private static String sanitizeInline(String raw) {
        StringBuilder cleaned = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            cleaned.append(Character.isISOControl(ch) ? ' ' : ch);
        }
        String trimmed = cleaned.toString().trim();
        return trimmed.isEmpty() ? "aggregate" : trimmed;
    }
}
