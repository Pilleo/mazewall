package dev.mazewall.sbob.maven;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.apache.maven.plugin.MojoExecutionException;

/**
 * Maven goal {@code sbob:xray-diff}: compares current capabilities against a baseline X-Ray JSON report.
 */
public class SbobXrayDiffMojo extends AbstractSbobXrayMojo {
    protected File baselineFile;
    protected File policyFile;
    protected boolean failOnEscalation;
    protected boolean updateBaseline;
    protected File targetJar;
    protected File targetDir;
    protected File image;
    protected String gav;
    protected File candidateFile;
    protected File diffJsonFile;
    protected File diffMarkdownFile;
    protected File diffHtmlFile;
    protected File diffSarifFile;
    protected File diffTextFile;
    protected File githubSummaryFile;
    protected File writeCandidateFile;

    @Override
    protected String goalName() {
        return "xray-diff";
    }

    @Override
    protected List<String> buildCliArguments() throws MojoExecutionException {
        if (updateBaseline && failOnEscalation) {
            throw new MojoExecutionException("updateBaseline and failOnEscalation cannot both be true.");
        }
        List<String> args = new ArrayList<>();
        args.add("xray-diff");
        appendPathOption(args, "--baseline", resolveBaselinePath());
        appendCandidateSelection(args);
        appendOptionalOutput(args, "--policy", policyFile);
        if (failOnEscalation) {
            args.add("--fail-on-escalation");
        }
        if (updateBaseline) {
            args.add("--update-baseline");
        }
        appendCommonOptions(args, true);
        appendPathOption(args, "--json-out", resolveFileOrDefault(diffJsonFile, "xray-diff.json"));
        appendPathOption(args, "--markdown-out", resolveFileOrDefault(diffMarkdownFile, "xray-diff.md"));
        appendPathOption(args, "--html-out", resolveFileOrDefault(diffHtmlFile, "xray-diff.html"));
        appendOptionalOutput(args, "--sarif-out", diffSarifFile);
        appendOptionalOutput(args, "--text-out", diffTextFile);
        appendOptionalOutput(args, "--github-summary", githubSummaryFile);
        appendOptionalOutput(args, "--write-candidate", writeCandidateFile);
        return args;
    }

    private Path resolveBaselinePath() {
        if (baselineFile != null) {
            return baselineFile.toPath();
        }
        if (project != null && project.getBasedir() != null) {
            return project.getBasedir().toPath().resolve("sbob-xray-baseline.json");
        }
        return Path.of("sbob-xray-baseline.json");
    }

    private void appendCandidateSelection(List<String> args) throws MojoExecutionException {
        List<String> configured = new ArrayList<>();
        if (targetJar != null) {
            configured.add("targetJar");
        }
        if (targetDir != null) {
            configured.add("targetDir");
        }
        if (image != null) {
            configured.add("image");
        }
        if (isNonBlank(gav)) {
            configured.add("gav");
        }
        if (candidateFile != null) {
            configured.add("candidateFile");
        }
        if (configured.size() > 1) {
            throw new MojoExecutionException("Candidate options are mutually exclusive; got: " + String.join(", ", configured));
        }
        if (targetJar != null) {
            appendPathOption(args, "--jar", targetJar.toPath());
        } else if (targetDir != null) {
            appendPathOption(args, "--dir", targetDir.toPath());
        } else if (image != null) {
            appendPathOption(args, "--image", image.toPath());
        } else if (isNonBlank(gav)) {
            args.add("--gav");
            args.add(gav.trim());
        } else if (candidateFile != null) {
            appendPathOption(args, "--candidate", candidateFile.toPath());
        } else {
            Path classpathFile = writeRuntimeClasspathFile();
            appendPathOption(args, "--classpath-file", classpathFile);
        }
    }
}
