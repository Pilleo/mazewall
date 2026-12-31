package dev.mazewall.sbob.maven;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.apache.maven.plugin.MojoExecutionException;

/**
 * Maven goal {@code sbob:xray}: runs offline SBoB Dependency X-Ray on the runtime classpath or an explicit target.
 */
public class SbobXrayMojo extends AbstractSbobXrayMojo {
    protected File targetJar;
    protected File targetDir;
    protected File image;
    protected String gav;
    protected File jsonReportFile;
    protected File markdownReportFile;
    protected File htmlReportFile;
    protected File sarifReportFile;
    protected File cycloneDxReportFile;
    protected File textReportFile;

    @Override
    protected String goalName() {
        return "xray";
    }

    @Override
    protected List<String> buildCliArguments() throws MojoExecutionException {
        List<String> args = new ArrayList<>();
        args.add("xray");
        appendTargetSelection(args);
        appendCommonOptions(args, true);
        appendPathOption(args, "--json-out", resolveFileOrDefault(jsonReportFile, "xray-report.json"));
        appendPathOption(args, "--markdown-out", resolveFileOrDefault(markdownReportFile, "xray-report.md"));
        appendPathOption(args, "--html-out", resolveFileOrDefault(htmlReportFile, "xray-report.html"));
        appendOptionalOutput(args, "--sarif-out", sarifReportFile);
        appendOptionalOutput(args, "--cyclonedx-out", cycloneDxReportFile);
        appendOptionalOutput(args, "--text-out", textReportFile);
        return args;
    }

    private void appendTargetSelection(List<String> args) throws MojoExecutionException {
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
        if (configured.size() > 1) {
            throw new MojoExecutionException("Target options are mutually exclusive; got: " + String.join(", ", configured));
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
        } else {
            Path classpathFile = writeRuntimeClasspathFile();
            appendPathOption(args, "--classpath-file", classpathFile);
        }
    }
}
