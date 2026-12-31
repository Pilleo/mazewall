package dev.mazewall.sbob.maven;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.apache.maven.plugin.MojoExecutionException;

/**
 * Maven goal {@code sbob:xray-compare}: compares two or more candidate JARs, JSON reports, or Maven GAVs side by side.
 */
public class SbobXrayCompareMojo extends AbstractSbobXrayMojo {
    private static final int MIN_COMPARE_INPUTS = 2;

    protected String compareTargets;
    protected String compareGavs;
    protected File compareJsonFile;
    protected File compareMarkdownFile;
    protected File compareHtmlFile;
    protected File compareTextFile;

    @Override
    protected String goalName() {
        return "xray-compare";
    }

    @Override
    protected List<String> buildCliArguments() throws MojoExecutionException {
        List<String> targets = splitList(compareTargets);
        List<String> gavs = splitList(compareGavs);
        int totalInputs = targets.size() + gavs.size();
        if (totalInputs < MIN_COMPARE_INPUTS) {
            throw new MojoExecutionException(
                    "sbob:xray-compare requires at least 2 total inputs across compareTargets and compareGavs (got "
                            + totalInputs
                            + ").");
        }
        List<String> args = new ArrayList<>();
        args.add("xray-compare");
        for (String target : targets) {
            if (target.toLowerCase(Locale.ROOT).endsWith(".json")) {
                args.add("--report");
                args.add(target);
            } else {
                args.add("--jar");
                args.add(target);
            }
        }
        for (String gav : gavs) {
            args.add("--gav");
            args.add(gav);
        }
        appendCommonOptions(args, false);
        appendPathOption(args, "--json-out", resolveFileOrDefault(compareJsonFile, "xray-compare.json"));
        appendPathOption(args, "--markdown-out", resolveFileOrDefault(compareMarkdownFile, "xray-compare.md"));
        appendPathOption(args, "--html-out", resolveFileOrDefault(compareHtmlFile, "xray-compare.html"));
        appendOptionalOutput(args, "--text-out", compareTextFile);
        return args;
    }
}
