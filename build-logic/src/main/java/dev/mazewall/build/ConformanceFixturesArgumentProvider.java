package dev.mazewall.build;

import java.util.ArrayList;
import java.util.List;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.provider.Property;
import org.gradle.api.tasks.Input;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.Optional;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

/** Supplies conformance workload and retransform agent JARs (plus optional suite controls) to test JVMs. */
public abstract class ConformanceFixturesArgumentProvider implements CommandLineArgumentProvider {
    @InputFiles
    @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getWorkloadJar();

    @InputFiles
    @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getRetransformAgentJar();

    @Optional
    @Input
    public abstract Property<String> getRequiredFlavours();

    @Optional
    @Input
    public abstract Property<String> getMatrixOut();

    @Override
    public Iterable<String> asArguments() {
        List<String> args = new ArrayList<>();
        args.add("-Dmazewall.conformance.workloadJar=" + getWorkloadJar().getSingleFile().getAbsolutePath());
        args.add("-Dmazewall.conformance.retransformAgentJar=" + getRetransformAgentJar().getSingleFile().getAbsolutePath());
        if (getRequiredFlavours().isPresent() && !getRequiredFlavours().get().isBlank()) {
            args.add("-Dmazewall.conformance.requiredFlavours=" + getRequiredFlavours().get());
        }
        if (getMatrixOut().isPresent() && !getMatrixOut().get().isBlank()) {
            args.add("-Dmazewall.conformance.matrixOut=" + getMatrixOut().get());
        }
        return args;
    }
}
