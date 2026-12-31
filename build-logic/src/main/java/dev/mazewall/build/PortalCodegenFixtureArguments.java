package dev.mazewall.build;

import java.util.ArrayList;
import java.util.List;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.Internal;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

/** Supplies portal codegen functional-test fixture JAR paths without absolute-path cache keys. */
public abstract class PortalCodegenFixtureArguments implements CommandLineArgumentProvider {
    @InputFiles @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getPortalJar();

    @InputFiles @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getPlatformJar();

    @InputFiles @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getEnforcerJar();

    @InputFiles @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getWorkerJar();

    @InputFile @PathSensitive(PathSensitivity.NONE)
    public abstract RegularFileProperty getOfflineMavenManifest();

    @Internal
    public abstract DirectoryProperty getOfflineMavenRepo();

    @Override
    public Iterable<String> asArguments() {
        List<String> args = new ArrayList<>(5);
        args.add("-Dportal.codegen.portalJar=" + getPortalJar().getSingleFile().getAbsolutePath());
        args.add("-Dportal.codegen.platformJar=" + getPlatformJar().getSingleFile().getAbsolutePath());
        args.add("-Dportal.codegen.enforcerJar=" + getEnforcerJar().getSingleFile().getAbsolutePath());
        if (!getWorkerJar().isEmpty()) {
            args.add("-Dportal.codegen.workerJar=" + getWorkerJar().getSingleFile().getAbsolutePath());
        }
        args.add("-Dportal.codegen.offlineRepo=" + getOfflineMavenRepo().getAsFile().get().getAbsolutePath());
        return List.copyOf(args);
    }
}
