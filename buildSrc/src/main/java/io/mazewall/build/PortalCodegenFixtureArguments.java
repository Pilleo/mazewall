package io.mazewall.build;

import java.util.List;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

/** Supplies portal codegen functional-test fixture JAR paths without absolute-path cache keys. */
public abstract class PortalCodegenFixtureArguments implements CommandLineArgumentProvider {
    @InputFile @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract RegularFileProperty getPortalJar();

    @InputFile @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract RegularFileProperty getPlatformJar();

    @InputFile @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract RegularFileProperty getEnforcerJar();

    @Override
    public Iterable<String> asArguments() {
        return List.of(
            "-Dportal.codegen.portalJar=" + getPortalJar().get().getAsFile().getAbsolutePath(),
            "-Dportal.codegen.platformJar=" + getPlatformJar().get().getAsFile().getAbsolutePath(),
            "-Dportal.codegen.enforcerJar=" + getEnforcerJar().get().getAsFile().getAbsolutePath());
    }
}
