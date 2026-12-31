package dev.mazewall.build;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

/** Supplies compiled Mode B native agent and manifest probe paths to confinedIntegrationTest. */
public abstract class ConfinedLiveStackNativeArgumentProvider implements CommandLineArgumentProvider {
    @InputFile
    @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract RegularFileProperty getLiveAgent();

    @InputFile
    @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract RegularFileProperty getManifestProbe();

    @Override
    public Iterable<String> asArguments() {
        try {
            return List.of(
                "-Dmazewall.confined.live.agent=" + getLiveAgent().get().getAsFile().getCanonicalPath(),
                "-Dmazewall.confined.live.probe=" + getManifestProbe().get().getAsFile().getCanonicalPath()
            );
        } catch (IOException failure) {
            throw new UncheckedIOException("Cannot resolve confined Mode B native artifacts", failure);
        }
    }
}
