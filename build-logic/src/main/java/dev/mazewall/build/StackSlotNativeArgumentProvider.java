package dev.mazewall.build;

import java.util.List;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

/** Supplies compiled Architecture B stack-slot native agent path to stackSlotIntegrationTest. */
public abstract class StackSlotNativeArgumentProvider implements CommandLineArgumentProvider {
    @InputFile
    @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract RegularFileProperty getStackSlotAgent();

    @Override
    public Iterable<String> asArguments() {
        return List.of(
            "-Dtier.e.stackSlotAgent=" + getStackSlotAgent().get().getAsFile().getAbsolutePath(),
            "-Dtier.e.stackSlotAgentRequired=true"
        );
    }
}
