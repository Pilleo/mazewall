package dev.mazewall.build;

import java.util.List;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.Internal;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

/** Supplies opt-in native portal worker binary paths without leaking checkout-absolute paths into cache keys. */
public abstract class PortalNativeWorkerBinaryArgProvider implements CommandLineArgumentProvider {
    @Internal
    public abstract RegularFileProperty getWorkerBinary();

    @Internal
    public abstract RegularFileProperty getWorkerTestBinary();

    @InputFiles
    @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getExistingBinaries();

    @Override
    public Iterable<String> asArguments() {
        return List.of(
            "-Ddev.mazewall.portal.native.worker.binary=" + getWorkerBinary().get().getAsFile().getAbsolutePath(),
            "-Ddev.mazewall.portal.native.worker.test.binary=" + getWorkerTestBinary().get().getAsFile().getAbsolutePath()
        );
    }
}
