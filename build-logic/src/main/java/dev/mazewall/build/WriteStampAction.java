package dev.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import org.gradle.api.Action;
import org.gradle.api.GradleException;
import org.gradle.api.Task;

/** Writes a completion stamp for pure verification tasks without capturing project state. */
public final class WriteStampAction implements Action<Task> {
    private final File stampFile;

    public WriteStampAction(File stampFile) {
        this.stampFile = stampFile;
    }

    @Override
    public void execute(Task task) {
        try {
            Files.createDirectories(stampFile.toPath().getParent());
            Files.writeString(stampFile.toPath(), "ok\n", StandardCharsets.UTF_8);
        } catch (IOException failure) {
            throw new GradleException("Cannot write verification stamp " + stampFile, failure);
        }
    }
}
