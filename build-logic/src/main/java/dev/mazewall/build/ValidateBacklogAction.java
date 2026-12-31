package dev.mazewall.build;

import java.io.File;
import java.io.IOException;
import org.gradle.api.Action;
import org.gradle.api.GradleException;
import org.gradle.api.Task;

/** Validates the hot-only backlog directory without capturing the root project. */
public final class ValidateBacklogAction implements Action<Task> {
    private final File backlogDir;

    public ValidateBacklogAction(File backlogDir) {
        this.backlogDir = backlogDir;
    }

    @Override
    public void execute(Task task) {
        try {
            BacklogValidator.validate(backlogDir.toPath());
        } catch (IllegalArgumentException failure) {
            throw new GradleException(failure.getMessage(), failure);
        } catch (IOException failure) {
            throw new GradleException("Cannot validate backlog directory " + backlogDir, failure);
        }
    }
}
