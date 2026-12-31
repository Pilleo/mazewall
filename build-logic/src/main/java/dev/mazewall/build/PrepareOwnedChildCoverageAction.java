package dev.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Comparator;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import org.gradle.api.Action;
import org.gradle.api.Task;
import org.gradle.api.file.Directory;
import org.gradle.api.file.FileCollection;
import org.gradle.api.provider.Provider;
import org.gradle.api.tasks.testing.Test;

/**
 * Prepares the owned-child JaCoCo coverage directory and unpacks {@code jacocoagent.jar}
 * inside it as a compiled Java {@link Action} so the build-script classloader does not
 * block build-cache storage for {@code :enforcer:test}.
 */
public final class PrepareOwnedChildCoverageAction implements Action<Task> {
    private final FileCollection agentFiles;
    private final Provider<Directory> childExecutionDirectory;

    public PrepareOwnedChildCoverageAction(
        FileCollection agentFiles,
        Provider<Directory> childExecutionDirectory
    ) {
        this.agentFiles = agentFiles;
        this.childExecutionDirectory = childExecutionDirectory;
    }

    @Override
    public void execute(Task task) {
        Test test = (Test) task;
        File directory = childExecutionDirectory.get().getAsFile();
        deleteRecursively(directory);
        if (!directory.mkdirs()) {
            throw new IllegalStateException("Cannot create fresh owned child coverage directory: " + directory);
        }

        File agentJar = new File(directory, "jacocoagent.jar");
        File archiveFile = agentFiles.getSingleFile();
        try (JarFile archive = new JarFile(archiveFile)) {
            JarEntry entry = archive.getJarEntry("jacocoagent.jar");
            if (entry == null) {
                throw new IllegalStateException("Missing jacocoagent.jar in " + archiveFile);
            }
            try (InputStream input = archive.getInputStream(entry)) {
                Files.copy(input, agentJar.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException failure) {
            throw new UncheckedIOException("Cannot unpack jacocoagent.jar from " + archiveFile, failure);
        }

        test.systemProperty("mazewall.test.childCoverage.agent", agentJar.getAbsolutePath());
        test.systemProperty("mazewall.test.childCoverage.directory", directory.getAbsolutePath());
    }

    private static void deleteRecursively(File root) {
        if (!root.exists()) {
            return;
        }
        try (var walk = Files.walk(root.toPath())) {
            for (Path path : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        } catch (IOException failure) {
            throw new UncheckedIOException("Cannot clear owned child coverage directory: " + root, failure);
        }
    }
}
