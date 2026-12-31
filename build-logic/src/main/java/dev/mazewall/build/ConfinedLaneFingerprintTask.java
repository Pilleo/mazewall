package dev.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import org.gradle.api.DefaultTask;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.provider.Property;
import org.gradle.api.tasks.Classpath;
import org.gradle.api.tasks.Input;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.Internal;
import org.gradle.api.tasks.OutputFile;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.api.tasks.TaskAction;
import org.gradle.work.DisableCachingByDefault;

/**
 * Computes a local SHA-256 fingerprint over CONFINED kernel lane inputs (runtime classpath,
 * lane scripts/container configuration, and kernel environment) so the pre-commit hook can
 * skip spinning up a redundant Docker container when nothing affecting the lane changed.
 */
@DisableCachingByDefault(because = "Computes a local pre-commit confined-lane fingerprint")
public abstract class ConfinedLaneFingerprintTask extends DefaultTask {
    @Classpath
    public abstract ConfigurableFileCollection getTestRuntimeClasspath();

    @InputFiles
    @PathSensitive(PathSensitivity.RELATIVE)
    public abstract ConfigurableFileCollection getLaneInputs();

    @Input
    public abstract Property<String> getKernelEnvironment();

    @Internal
    public abstract DirectoryProperty getRootDirectory();

    @OutputFile
    public abstract RegularFileProperty getFingerprintFile();

    @TaskAction
    public void writeFingerprint() throws IOException {
        MessageDigest digest = sha256();
        for (File entry : getTestRuntimeClasspath().getFiles()) {
            Path path = entry.toPath();
            if (Files.isDirectory(path)) {
                updateUtf8(digest, "cp-dir:");
                try (var walk = Files.walk(path)) {
                    List<Path> files = walk.filter(Files::isRegularFile)
                        .sorted(Comparator.comparing(p -> path.relativize(p).toString()))
                        .toList();
                    for (Path file : files) {
                        updateUtf8(digest, path.relativize(file).toString());
                        digest.update((byte) 0);
                        updateFile(digest, file);
                        digest.update((byte) 0);
                    }
                }
            } else if (Files.isRegularFile(path)) {
                updateUtf8(digest, "cp-file:" + path.getFileName());
                digest.update((byte) 0);
                updateFile(digest, path);
                digest.update((byte) 0);
            } else {
                updateUtf8(digest, "cp-missing:" + path.getFileName());
                digest.update((byte) 0);
            }
        }

        Path rootPath = getRootDirectory().get().getAsFile().toPath().toAbsolutePath().normalize();
        List<Path> sortedInputs = getLaneInputs().getFiles().stream()
            .map(File::toPath)
            .sorted(Comparator.comparing(p -> relativeKey(rootPath, p)))
            .toList();
        for (Path input : sortedInputs) {
            updateUtf8(digest, "input:" + relativeKey(rootPath, input));
            digest.update((byte) 0);
            if (Files.isRegularFile(input)) {
                updateFile(digest, input);
            } else {
                updateUtf8(digest, "<missing>");
            }
            digest.update((byte) 0);
        }

        updateUtf8(digest, "env:");
        updateUtf8(digest, getKernelEnvironment().get());

        String hex = HexFormat.of().formatHex(digest.digest());
        Path out = getFingerprintFile().get().getAsFile().toPath();
        Files.createDirectories(out.getParent());
        Files.writeString(out, hex + "\n", StandardCharsets.UTF_8);
    }

    private static String relativeKey(Path root, Path target) {
        Path normalized = target.toAbsolutePath().normalize();
        if (normalized.startsWith(root)) {
            return root.relativize(normalized).toString().replace('\\', '/');
        }
        return normalized.toString().replace('\\', '/');
    }

    private static void updateUtf8(MessageDigest digest, String value) {
        digest.update(value.getBytes(StandardCharsets.UTF_8));
    }

    private static void updateFile(MessageDigest digest, Path file) throws IOException {
        byte[] buffer = new byte[8192];
        try (InputStream in = Files.newInputStream(file)) {
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException unexpected) {
            throw new IllegalStateException("SHA-256 unavailable", unexpected);
        }
    }
}
