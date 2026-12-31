package dev.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.gradle.api.tasks.Input;
import org.gradle.api.tasks.Internal;
import org.gradle.process.CommandLineArgumentProvider;

/** Gradle interop: preserve nested-build state without making its host/container location a test input. */
public final class TestKitCacheArguments implements CommandLineArgumentProvider {
    private static final String CACHE_RETENTION_INIT_SCRIPT = """
        import org.gradle.api.cache.Cleanup

        beforeSettings {
            caches {
                cleanup.set(Cleanup.ALWAYS)
                releasedWrappers.setRemoveUnusedEntriesAfterDays(7)
                snapshotWrappers.setRemoveUnusedEntriesAfterDays(3)
                downloadedResources.setRemoveUnusedEntriesAfterDays(14)
                createdResources.setRemoveUnusedEntriesAfterDays(3)
                buildCache.setRemoveUnusedEntriesAfterDays(1)
                daemonLogs.setRemoveUnusedEntriesAfterDays(1)
            }
        }
        """;

    private final File gradleUserHome;

    public TestKitCacheArguments(File gradleUserHome) {
        this.gradleUserHome = gradleUserHome;
    }

    @Internal
    public File getGradleUserHome() { return gradleUserHome; }

    @Input
    public String getCacheLayout() { return "mazewall/test-kit"; }

    @Override
    public Iterable<String> asArguments() {
        File testKitDir = resolveTestKitDir(gradleUserHome, getCacheLayout());
        ensureRetentionInitScript(testKitDir.toPath());
        return List.of(
            "-Dorg.gradle.testkit.dir=" + testKitDir.getAbsolutePath(),
            "-Dmazewall.test.gradleUserHome=" + gradleUserHome.getAbsolutePath()
        );
    }

    private static File resolveTestKitDir(File gradleUserHome, String layout) {
        String xdgCacheHome = System.getenv("XDG_CACHE_HOME");
        if (xdgCacheHome != null && !xdgCacheHome.isBlank()) {
            return new File(xdgCacheHome, layout);
        }
        String home = System.getenv("HOME");
        if (home != null && !home.isBlank()) {
            return new File(new File(home, ".cache"), layout);
        }
        File parent = gradleUserHome.getParentFile();
        File base = parent != null ? parent : gradleUserHome;
        return new File(new File(base, ".cache"), layout);
    }

    private static void ensureRetentionInitScript(Path testKitDir) {
        Path initScript = testKitDir.resolve("init.d/mazewall-ci-cache-retention.init.gradle.kts");
        try {
            if (Files.isRegularFile(initScript)
                    && Files.readString(initScript, StandardCharsets.UTF_8).equals(CACHE_RETENTION_INIT_SCRIPT)) {
                return;
            }
            Files.createDirectories(initScript.getParent());
            Files.writeString(initScript, CACHE_RETENTION_INIT_SCRIPT, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new UncheckedIOException("Failed to write TestKit cache retention init script: " + initScript, ex);
        }
    }
}
