package io.mazewall.build;

import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.tasks.Classpath;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.regex.Pattern;

/** Isolates the packaged fixture's ordered classpath from Gradle project state. */
public abstract class ManagedFixtureClasspathArgumentProvider implements CommandLineArgumentProvider {
    @Classpath
    public abstract ConfigurableFileCollection getPlatformJar();

    @Classpath
    public abstract RegularFileProperty getEnforcerJar();

    @Classpath
    public abstract RegularFileProperty getFixtureJar();

    // Dependency selection uses exact filenames. Resolve each launch path against the current Gradle home.
    @InputFiles @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getRuntimeFiles();

    @Override
    public Iterable<String> asArguments() {
        try {
            var paths = List.of(
                getPlatformJar().getSingleFile().getCanonicalPath(),
                getEnforcerJar().get().getAsFile().getCanonicalPath(),
                dependency(Pattern.compile("^kotlin-stdlib-[0-9].*\\.jar$")),
                dependency(Pattern.compile("^kotlinx-serialization-core-jvm-[0-9].*\\.jar$")),
                dependency(Pattern.compile("^kotlinx-serialization-json-jvm-[0-9].*\\.jar$")),
                dependency(Pattern.compile("^annotations-[0-9].*\\.jar$")),
                getFixtureJar().get().getAsFile().getCanonicalPath()
            );
            return List.of("-Dmazewall.managed.fixture.classpath=" + String.join(File.pathSeparator, paths));
        } catch (IOException failure) {
            throw new UncheckedIOException("Cannot resolve managed fixture classpath", failure);
        }
    }

    private String dependency(Pattern pattern) throws IOException {
        var matches = getRuntimeFiles().getFiles().stream()
            .filter(file -> pattern.matcher(file.getName()).matches())
            .toList();
        if (matches.size() != 1) {
            throw new IllegalStateException("Expected exactly one runtime dependency matching " + pattern.pattern() + ", found " + matches);
        }
        return matches.getFirst().getCanonicalPath();
    }
}
