package io.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.regex.Pattern;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.tasks.Classpath;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

/** Isolates prebuilt confined helper fixture classpaths from Gradle project state. */
public abstract class ConfinedFixtureClasspathArgumentProvider implements CommandLineArgumentProvider {
    @Classpath
    public abstract ConfigurableFileCollection getPlatformJar();

    @Classpath
    public abstract RegularFileProperty getEnforcerJar();

    @Classpath
    public abstract RegularFileProperty getChildEffectsFixtureJar();

    @Classpath
    public abstract RegularFileProperty getOperationFixtureJar();

    @InputFiles
    @PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract ConfigurableFileCollection getRuntimeFiles();

    @Override
    public Iterable<String> asArguments() {
        try {
            var helperPaths = List.of(
                getPlatformJar().getSingleFile().getCanonicalPath(),
                getEnforcerJar().get().getAsFile().getCanonicalPath(),
                dependency(Pattern.compile("^kotlin-stdlib-[0-9].*\\.jar$")),
                dependency(Pattern.compile("^kotlinx-serialization-core-jvm-[0-9].*\\.jar$")),
                dependency(Pattern.compile("^kotlinx-serialization-json-jvm-[0-9].*\\.jar$")),
                dependency(Pattern.compile("^kotlinx-coroutines-core-jvm-[0-9].*\\.jar$")),
                dependency(Pattern.compile("^slf4j-api-[0-9].*\\.jar$"))
            );
            return List.of(
                "-Dmazewall.confined.helper.classpath=" + String.join(File.pathSeparator, helperPaths),
                "-Dmazewall.confined.helper.childEffectsJar="
                    + getChildEffectsFixtureJar().get().getAsFile().getCanonicalPath(),
                "-Dmazewall.confined.operation.jar="
                    + getOperationFixtureJar().get().getAsFile().getCanonicalPath()
            );
        } catch (IOException failure) {
            throw new UncheckedIOException("Cannot resolve confined helper fixture classpath", failure);
        }
    }

    private String dependency(Pattern pattern) throws IOException {
        var matches = getRuntimeFiles().getFiles().stream()
            .filter(file -> pattern.matcher(file.getName()).matches())
            .toList();
        if (matches.size() != 1) {
            throw new IllegalStateException(
                "Expected exactly one runtime dependency matching " + pattern.pattern() + ", found " + matches
            );
        }
        return matches.getFirst().getCanonicalPath();
    }
}
