package dev.mazewall.build;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.gradle.api.GradleException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ValidateDocRefsActionTest {

    @Test
    void acceptsValidRefsWithAndWithoutAnchorsAndSkipsBuildDirectories(@TempDir Path root) throws IOException {
        Path docs = root.resolve("docs/architecture");
        Files.createDirectories(docs);
        Files.writeString(docs.resolve("enforcer-bpf.md"), "# BPF\n");

        Path src = root.resolve("enforcer/src/main/kotlin");
        Files.createDirectories(src);
        Files.writeString(
            src.resolve("BpfFilter.kt"),
            """
            // @ref: docs/architecture/enforcer-bpf.md — main filter doc
            // @ref: docs/architecture/enforcer-bpf.md#bpf-construction — anchor pointer
            object BpfFilter
            """);

        Path buildDir = root.resolve("enforcer/src/build/generated");
        Files.createDirectories(buildDir);
        Files.writeString(buildDir.resolve("Ignored.kt"), "// @ref: docs/architecture/does-not-exist.md\n");

        ValidateDocRefsAction.validate(root, List.of(root.resolve("enforcer/src")));
    }

    @Test
    void rejectsMissingTarget(@TempDir Path root) throws IOException {
        Path src = root.resolve("platform/src/main/kotlin");
        Files.createDirectories(src);
        Files.writeString(src.resolve("Layouts.kt"), "// @ref: docs/architecture/missing.md — broken link\n");

        GradleException error = assertThrows(
            GradleException.class,
            () -> new ValidateDocRefsAction(root.toFile(), List.of(root.resolve("platform/src").toFile())).execute(null));
        assertTrue(error.getMessage().contains("platform/src/main/kotlin/Layouts.kt:1 -> docs/architecture/missing.md"));
    }

    @Test
    void rejectsParentDirectoryTraversal(@TempDir Path root) throws IOException {
        Path parentSecret = root.resolve("outside.md");
        Files.writeString(parentSecret, "secret\n");
        Path repo = root.resolve("repo");
        Path src = repo.resolve("enforcer/src/main/java");
        Files.createDirectories(src);
        Files.writeString(src.resolve("Foo.java"), "// @ref: ../outside.md — traversal\n");

        IllegalArgumentException error = assertThrows(
            IllegalArgumentException.class,
            () -> ValidateDocRefsAction.validate(repo, List.of(repo.resolve("enforcer/src"))));
        assertTrue(error.getMessage().contains("traversal"));
    }

    @Test
    void rejectsAbsoluteTargetPath(@TempDir Path root) throws IOException {
        Path src = root.resolve("profiler/src/main/kotlin");
        Files.createDirectories(src);
        Files.writeString(src.resolve("Handler.kt"), "// @ref: /etc/passwd — absolute\n");

        IllegalArgumentException error = assertThrows(
            IllegalArgumentException.class,
            () -> ValidateDocRefsAction.validate(root, List.of(root.resolve("profiler/src"))));
        assertTrue(error.getMessage().contains("absolute path"));
    }
}
