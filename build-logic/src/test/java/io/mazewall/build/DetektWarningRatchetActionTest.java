package io.mazewall.build;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.gradle.api.GradleException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DetektWarningRatchetActionTest {

    @Test
    void exactMatchPassesWithoutViolations(@TempDir Path root) throws IOException {
        Path report = writeReport(root, "mod.xml", List.of("<error line=\"10\" column=\"5\" severity=\"warning\" message=\"oops\" source=\"detekt.MagicNumber\" />"));
        Path inventory = writeInventory(root, "mod.txt", DetektWarningRatchetAction.normalize(Files.readAllLines(report)));

        List<String> logs = new ArrayList<>();
        DetektWarningRatchetAction.verify(Map.of("mod", report.toFile()), Map.of("mod", inventory.toFile()), logs::add);
        assertTrue(logs.stream().anyMatch(line -> line.contains("0 added, 0 removed")));
    }

    @Test
    void addedWarningFailsClosed(@TempDir Path root) throws IOException {
        Path report = writeReport(
            root,
            "mod.xml",
            List.of(
                "<error line=\"1\" column=\"1\" severity=\"warning\" message=\"old\" source=\"detekt.MagicNumber\" />",
                "<error line=\"2\" column=\"1\" severity=\"warning\" message=\"new\" source=\"detekt.LongMethod\" />"));
        Path inventory = writeInventory(
            root,
            "mod.txt",
            List.of("src/Foo.kt|<error severity=\"warning\" message=\"old\" source=\"detekt.MagicNumber\" />"));

        GradleException failure = assertThrows(
            GradleException.class,
            () -> DetektWarningRatchetAction.verify(Map.of("mod", report.toFile()), Map.of("mod", inventory.toFile()), ignored -> {}));
        assertTrue(failure.getMessage().contains("1 added normalized findings"));
    }

    @Test
    void removedWarningFailsWithShrinkGuidance(@TempDir Path root) throws IOException {
        Path report = writeReport(root, "mod.xml", List.of());
        Path inventory = writeInventory(
            root,
            "mod.txt",
            List.of("src/Foo.kt|<error severity=\"warning\" message=\"old\" source=\"detekt.MagicNumber\" />"));

        GradleException failure = assertThrows(
            GradleException.class,
            () -> DetektWarningRatchetAction.verify(Map.of("mod", report.toFile()), Map.of("mod", inventory.toFile()), ignored -> {}));
        assertTrue(failure.getMessage().contains("1 stale (removed) entries"));
        assertTrue(failure.getMessage().contains("shrinkDetektWarningInventories"));
    }

    @Test
    void shrinkActionRemovesStaleEntriesPreservingRemainingMultiset(@TempDir Path root) throws IOException {
        Path report = writeReport(root, "mod.xml", List.of("<error line=\"99\" column=\"3\" severity=\"warning\" message=\"keep\" source=\"detekt.MagicNumber\" />"));
        String keep = "src/Foo.kt|<error severity=\"warning\" message=\"keep\" source=\"detekt.MagicNumber\" />";
        String stale = "src/Foo.kt|<error severity=\"warning\" message=\"gone\" source=\"detekt.LongMethod\" />";
        Path inventory = writeInventory(root, "mod.txt", List.of(keep, stale));

        ShrinkDetektWarningInventoriesAction.shrink(Map.of("mod", report.toFile()), Map.of("mod", inventory.toFile()), ignored -> {});

        assertEquals(keep + "\n", Files.readString(inventory));
        DetektWarningRatchetAction.verify(Map.of("mod", report.toFile()), Map.of("mod", inventory.toFile()), ignored -> {});
    }

    @Test
    void shrinkActionRefusesAndLeavesFilesUntouchedWhenAdditionsExist(@TempDir Path root) throws IOException {
        Path report = writeReport(
            root,
            "mod.xml",
            List.of("<error line=\"1\" column=\"1\" severity=\"warning\" message=\"added\" source=\"detekt.MagicNumber\" />"));
        String stale = "src/Foo.kt|<error severity=\"warning\" message=\"stale\" source=\"detekt.LongMethod\" />";
        Path inventory = writeInventory(root, "mod.txt", List.of(stale));

        GradleException failure = assertThrows(
            GradleException.class,
            () -> ShrinkDetektWarningInventoriesAction.shrink(Map.of("mod", report.toFile()), Map.of("mod", inventory.toFile()), ignored -> {}));
        assertTrue(failure.getMessage().contains("1 added warnings exist"));
        assertEquals(stale + "\n", Files.readString(inventory));
    }

    private static Path writeReport(Path root, String name, List<String> errorElements) throws IOException {
        StringBuilder xml = new StringBuilder();
        xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<checkstyle version=\"4.3\">\n");
        if (!errorElements.isEmpty()) {
            xml.append("  <file name=\"src/Foo.kt\">\n");
            for (String error : errorElements) {
                xml.append("    ").append(error).append('\n');
            }
            xml.append("  </file>\n");
        }
        xml.append("</checkstyle>\n");
        Path file = root.resolve(name);
        Files.writeString(file, xml.toString());
        return file;
    }

    private static Path writeInventory(Path root, String name, List<String> entries) throws IOException {
        Path file = root.resolve(name);
        String content = entries.isEmpty() ? "" : String.join("\n", entries) + "\n";
        Files.writeString(file, content);
        return file;
    }
}
