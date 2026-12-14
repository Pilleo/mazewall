package io.mazewall.build;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BacklogIndexValidatorTest {

    @Test
    void refreshesActiveTableAndValidatesAllSupportedStatuses(@TempDir Path root) throws IOException {
        Files.createDirectories(root.resolve("resolved"));
        Path index = root.resolve("README.md");
        Files.writeString(
            index,
            """
            # Backlog

            *Total Active Issues:* 0 | *Total Resolved Issues:* 0

            <!-- backlog-active-table:start -->
            stale
            <!-- backlog-active-table:end -->
            """);
        Files.writeString(
            root.resolve("issue-20261214-000001-open-low.md"),
            """
            ---
            title: "Low open item"
            severity: "LOW"
            status: "open"
            ---
            """);
        Files.writeString(
            root.resolve("issue-20261214-000002-blocked-high.md"),
            """
            ---
            title: "High blocked item | pipe"
            severity: "HIGH"
            status: "blocked"
            blocked_by:
              - "issue-20261214-000001-open-low"
            ---
            """);
        Files.writeString(
            root.resolve("resolved/issue-20261214-000003-done.md"),
            """
            ---
            title: "Fixed"
            severity: "MEDIUM"
            status: "resolved"
            ---
            """);
        Files.writeString(
            root.resolve("resolved/issue-20261214-000004-wontfix.md"),
            """
            ---
            title: "Physics limit"
            severity: "MEDIUM"
            status: "wont-fix"
            ---
            """);
        Files.writeString(
            root.resolve("resolved/issue-20261214-000005-superseded.md"),
            """
            ---
            title: "Moved to IDEAS"
            severity: "LOW"
            status: "superseded"
            ---
            """);

        BacklogIndexValidator.refreshTotals(index);
        String refreshed = Files.readString(index);
        assertTrue(refreshed.contains("*Total Active Issues:* 2 | *Total Resolved Issues:* 3"));
        assertTrue(refreshed.contains("| [issue-20261214-000002-blocked-high.md](issue-20261214-000002-blocked-high.md) | HIGH | blocked | High blocked item \\| pipe |"));
        assertTrue(refreshed.indexOf("000002-blocked-high.md") < refreshed.indexOf("000001-open-low.md"));

        // Second refresh is idempotent.
        BacklogIndexValidator.refreshTotals(index);
        assertEquals(refreshed, Files.readString(index));

        BacklogIndexValidator.validate(index);
    }

    @Test
    void rejectsDeferredStatus(@TempDir Path root) throws IOException {
        Files.createDirectories(root.resolve("resolved"));
        Path index = writeEmptyIndex(root);
        Files.writeString(
            root.resolve("issue-20261214-000010-deferred.md"),
            """
            ---
            title: "Legacy deferred"
            status: "deferred"
            ---
            """);

        IllegalArgumentException ex = assertThrows(
            IllegalArgumentException.class,
            () -> BacklogIndexValidator.validate(index));
        assertTrue(ex.getMessage().contains("Unknown backlog status deferred"));
    }

    @Test
    void rejectsBlockedWithoutNonEmptyBlockedBy(@TempDir Path root) throws IOException {
        Files.createDirectories(root.resolve("resolved"));
        Path index = writeEmptyIndex(root);
        Path issue = root.resolve("issue-20261214-000011-blocked.md");
        Files.writeString(
            issue,
            """
            ---
            title: "Missing blocker"
            status: "blocked"
            blocked_by: []
            ---
            """);

        IllegalArgumentException ex = assertThrows(
            IllegalArgumentException.class,
            () -> BacklogIndexValidator.validate(index));
        assertTrue(ex.getMessage().contains("requires non-empty blocked_by"));

        Files.writeString(
            issue,
            """
            ---
            title: "Valid inline blocker"
            status: "blocked"
            blocked_by: ["issue-123"]
            ---
            """);
        BacklogIndexValidator.refreshTotals(index);
        BacklogIndexValidator.validate(index);
    }

    @Test
    void rejectsStatusLocationMismatch(@TempDir Path root) throws IOException {
        Files.createDirectories(root.resolve("resolved"));
        Path index = writeEmptyIndex(root);
        Files.writeString(
            root.resolve("issue-20261214-000012-wrong-dir.md"),
            """
            ---
            title: "Superseded outside resolved"
            status: "superseded"
            ---
            """);

        IllegalArgumentException ex = assertThrows(
            IllegalArgumentException.class,
            () -> BacklogIndexValidator.validate(index));
        assertTrue(ex.getMessage().contains("status/location mismatch"));
    }

    private static Path writeEmptyIndex(Path root) throws IOException {
        Path index = root.resolve("README.md");
        Files.writeString(
            index,
            """
            # Backlog

            *Total Active Issues:* 0 | *Total Resolved Issues:* 0

            <!-- backlog-active-table:start -->
            <!-- backlog-active-table:end -->
            """);
        return index;
    }
}
