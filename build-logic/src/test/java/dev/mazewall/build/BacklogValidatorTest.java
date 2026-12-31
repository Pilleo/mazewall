package dev.mazewall.build;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BacklogValidatorTest {

    @Test
    void acceptsEmptyBacklogWithGitkeep(@TempDir Path root) throws IOException {
        Files.writeString(root.resolve(".gitkeep"), "");
        BacklogValidator.validate(root);
    }

    @Test
    void acceptsOpenAndBlockedIssuesWithoutLineCountCap(@TempDir Path root) throws IOException {
        Files.writeString(root.resolve(".gitkeep"), "");
        StringBuilder richBody = new StringBuilder();
        richBody.append(
            """
            ---
            title: "Complex debugging open item"
            severity: "LOW"
            status: "open"
            ---

            """);
        for (int i = 0; i < 140; i++) {
            richBody.append("- Investigation trace line ").append(i).append('\n');
        }
        Files.writeString(root.resolve("issue-20261215-000001-open-low.md"), richBody.toString());
        Files.writeString(
            root.resolve("issue-20261215-000002-blocked-high.md"),
            """
            ---
            title: "High blocked item"
            severity: "HIGH"
            status: "blocked"
            blocked_by:
              - "issue-20261215-000001-open-low"
            ---
            """);

        BacklogValidator.validate(root);
    }

    @Test
    void rejectsClosedStatusesInHead(@TempDir Path root) throws IOException {
        for (String status : new String[] {"resolved", "wont-fix", "superseded", "deferred"}) {
            Path issue = root.resolve("issue-20261215-000010-" + status + ".md");
            Files.writeString(
                issue,
                """
                ---
                title: "Should be removed"
                status: "%s"
                ---
                """.formatted(status));

            IllegalArgumentException ex = assertThrows(
                IllegalArgumentException.class,
                () -> BacklogValidator.validate(root));
            assertTrue(ex.getMessage().contains("open' or 'blocked"), status + ": " + ex.getMessage());
            Files.delete(issue);
        }
    }

    @Test
    void rejectsRetiredIndexAndSubdirectories(@TempDir Path root) throws IOException {
        Path readme = root.resolve("README.md");
        Files.writeString(readme, "# Retired\n");
        IllegalArgumentException readmeEx = assertThrows(
            IllegalArgumentException.class,
            () -> BacklogValidator.validate(root));
        assertTrue(readmeEx.getMessage().contains("Retired backlog index"));
        Files.delete(readme);

        Files.createDirectories(root.resolve("resolved"));
        IllegalArgumentException dirEx = assertThrows(
            IllegalArgumentException.class,
            () -> BacklogValidator.validate(root));
        assertTrue(dirEx.getMessage().contains("Subdirectories are forbidden"));
    }

    @Test
    void rejectsBlockedWithoutNonEmptyBlockedBy(@TempDir Path root) throws IOException {
        Path issue = root.resolve("issue-20261215-000011-blocked.md");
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
            () -> BacklogValidator.validate(root));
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
        BacklogValidator.validate(root);
    }

    @Test
    void rejectsDuplicateIdsAndBannedReferences(@TempDir Path root) throws IOException {
        Files.writeString(
            root.resolve("issue-20261215-000020-a.md"),
            """
            ---
            title: "Bad link"
            status: "open"
            ---
            See [sibling](issue-20261215-000021-b.md).
            """);
        IllegalArgumentException refEx = assertThrows(
            IllegalArgumentException.class,
            () -> BacklogValidator.validate(root));
        assertTrue(refEx.getMessage().contains("forbidden/retired reference"));

        Files.writeString(
            root.resolve("issue-20261215-000020-a.md"),
            """
            ---
            title: "Duplicate 1"
            status: "open"
            ---
            <!-- id: same-id -->
            """);
        Files.writeString(
            root.resolve("issue-20261215-000021-b.md"),
            """
            ---
            title: "Duplicate 2"
            status: "open"
            ---
            <!-- id: same-id -->
            """);
        IllegalArgumentException dupEx = assertThrows(
            IllegalArgumentException.class,
            () -> BacklogValidator.validate(root));
        assertTrue(dupEx.getMessage().contains("Duplicate backlog issue id same-id"));
    }
}
