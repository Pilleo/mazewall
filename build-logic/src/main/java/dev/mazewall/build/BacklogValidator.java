package dev.mazewall.build;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pure filesystem validator for the hot-only backlog directory (open and blocked issues only). */
final class BacklogValidator {
    private static final Set<String> ACTIVE_STATUSES = Set.of("open", "blocked");
    private static final Pattern FRONTMATTER = Pattern.compile("\\A---\\R([\\s\\S]*?)\\R---(?:\\R|\\z)");
    private static final Pattern STATUS = Pattern.compile("(?m)^status:\\s*[\"']?([^\"'\\s]+)");
    private static final Pattern BLOCKED_BY = Pattern.compile("(?m)^blocked_by:\\s*(.*)$");
    private static final Pattern YAML_LIST_ITEM = Pattern.compile("^\\s+-\\s+(.+?)\\s*$");
    private static final Pattern ID = Pattern.compile("(?m)^<!-- id:\\s*([^\\s]+)");
    private static final Pattern BANNED_REFS = Pattern.compile(
        "\\.superpowers/|build/scratch/|\\]\\((?:\\./)?(?:resolved/|README\\.md|HISTORY\\.md|issue-[^)]+\\.md)");

    private BacklogValidator() {}

    static void validate(Path backlogDir) throws IOException {
        if (!Files.isDirectory(backlogDir)) {
            throw new IllegalArgumentException("Backlog directory does not exist: " + backlogDir);
        }
        Map<String, Path> identities = new HashMap<>();
        List<Path> entries;
        try (var stream = Files.list(backlogDir)) {
            entries = stream.sorted().toList();
        }
        for (Path entry : entries) {
            String name = entry.getFileName().toString();
            if (Files.isDirectory(entry)) {
                throw new IllegalArgumentException(
                    "Subdirectories are forbidden in hot-only backlog (found " + name + "/; archive closed issues via git rm)");
            }
            if (".gitkeep".equals(name)) {
                continue;
            }
            if ("README.md".equals(name) || "HISTORY.md".equals(name)) {
                throw new IllegalArgumentException("Retired backlog index/history file is forbidden: " + name);
            }
            if (!Files.isRegularFile(entry) || !name.startsWith("issue-") || !name.endsWith(".md")) {
                throw new IllegalArgumentException("Unexpected backlog entry (expected issue-*.md or .gitkeep): " + name);
            }
            validateIssue(backlogDir, entry, identities);
        }
    }

    private static void validateIssue(Path backlogDir, Path path, Map<String, Path> identities) throws IOException {
        String rel = backlogDir.relativize(path).toString();
        String text = Files.readString(path, StandardCharsets.UTF_8);
        Matcher fm = FRONTMATTER.matcher(text);
        if (!fm.find()) {
            throw new IllegalArgumentException("Backlog issue missing YAML frontmatter: " + rel);
        }
        String frontmatter = fm.group(1);
        Matcher status = STATUS.matcher(frontmatter);
        if (!status.find()) {
            throw new IllegalArgumentException("Backlog issue has no status: " + rel);
        }
        String statusName = status.group(1).toLowerCase(Locale.ROOT);
        if (!ACTIVE_STATUSES.contains(statusName)) {
            throw new IllegalArgumentException(
                "Hot-only backlog permits only status 'open' or 'blocked' (found '"
                    + status.group(1) + "' in " + rel + "; close finished issues via git rm)");
        }
        if ("blocked".equals(statusName) && !hasNonEmptyBlockedBy(frontmatter)) {
            throw new IllegalArgumentException("Blocked backlog issue requires non-empty blocked_by field: " + rel);
        }
        Matcher banned = BANNED_REFS.matcher(text);
        if (banned.find()) {
            throw new IllegalArgumentException(
                "Backlog issue contains forbidden/retired reference '" + banned.group() + "': " + rel);
        }
        Matcher id = ID.matcher(text);
        String identity = id.find() ? id.group(1) : path.getFileName().toString().replaceFirst("\\.md$", "");
        Path prior = identities.putIfAbsent(identity, path);
        if (prior != null) {
            throw new IllegalArgumentException(
                "Duplicate backlog issue id " + identity + ": " + backlogDir.relativize(prior) + " and " + rel);
        }
    }

    private static boolean hasNonEmptyBlockedBy(String frontmatter) {
        Matcher matcher = BLOCKED_BY.matcher(frontmatter);
        if (!matcher.find()) {
            return false;
        }
        String inline = unquote(matcher.group(1).trim());
        if (!inline.isEmpty()) {
            if ("[]".equals(inline) || "null".equalsIgnoreCase(inline) || "~".equals(inline)) {
                return false;
            }
            if (inline.startsWith("[") && inline.endsWith("]")) {
                return !unquote(inline.substring(1, inline.length() - 1).trim()).isEmpty();
            }
            return true;
        }
        String tail = frontmatter.substring(matcher.end());
        for (String line : tail.split("\\R")) {
            if (line.trim().isEmpty()) {
                continue;
            }
            Matcher item = YAML_LIST_ITEM.matcher(line);
            if (item.matches()) {
                if (!unquote(item.group(1).trim()).isEmpty()) {
                    return true;
                }
                continue;
            }
            if (Character.isWhitespace(line.charAt(0))) {
                continue;
            }
            break;
        }
        return false;
    }

    private static String unquote(String value) {
        if (value.length() >= 2
            && ((value.startsWith("\"") && value.endsWith("\"")) || (value.startsWith("'") && value.endsWith("'")))) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }
}
