package io.mazewall.build;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pure filesystem validator for backlog totals, identity, links, status and index membership. */
final class BacklogIndexValidator {
    private static final Set<String> ACTIVE_STATUSES = Set.of("open", "blocked");
    private static final Set<String> CLOSED_STATUSES = Set.of("resolved", "wont-fix", "superseded");
    private static final String TABLE_START = "<!-- backlog-active-table:start -->";
    private static final String TABLE_END = "<!-- backlog-active-table:end -->";
    private static final Pattern SUMMARY = Pattern.compile(
        "^\\*Total Active Issues:\\* (\\d+) \\| \\*Total Resolved Issues:\\* (\\d+)$", Pattern.MULTILINE);
    private static final Pattern ROW = Pattern.compile("^\\| \\[[^]]+]\\(([^)]+\\.md)\\) \\|", Pattern.MULTILINE);
    private static final Pattern ARCHIVED_ROW = Pattern.compile("^\\| Archived \\[[^]]+]\\(([^)]+\\.md)\\)[^\\r\\n|]*\\|", Pattern.MULTILINE);
    private static final Pattern FRONTMATTER = Pattern.compile("\\A---\\R([\\s\\S]*?)\\R---(?:\\R|\\z)");
    private static final Pattern STATUS = Pattern.compile("(?m)^status:\\s*[\"']?([^\"'\\s]+)");
    private static final Pattern SEVERITY = Pattern.compile("(?m)^severity:\\s*[\"']?([^\"'\\s]+)");
    private static final Pattern TITLE = Pattern.compile("(?m)^title:\\s*(.+?)\\s*$");
    private static final Pattern BLOCKED_BY = Pattern.compile("(?m)^blocked_by:\\s*(.*)$");
    private static final Pattern YAML_LIST_ITEM = Pattern.compile("^\\s+-\\s+(.+?)\\s*$");
    private static final Pattern ID = Pattern.compile("(?m)^<!-- id:\\s*([^\\s]+)");

    private BacklogIndexValidator() {}

    static void validate(Path index) throws IOException {
        String text = Files.readString(index, StandardCharsets.UTF_8);
        Totals declared = readSummary(text);
        Inventory inventory = inspectInventory(index.getParent(), text);
        Totals actual = inventory.totals();
        if (!declared.equals(actual)) {
            throw new IllegalArgumentException("Backlog totals are stale: declared active/resolved=" + declared.active + "/"
                + declared.resolved + ", actual=" + actual.active + "/" + actual.resolved
                + ". After correcting index membership, run ./gradlew refreshBacklogTotals");
        }
    }

    static void refreshTotals(Path index) throws IOException {
        String text = Files.readString(index, StandardCharsets.UTF_8);
        Inventory inventory = collectInventory(index.getParent());
        String updated = renderActiveTable(text, index.getParent(), inventory.activeEntries());
        Totals declared = readSummary(updated);
        Totals actual = inventory.totals();
        if (!declared.equals(actual)) {
            String summary = "*Total Active Issues:* " + actual.active + " | *Total Resolved Issues:* " + actual.resolved;
            updated = SUMMARY.matcher(updated).replaceFirst(Matcher.quoteReplacement(summary));
        }
        if (!updated.equals(text)) {
            Files.writeString(index, updated, StandardCharsets.UTF_8);
        }
    }

    private static Totals readSummary(String text) {
        Matcher summary = SUMMARY.matcher(text);
        if (!summary.find()) throw new IllegalArgumentException("Backlog index must contain exactly one total summary");
        Totals declared = new Totals(Integer.parseInt(summary.group(1)), Integer.parseInt(summary.group(2)));
        if (summary.find()) throw new IllegalArgumentException("Backlog index must contain exactly one total summary");
        return declared;
    }

    private static Inventory collectInventory(Path backlog) throws IOException {
        List<ActiveEntry> active = new ArrayList<>();
        List<Path> resolved = new ArrayList<>();
        Map<String, Path> identities = new HashMap<>();
        try (var paths = Files.walk(backlog)) {
            paths.filter(Files::isRegularFile)
                .filter(path -> path.getFileName().toString().startsWith("issue-"))
                .filter(path -> path.getFileName().toString().endsWith(".md"))
                .sorted()
                .forEach(path -> classify(backlog, path, active, resolved, identities));
        }
        return new Inventory(List.copyOf(active), List.copyOf(resolved));
    }

    private static Inventory inspectInventory(Path backlog, String text) throws IOException {
        Inventory inventory = collectInventory(backlog);
        Set<Path> indexed = new HashSet<>();
        Matcher row = ROW.matcher(text);
        while (row.find()) {
            Path target = checkedIndexTarget(backlog, row.group(1));
            if (!indexed.add(target)) throw new IllegalArgumentException("Duplicate backlog index entry: " + row.group(1));
        }

        Set<Path> activeSet = inventory.activePaths();
        if (!indexed.equals(activeSet)) {
            Set<Path> missing = new HashSet<>(activeSet);
            missing.removeAll(indexed);
            Set<Path> stale = new HashSet<>(indexed);
            stale.removeAll(activeSet);
            throw new IllegalArgumentException("Backlog index membership mismatch; missing=" + relative(backlog, missing)
                + ", non-active=" + relative(backlog, stale));
        }
        Set<Path> resolvedSet = Set.copyOf(inventory.resolved());
        Set<Path> archived = new HashSet<>();
        Matcher archivedRow = ARCHIVED_ROW.matcher(text);
        while (archivedRow.find()) {
            String link = archivedRow.group(1);
            Path target = checkedIndexTarget(backlog, link);
            if (!resolvedSet.contains(target)) {
                throw new IllegalArgumentException("Archived backlog link is not a resolved issue: " + link);
            }
            if (!archived.add(target)) {
                throw new IllegalArgumentException("Duplicate archived backlog index entry: " + link);
            }
        }
        return inventory;
    }

    private static String renderActiveTable(String text, Path backlog, List<ActiveEntry> entries) {
        int start = text.indexOf(TABLE_START);
        int end = text.indexOf(TABLE_END);
        if (start < 0 && end < 0) return text;
        if (start < 0 || end < 0 || end < start) {
            throw new IllegalArgumentException("Backlog index has mismatched active table markers");
        }
        StringBuilder table = new StringBuilder();
        table.append(TABLE_START).append('\n');
        table.append("| Issue | Severity | Status | Summary |\n");
        table.append("|---|---|---|---|\n");
        entries.stream()
            .sorted(Comparator.comparingInt((ActiveEntry entry) -> severityRank(entry.severity()))
                .thenComparing(entry -> normalizedRelative(backlog, entry.path())))
            .forEach(entry -> {
                String rel = normalizedRelative(backlog, entry.path());
                table.append("| [").append(rel).append("](").append(rel).append(") | ")
                    .append(entry.severity()).append(" | ")
                    .append(entry.status()).append(" | ")
                    .append(escapeCell(entry.title())).append(" |\n");
            });
        table.append(TABLE_END);
        return text.substring(0, start) + table + text.substring(end + TABLE_END.length());
    }

    private static int severityRank(String severity) {
        return switch (severity.toUpperCase(Locale.ROOT)) {
            case "HIGH" -> 0;
            case "MEDIUM" -> 1;
            case "LOW" -> 2;
            case "ENHANCEMENT" -> 3;
            default -> 4;
        };
    }

    private static String normalizedRelative(Path backlog, Path path) {
        return backlog.relativize(path).toString().replace('\\', '/');
    }

    private static String escapeCell(String text) {
        return text.replace("|", "\\|").replaceAll("\\s+", " ").trim();
    }

    private static Path checkedIndexTarget(Path backlog, String link) {
        Path target = backlog.resolve(link).normalize();
        if (!target.startsWith(backlog)) throw new IllegalArgumentException("Backlog link escapes index directory: " + link);
        if (!Files.isRegularFile(target)) throw new IllegalArgumentException("Broken backlog link: " + link);
        return target;
    }

    private record Totals(int active, int resolved) {}

    private record ActiveEntry(Path path, String severity, String status, String title) {}

    private record Inventory(List<ActiveEntry> activeEntries, List<Path> resolved) {
        Totals totals() {
            return new Totals(activeEntries.size(), resolved.size());
        }

        Set<Path> activePaths() {
            Set<Path> paths = new HashSet<>(activeEntries.size());
            for (ActiveEntry entry : activeEntries) paths.add(entry.path());
            return Set.copyOf(paths);
        }
    }

    private static void classify(Path backlog, Path path, List<ActiveEntry> active, List<Path> resolved, Map<String, Path> identities) {
        try {
            String text = Files.readString(path, StandardCharsets.UTF_8);
            String frontmatter = extractFrontmatter(text);
            Matcher status = STATUS.matcher(frontmatter);
            if (!status.find()) throw new IllegalArgumentException("Backlog issue has no status: " + backlog.relativize(path));
            String statusName = status.group(1).toLowerCase(Locale.ROOT);
            if (!CLOSED_STATUSES.contains(statusName) && !ACTIVE_STATUSES.contains(statusName)) {
                throw new IllegalArgumentException("Unknown backlog status " + status.group(1)
                    + " (active: open, blocked; resolved/: resolved, wont-fix, superseded): " + backlog.relativize(path));
            }
            boolean resolvedLocation = path.startsWith(backlog.resolve("resolved"));
            boolean closedStatus = CLOSED_STATUSES.contains(statusName);
            if (resolvedLocation != closedStatus) {
                throw new IllegalArgumentException("Backlog status/location mismatch: " + backlog.relativize(path));
            }
            if ("blocked".equals(statusName) && !hasNonEmptyBlockedBy(frontmatter)) {
                throw new IllegalArgumentException("Blocked backlog issue requires non-empty blocked_by field: " + backlog.relativize(path));
            }
            Matcher id = ID.matcher(text);
            String identity = id.find() ? id.group(1) : path.getFileName().toString().replaceFirst("\\.md$", "");
            Path prior = identities.putIfAbsent(identity, path);
            if (prior != null) throw new IllegalArgumentException("Duplicate backlog issue id " + identity + ": "
                + backlog.relativize(prior) + " and " + backlog.relativize(path));
            if (resolvedLocation) {
                resolved.add(path);
            } else {
                active.add(new ActiveEntry(path, readSeverity(frontmatter), statusName, readTitle(frontmatter, path)));
            }
        } catch (IOException failure) {
            throw new IllegalArgumentException("Cannot read backlog issue " + path, failure);
        }
    }

    private static String extractFrontmatter(String text) {
        Matcher matcher = FRONTMATTER.matcher(text);
        return matcher.find() ? matcher.group(1) : text;
    }

    private static boolean hasNonEmptyBlockedBy(String frontmatter) {
        Matcher matcher = BLOCKED_BY.matcher(frontmatter);
        if (!matcher.find()) return false;
        String inline = unquote(matcher.group(1).trim());
        if (!inline.isEmpty()) {
            if ("[]".equals(inline) || "null".equalsIgnoreCase(inline) || "~".equals(inline)) return false;
            if (inline.startsWith("[") && inline.endsWith("]")) {
                return !unquote(inline.substring(1, inline.length() - 1).trim()).isEmpty();
            }
            return true;
        }
        String tail = frontmatter.substring(matcher.end());
        for (String line : tail.split("\\R")) {
            if (line.trim().isEmpty()) continue;
            Matcher item = YAML_LIST_ITEM.matcher(line);
            if (item.matches()) {
                if (!unquote(item.group(1).trim()).isEmpty()) return true;
                continue;
            }
            if (Character.isWhitespace(line.charAt(0))) continue;
            break;
        }
        return false;
    }

    private static String readSeverity(String frontmatter) {
        Matcher severity = SEVERITY.matcher(frontmatter);
        return severity.find() ? severity.group(1).toUpperCase(Locale.ROOT) : "MEDIUM";
    }

    private static String readTitle(String frontmatter, Path path) {
        Matcher title = TITLE.matcher(frontmatter);
        if (!title.find()) return path.getFileName().toString().replaceFirst("\\.md$", "");
        return unquote(title.group(1).trim());
    }

    private static String unquote(String value) {
        if (value.length() >= 2
            && ((value.startsWith("\"") && value.endsWith("\"")) || (value.startsWith("'") && value.endsWith("'")))) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }

    private static List<String> relative(Path root, Set<Path> paths) {
        return paths.stream().map(root::relativize).map(Path::toString).sorted().toList();
    }
}
