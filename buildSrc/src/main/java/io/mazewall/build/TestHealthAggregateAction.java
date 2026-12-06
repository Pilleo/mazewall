package io.mazewall.build;

import groovy.json.JsonException;
import groovy.json.JsonOutput;
import groovy.json.JsonSlurper;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.gradle.api.Action;
import org.gradle.api.GradleException;
import org.gradle.api.provider.Provider;
import org.gradle.api.Task;

/** Deterministically combines per-fork test-health fragments without treating old files as fresh. */
public final class TestHealthAggregateAction implements Action<Task> {
    private static final int MAX_FRAGMENT_BYTES = 8 * 1024 * 1024;
    private static final Set<String> EXECUTION_STATUSES = Set.of("completed", "aborted", "failed");
    private final File fragments;
    private final File output;
    private final List<String> expectedTasks;
    private final Provider<TestHealthInvocation> invocation;

    public TestHealthAggregateAction(
        File fragments,
        File output,
        List<String> expectedTasks,
        Provider<TestHealthInvocation> invocation
    ) {
        this.fragments = fragments;
        this.output = output;
        this.expectedTasks = List.copyOf(expectedTasks);
        this.invocation = invocation;
    }

    @Override
    public void execute(Task task) {
        try {
            aggregate(fragments, output, expectedTasks, invocation.get().token());
        } catch (IOException failure) {
            throw new GradleException("Cannot aggregate test-health evidence", failure);
        }
    }

    static void aggregate(File fragments, File output, List<String> expectedTasks, String invocationToken) throws IOException {
        var aggregate = output.toPath();
        Files.deleteIfExists(aggregate);
        List<String> reports = new ArrayList<>();
        Set<String> executed = new HashSet<>();
        Set<String> knownTasks = Set.copyOf(expectedTasks);
        Set<String> staleTasks = new HashSet<>();
        if (fragments.isDirectory()) {
            try (var paths = Files.list(fragments.toPath())) {
                for (var path : paths.filter(candidate -> candidate.toString().endsWith(".json")).sorted().toList()) {
                    String report = readFragment(path);
                    Map<?, ?> fields = parseFragment(path, report);
                    String taskPath = requiredString(fields, "taskPath", path);
                    String invocation = requiredString(fields, "invocationToken", path);
                    if (!EXECUTION_STATUSES.contains(requiredString(fields, "executionStatus", path))) {
                        throw new IllegalArgumentException("Malformed test-health fragment " + path + ": invalid executionStatus");
                    }
                    if (!invocationToken.equals(invocation)) {
                        staleTasks.add(taskPath);
                    } else {
                        if (!knownTasks.contains(taskPath)) {
                            throw new IllegalArgumentException("Unexpected test-health task " + taskPath + " in " + path);
                        }
                        executed.add(taskPath);
                        reports.add(JsonOutput.toJson(fields));
                    }
                }
            }
        }
        List<String> absent = expectedTasks.stream().filter(task -> !executed.contains(task)).sorted().toList();
        if (!staleTasks.isEmpty()) {
            throw new IllegalStateException(
                "Stale test-health fragments from another build invocation: current tasks "
                    + executed.stream().sorted().toList()
                    + ", stale tasks " + staleTasks.stream().sorted().toList()
                    + ", missing current tasks " + absent
            );
        }
        String json = "{\n  \"freshForks\": [\n    " + String.join(",\n    ", reports)
            + "\n  ],\n  \"invocationToken\": " + quote(invocationToken)
            + ",\n  \"currentTasks\": ["
            + executed.stream().sorted().map(TestHealthAggregateAction::quote).collect(java.util.stream.Collectors.joining(", "))
            + "],\n  \"cachedOrNotExecutedTasks\": ["
            + absent.stream().map(TestHealthAggregateAction::quote).collect(java.util.stream.Collectors.joining(", "))
            + "]\n}\n";
        Files.createDirectories(aggregate.getParent());
        var temporary = Files.createTempFile(aggregate.getParent(), output.getName(), ".tmp");
        try {
            Files.writeString(temporary, json, StandardCharsets.UTF_8);
            try {
                Files.move(temporary, aggregate, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException unsupported) {
                Files.move(temporary, aggregate, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | RuntimeException failure) {
            try {
                Files.deleteIfExists(temporary);
            } catch (IOException | RuntimeException cleanupFailure) {
                failure.addSuppressed(cleanupFailure);
            }
            throw failure;
        }
    }

    private static String readFragment(Path path) throws IOException {
        byte[] bytes;
        try (var source = Files.newInputStream(path)) {
            bytes = source.readNBytes(MAX_FRAGMENT_BYTES + 1);
        }
        if (bytes.length > MAX_FRAGMENT_BYTES) {
            throw new IllegalArgumentException("Test-health fragment exceeds " + MAX_FRAGMENT_BYTES + " bytes: " + path);
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString().trim();
        } catch (CharacterCodingException failure) {
            throw new IllegalArgumentException("Test-health fragment has invalid UTF-8: " + path, failure);
        }
    }

    private static Map<?, ?> parseFragment(Path path, String report) {
        if (report.isBlank()) {
            throw new IllegalArgumentException("Malformed test-health fragment " + path + ": expected an object");
        }
        try {
            if (new JsonSlurper().parseText(report) instanceof Map<?, ?> fields) return fields;
        } catch (JsonException failure) {
            throw new IllegalArgumentException("Malformed test-health fragment " + path, failure);
        }
        throw new IllegalArgumentException("Malformed test-health fragment " + path + ": expected an object");
    }

    private static String requiredString(Map<?, ?> fields, String name, Path path) {
        if (fields.get(name) instanceof String value && !value.isBlank()) return value;
        throw new IllegalArgumentException("Malformed test-health fragment " + path + ": missing or invalid " + name);
    }

    private static String quote(String value) {
        StringBuilder escaped = new StringBuilder(value.length() + 16).append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\' -> escaped.append("\\\\");
                case '"' -> escaped.append("\\\"");
                case '\b' -> escaped.append("\\b");
                case '\f' -> escaped.append("\\f");
                case '\n' -> escaped.append("\\n");
                case '\r' -> escaped.append("\\r");
                case '\t' -> escaped.append("\\t");
                default -> {
                    if (c < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) c));
                    } else {
                        escaped.append(c);
                    }
                }
            }
        }
        return escaped.append('"').toString();
    }
}
