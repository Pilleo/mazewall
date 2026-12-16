package io.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import org.gradle.api.Action;
import org.gradle.api.GradleException;
import org.gradle.api.Task;

/** Removes stale Detekt warning inventory entries while refusing to adopt any added warnings. */
public final class ShrinkDetektWarningInventoriesAction implements Action<Task> {
    private final Map<String, File> reports;
    private final Map<String, File> inventories;

    public ShrinkDetektWarningInventoriesAction(Map<String, File> reports, Map<String, File> inventories) {
        this.reports = new TreeMap<>(reports);
        this.inventories = new TreeMap<>(inventories);
    }

    @Override
    public void execute(Task task) {
        shrink(reports, inventories, message -> task.getLogger().lifecycle("{}", message));
    }

    static void shrink(Map<String, File> reports, Map<String, File> inventories, Consumer<String> log) {
        int additions = 0;
        Map<File, List<String>> updates = new LinkedHashMap<>();
        for (Map.Entry<String, File> report : new TreeMap<>(reports).entrySet()) {
            String key = report.getKey();
            File inventoryFile = inventories.get(key);
            if (inventoryFile == null) {
                throw new GradleException("Missing Detekt warning inventory mapping for " + key);
            }
            try {
                List<String> expected = Files.readAllLines(inventoryFile.toPath(), StandardCharsets.UTF_8);
                List<String> actual = DetektWarningRatchetAction.normalize(
                    Files.readAllLines(report.getValue().toPath(), StandardCharsets.UTF_8));
                List<String> added = DetektWarningRatchetAction.subtract(actual, expected);
                List<String> removed = DetektWarningRatchetAction.subtract(expected, actual);
                additions += added.size();
                added.forEach(finding -> log.accept(key + " ADDED " + finding));
                if (!removed.isEmpty()) {
                    log.accept(key + ": shrank inventory by " + removed.size() + " entries (now " + actual.size() + ")");
                    updates.put(inventoryFile, actual);
                }
            } catch (IOException failure) {
                throw new GradleException("Cannot update Detekt warning inventory for " + key, failure);
            }
        }
        if (additions != 0) {
            throw new GradleException(
                "Cannot shrink Detekt warning inventories while " + additions + " added warnings exist. Fix new warnings first.");
        }
        for (Map.Entry<File, List<String>> update : updates.entrySet()) {
            try {
                String content = update.getValue().isEmpty() ? "" : String.join("\n", update.getValue()) + "\n";
                Files.writeString(update.getKey().toPath(), content, StandardCharsets.UTF_8);
            } catch (IOException failure) {
                throw new GradleException("Failed to write " + update.getKey(), failure);
            }
        }
    }
}
