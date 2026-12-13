package io.mazewall.build;

import java.util.List;
import java.util.Set;
import org.gradle.StartParameter;
import org.gradle.api.GradleException;

/**
 * Coordinates opt-in {@code *Focused} kernel test tasks so filtered iteration does not
 * overwrite canonical {@code integrationTest} / {@code integrationTestFreshJvm} task history.
 */
public final class FocusedTestTasks {
    private static final Set<String> AGGREGATE_VERIFICATION_TASKS =
        Set.of("build", "check", "unitCheck", "kernelCheck", "mergeCheck");

    private FocusedTestTasks() {}

    public static boolean requested(StartParameter startParameter) {
        return requested(startParameter.getTaskNames());
    }

    public static boolean requested(List<String> taskNames) {
        boolean hasFocused =
            taskNames.stream()
                .map(FocusedTestTasks::simpleTaskName)
                .anyMatch(name -> name.endsWith("Focused"));
        if (hasFocused) {
            boolean hasAggregate =
                taskNames.stream()
                    .map(FocusedTestTasks::simpleTaskName)
                    .anyMatch(AGGREGATE_VERIFICATION_TASKS::contains);
            if (hasAggregate) {
                throw new GradleException(
                    "Focused test tasks cannot be combined with aggregate verification tasks "
                        + "(build/check/unitCheck/kernelCheck/mergeCheck).");
            }
        }
        return hasFocused;
    }

    public static boolean allRequestedFocused(StartParameter startParameter) {
        return allRequestedFocused(startParameter.getTaskNames());
    }

    public static boolean allRequestedFocused(List<String> taskNames) {
        return !taskNames.isEmpty()
            && taskNames.stream()
                .map(FocusedTestTasks::simpleTaskName)
                .allMatch(name -> name.endsWith("Focused"));
    }

    private static String simpleTaskName(String raw) {
        int lastColon = raw.lastIndexOf(':');
        return lastColon < 0 ? raw : raw.substring(lastColon + 1);
    }
}
