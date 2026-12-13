package io.mazewall.build;

import java.util.List;
import org.gradle.api.Plugin;
import org.gradle.api.Project;
import org.gradle.api.Task;
import org.gradle.api.tasks.Delete;
import org.gradle.api.tasks.TaskProvider;
import org.gradle.api.tasks.testing.Test;

/** Root convention for fresh kernel evidence and fork health, without changing test selection. */
public final class TestHealthPlugin implements Plugin<Project> {
    private static final String FRAGMENT_DIRECTORY = "reports/test-health/fragments";
    private static final String AGGREGATE_FILE = "reports/test-health/test-tier-health.json";

    @Override
    public void apply(Project root) {
        if (root != root.getRootProject()) {
            throw new IllegalArgumentException("io.mazewall.test-health must be applied to the root project");
        }
        var fragments = root.getLayout().getBuildDirectory().dir(FRAGMENT_DIRECTORY);
        var output = root.getLayout().getBuildDirectory().file(AGGREGATE_FILE);
        var invocation = root.getGradle().getSharedServices().registerIfAbsent(
            "mazewallTestHealthInvocation",
            TestHealthInvocation.class,
            ignored -> {}
        );
        TaskProvider<Delete> prepare = root.getTasks().register("prepareTestHealth", Delete.class, task -> {
            task.setDescription("Clears test-health evidence from the previous invocation");
            task.delete(fragments, output);
        });
        TaskProvider<Task> aggregate = root.getTasks().register("aggregateTestHealth", task -> {
            task.setGroup("verification");
            task.setDescription("Deterministically aggregates fresh per-module/task/fork test-health evidence");
            task.getOutputs().file(output);
            task.getOutputs().upToDateWhen(ignored -> false);
            root.allprojects(p -> task.mustRunAfter(p.getTasks().withType(Test.class)));
        });

        boolean forceFresh =
            "true".equalsIgnoreCase(root.getProviders().gradleProperty("mazewall.freshKernelEvidence").getOrNull())
                || "true".equalsIgnoreCase(root.getProviders().environmentVariable("CI").getOrNull())
                || "true".equalsIgnoreCase(root.getProviders().environmentVariable("GITHUB_ACTIONS").getOrNull());
        var kernelEnvironment = root.getProviders().of(KernelEnvironmentFingerprint.class, ignored -> {});

        root.allprojects(project -> project.getTasks().withType(Test.class).configureEach(test -> {
            if (test.getName().startsWith("integrationTest") || "rootfulContainerTest".equals(test.getName())) {
                // Local up-to-date reuse is keyed on kernel/namespace/capability/endpoint identity;
                // it is never restored from the build cache, and CI or -Pmazewall.freshKernelEvidence=true forces fresh execution.
                test.getInputs().property("kernelEnvironment", kernelEnvironment);
                test.getOutputs().doNotCacheIf("Kernel integration tests require current external-state evidence", ignored -> true);
                if (forceFresh) {
                    test.getOutputs().upToDateWhen(ignored -> false);
                }
            }
            test.dependsOn(prepare);
            test.systemProperty("io.mazewall.testHealth.module", project.getPath().isBlank() ? ":" : project.getPath());
            test.systemProperty("io.mazewall.testHealth.task", test.getName());
            test.systemProperty("io.mazewall.testHealth.taskPath", test.getPath());
            test.usesService(invocation);
            test.doFirst(ignored -> {
                test.systemProperty("io.mazewall.testHealth.fragmentDir", fragments.get().getAsFile().getAbsolutePath());
                test.systemProperty("io.mazewall.testHealth.invocationToken", invocation.get().token());
            });
            // Ordering is declared lazily on aggregate via TaskCollection without realizing Test tasks.
        }));

        root.getTasks().matching(task -> List.of("unitCheck", "kernelCheck", "check").contains(task.getName()))
            .configureEach(task -> task.finalizedBy(aggregate));

        root.getGradle().projectsEvaluated(gradle -> {
            List<String> expectedTasks = root.getAllprojects().stream()
                .flatMap(project -> project.getTasks().withType(Test.class).getNames().stream()
                    .map(name -> project.getPath().equals(":") ? ":" + name : project.getPath() + ":" + name))
                .sorted()
                .toList();
            aggregate.configure(task -> {
                task.usesService(invocation);
                task.getInputs().property("expectedTestTasks", expectedTasks);
                task.doLast(new TestHealthAggregateAction(
                    fragments.get().getAsFile(),
                    output.get().getAsFile(),
                    expectedTasks,
                    invocation
                ));
            });
        });
    }
}
