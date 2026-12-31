package dev.mazewall.build;

import java.util.List;
import org.gradle.api.provider.Property;
import org.gradle.api.tasks.Internal;
import org.gradle.process.CommandLineArgumentProvider;

/** Supplies JUnit parallel probe pool size without poisoning test cache keys across CPU counts. */
public abstract class ProbeParallelismArgumentProvider implements CommandLineArgumentProvider {
    @Internal
    public abstract Property<Integer> getParallelism();

    @Override
    public Iterable<String> asArguments() {
        return List.of("-Djunit.jupiter.execution.parallel.config.fixed.parallelism=" + getParallelism().get());
    }
}
