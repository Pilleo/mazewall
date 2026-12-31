package dev.mazewall.build;

import java.util.List;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.tasks.Classpath;
import org.gradle.process.CommandLineArgumentProvider;

/** Carries the portal worker classpath as a JVM arg with configuration-cache-safe @Classpath fingerprinting. */
public abstract class PortalWorkerClasspathArgProvider implements CommandLineArgumentProvider {
    @Classpath
    public abstract ConfigurableFileCollection getWorkerCp();

    @Override
    public Iterable<String> asArguments() {
        return List.of("-Ddev.mazewall.portal.worker.classpath=" + getWorkerCp().getAsPath());
    }
}
