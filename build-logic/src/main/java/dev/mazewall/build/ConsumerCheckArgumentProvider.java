package dev.mazewall.build;

import java.util.ArrayList;
import java.util.List;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.provider.Property;
import org.gradle.api.tasks.Input;
import org.gradle.api.tasks.InputFile;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.Internal;
import org.gradle.api.tasks.Optional;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.process.CommandLineArgumentProvider;

/** Supplies packaged consumer verification inputs with relative path sensitivity for portable caching. */
public abstract class ConsumerCheckArgumentProvider implements CommandLineArgumentProvider {
    @Internal
    public abstract DirectoryProperty getConsumerWorkspace();

    @Internal
    public abstract Property<String> getConsumerRepositoryPath();

    @Internal
    public abstract DirectoryProperty getConsumerOfflineRepo();

    @InputFiles
    @PathSensitive(PathSensitivity.RELATIVE)
    public abstract ConfigurableFileCollection getConsumerProjectFiles();

    @InputFiles
    @PathSensitive(PathSensitivity.RELATIVE)
    public abstract ConfigurableFileCollection getStagedLibraryArtifacts();

    @Optional
    @InputFile
    @PathSensitive(PathSensitivity.NONE)
    public abstract RegularFileProperty getOfflineMavenManifest();

    @Optional
    @Input
    public abstract Property<String> getConsumerVersion();

    @Optional
    @Input
    public abstract Property<String> getConsumerKotlinVersion();

    @Optional
    @Input
    public abstract Property<String> getConsumerSpringBootVersion();

    @Optional
    @Input
    public abstract Property<String> getConsumerJdk();

    @Optional
    @Input
    public abstract Property<String> getConsumerWriteLocks();

    @Optional
    @Input
    public abstract Property<String> getVerificationLock();

    @Optional
    @Input
    public abstract Property<String> getIncludeProfilerApi();

    @Optional
    @Input
    public abstract Property<String> getIncludePortalApi();

    @Override
    public Iterable<String> asArguments() {
        List<String> args = new ArrayList<>();
        args.add("-DconsumerWorkspace=" + getConsumerWorkspace().getAsFile().get().getAbsolutePath());
        addIfPresent(args, "consumerRepository", getConsumerRepositoryPath());
        if (getConsumerOfflineRepo().isPresent()) {
            args.add("-DconsumerOfflineRepo=" + getConsumerOfflineRepo().getAsFile().get().getAbsolutePath());
        }
        addIfPresent(args, "consumerVersion", getConsumerVersion());
        addIfPresent(args, "consumerKotlinVersion", getConsumerKotlinVersion());
        addIfPresent(args, "consumerSpringBootVersion", getConsumerSpringBootVersion());
        addIfPresent(args, "consumerJdk", getConsumerJdk());
        addIfPresent(args, "consumerWriteLocks", getConsumerWriteLocks());
        addIfPresent(args, "verificationLock", getVerificationLock());
        addIfPresent(args, "includeProfilerApi", getIncludeProfilerApi());
        addIfPresent(args, "includePortalApi", getIncludePortalApi());
        return args;
    }

    private static void addIfPresent(List<String> args, String name, Property<String> property) {
        String value = property.getOrNull();
        if (value != null) {
            args.add("-D" + name + "=" + value);
        }
    }
}
