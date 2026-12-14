package io.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.gradle.api.DefaultTask;
import org.gradle.api.GradleException;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.provider.ListProperty;
import org.gradle.api.provider.Property;
import org.gradle.api.tasks.CacheableTask;
import org.gradle.api.tasks.Classpath;
import org.gradle.api.tasks.Input;
import org.gradle.api.tasks.OutputDirectory;
import org.gradle.api.tasks.TaskAction;

/**
 * Slices compiled integration-test and support-test class directories into a fail-closed,
 * lane-specific class view so edits to tests in one kernel lane do not invalidate execution
 * or fingerprints in unrelated kernel lanes.
 */
@CacheableTask
public abstract class IntegrationLaneClassesTask extends DefaultTask {
    private static final Set<String> VALID_LANES = Set.of("BASELINE", "ALL", "FRESH_JVM", "CONFINED");

    @Classpath
    public abstract ConfigurableFileCollection getIntegrationClassesDirs();

    @Classpath
    public abstract ConfigurableFileCollection getSupportClassesDirs();

    @Input
    public abstract Property<String> getLane();

    @Input
    public abstract ListProperty<String> getConfinedClasses();

    @OutputDirectory
    public abstract DirectoryProperty getLaneClassesDir();

    @OutputDirectory
    public abstract DirectoryProperty getSupportDir();

    @TaskAction
    public void slice() throws IOException {
        slice(
            getIntegrationClassesDirs().getFiles(),
            getSupportClassesDirs().getFiles(),
            getLane().get(),
            getConfinedClasses().get(),
            getLaneClassesDir().get().getAsFile().toPath(),
            getSupportDir().get().getAsFile().toPath()
        );
    }

    static void slice(
        Iterable<File> integrationDirs,
        Iterable<File> supportDirs,
        String lane,
        List<String> confinedClasses,
        Path laneClassesOut,
        Path supportOut
    ) throws IOException {
        if (!VALID_LANES.contains(lane)) {
            throw new GradleException("Invalid integration slice lane: " + lane);
        }

        FreshJvmClassSelector.LaneClassification classification =
            FreshJvmClassSelector.classify(integrationDirs, supportDirs);

        Set<String> allIntegrationRoots = toInternalNames(classification.allIntegrationTestRoots());
        Set<String> anyFreshRoots = toInternalNames(classification.anyFreshJvmRoots());
        Set<String> allFreshRoots = toInternalNames(classification.allFreshJvmRoots());
        Set<String> confinedRoots = toInternalNames(confinedClasses);

        Set<String> droppedIntegrationRoots = new LinkedHashSet<>();
        switch (lane) {
            case "BASELINE" -> {
                droppedIntegrationRoots.addAll(allFreshRoots);
                droppedIntegrationRoots.addAll(confinedRoots);
            }
            case "ALL" -> droppedIntegrationRoots.addAll(allFreshRoots);
            case "FRESH_JVM" -> {
                droppedIntegrationRoots.addAll(allIntegrationRoots);
                droppedIntegrationRoots.removeAll(anyFreshRoots);
            }
            case "CONFINED" -> {
                droppedIntegrationRoots.addAll(allIntegrationRoots);
                droppedIntegrationRoots.removeAll(confinedRoots);
            }
            default -> throw new GradleException("Invalid integration slice lane: " + lane);
        }

        Set<String> droppedSupportRoots = toInternalNames(classification.unitTestRoots());

        List<ScannedFile> integrationFiles = scanFiles(integrationDirs);
        List<ScannedFile> supportFiles = scanFiles(supportDirs);

        // Fail-closed fixed-point safety pass: any dropped root (or its nested classes) referenced
        // by a currently kept class across either directory set is pulled back in cleanly.
        Map<Path, Set<String>> referenceCache = new HashMap<>();
        boolean changed;
        do {
            changed = false;
            changed |= rescueReferencedRoots(
                integrationFiles, droppedIntegrationRoots, droppedIntegrationRoots, droppedSupportRoots, referenceCache);
            changed |= rescueReferencedRoots(
                supportFiles, droppedSupportRoots, droppedIntegrationRoots, droppedSupportRoots, referenceCache);
        } while (changed);

        boolean hasAnyIntegrationClasses = integrationFiles.stream().anyMatch(file -> file.internalName() != null);
        long keptIntegrationRoots =
            allIntegrationRoots.stream().filter(root -> !droppedIntegrationRoots.contains(root)).count();
        if (hasAnyIntegrationClasses && keptIntegrationRoots == 0) {
            throw new GradleException("IntegrationLaneClassesTask produced zero test roots for lane " + lane);
        }

        Set<String> keptIntegrationClasses =
            integrationFiles.stream()
                .map(ScannedFile::internalName)
                .filter(name -> name != null && !isDropped(name, droppedIntegrationRoots))
                .collect(Collectors.toSet());

        if ("CONFINED".equals(lane)) {
            for (String confinedClass : confinedClasses) {
                String internal = confinedClass.replace('.', '/');
                if (!keptIntegrationClasses.contains(internal)) {
                    throw new GradleException("Confined lane is missing declared test class: " + confinedClass);
                }
            }
        }

        syncFiles(integrationFiles, droppedIntegrationRoots, laneClassesOut);
        syncFiles(supportFiles, droppedSupportRoots, supportOut);
    }

    private static boolean rescueReferencedRoots(
        List<ScannedFile> files,
        Set<String> ownDroppedRoots,
        Set<String> droppedIntegrationRoots,
        Set<String> droppedSupportRoots,
        Map<Path, Set<String>> referenceCache
    ) throws IOException {
        if (droppedIntegrationRoots.isEmpty() && droppedSupportRoots.isEmpty()) {
            return false;
        }
        boolean changed = false;
        for (ScannedFile file : files) {
            String internalName = file.internalName();
            if (internalName == null || isDropped(internalName, ownDroppedRoots)) {
                continue;
            }
            Set<String> refs = referenceCache.get(file.source());
            if (refs == null) {
                refs = FreshJvmClassSelector.referencedInternalNames(file.source());
                referenceCache.put(file.source(), refs);
            }
            for (String ref : refs) {
                changed |= unDropMatching(ref, droppedIntegrationRoots);
                changed |= unDropMatching(ref, droppedSupportRoots);
            }
        }
        return changed;
    }

    private static boolean unDropMatching(String ref, Set<String> droppedRoots) {
        if (droppedRoots.isEmpty()) {
            return false;
        }
        boolean changed = droppedRoots.remove(ref);
        int dollar = ref.indexOf('$');
        while (dollar > 0) {
            changed |= droppedRoots.remove(ref.substring(0, dollar));
            dollar = ref.indexOf('$', dollar + 1);
        }
        return changed;
    }

    private static void syncFiles(
        List<ScannedFile> files,
        Set<String> droppedRoots,
        Path targetRoot
    ) throws IOException {
        deleteRecursively(targetRoot);
        Files.createDirectories(targetRoot);
        for (ScannedFile file : files) {
            if (file.internalName() != null && isDropped(file.internalName(), droppedRoots)) {
                continue;
            }
            Path destination = targetRoot.resolve(file.relativePath());
            Files.createDirectories(destination.getParent());
            Files.copy(file.source(), destination, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static List<ScannedFile> scanFiles(Iterable<File> roots) throws IOException {
        List<ScannedFile> scanned = new ArrayList<>();
        for (File root : roots) {
            if (!root.isDirectory()) {
                continue;
            }
            Path rootPath = root.toPath();
            try (var paths = Files.walk(rootPath)) {
                List<Path> sorted = paths.filter(Files::isRegularFile).sorted().toList();
                for (Path file : sorted) {
                    String rel = rootPath.relativize(file).toString().replace('\\', '/');
                    if (rel.startsWith("META-INF/") && rel.endsWith(".kotlin_module")) {
                        continue;
                    }
                    String internalName =
                        rel.endsWith(".class") ? rel.substring(0, rel.length() - ".class".length()) : null;
                    scanned.add(new ScannedFile(file, rel, internalName));
                }
            }
        }
        return scanned;
    }

    private static Set<String> toInternalNames(Iterable<String> dottedNames) {
        Set<String> internal = new LinkedHashSet<>();
        for (String name : dottedNames) {
            internal.add(name.replace('.', '/'));
        }
        return internal;
    }

    private static boolean isDropped(String internalName, Set<String> droppedRoots) {
        if (droppedRoots.contains(internalName)) {
            return true;
        }
        int dollar = internalName.indexOf('$');
        while (dollar > 0) {
            if (droppedRoots.contains(internalName.substring(0, dollar))) {
                return true;
            }
            dollar = internalName.indexOf('$', dollar + 1);
        }
        return false;
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            for (Path path : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        } catch (UncheckedIOException failure) {
            throw failure.getCause();
        }
    }

    private record ScannedFile(Path source, String relativePath, String internalName) {}
}
