package dev.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.gradle.api.Action;
import org.gradle.api.GradleException;
import org.gradle.api.Task;

/** Validates repository-relative `// @ref:` doc pointers without capturing the root project. */
public final class ValidateDocRefsAction implements Action<Task> {
    private static final Pattern DOC_REF_PATTERN = Pattern.compile("//\\s*@ref:\\s+(\\S+)");
    private static final Set<String> SUPPORTED_EXTENSIONS = Set.of(
        ".kt", ".java", ".c", ".h", ".cpp", ".hpp", ".go"
    );
    private static final Set<String> SKIPPED_DIRS = Set.of("build", ".gradle");

    private final File repoRoot;
    private final List<File> sourceRoots;

    public ValidateDocRefsAction(File repoRoot, List<File> sourceRoots) {
        this.repoRoot = repoRoot;
        this.sourceRoots = List.copyOf(sourceRoots);
    }

    @Override
    public void execute(Task task) {
        try {
            validate(repoRoot.toPath(), sourceRoots.stream().map(File::toPath).toList());
        } catch (IllegalArgumentException failure) {
            throw new GradleException(failure.getMessage(), failure);
        } catch (IOException failure) {
            throw new GradleException("Failed while validating // @ref: doc pointers under " + repoRoot, failure);
        }
    }

    static void validate(Path repoRoot, List<Path> sourceRoots) throws IOException {
        Path normalizedRoot = repoRoot.toAbsolutePath().normalize();
        List<Path> sourceFiles = collectSourceFiles(sourceRoots);
        List<String> violations = new ArrayList<>();

        for (Path sourceFile : sourceFiles) {
            Path normalizedSource = sourceFile.toAbsolutePath().normalize();
            String relSource = normalizedRoot.relativize(normalizedSource).toString().replace('\\', '/');
            List<String> lines = Files.readAllLines(normalizedSource, StandardCharsets.UTF_8);
            for (int index = 0; index < lines.size(); index++) {
                Matcher matcher = DOC_REF_PATTERN.matcher(lines.get(index));
                if (!matcher.find()) {
                    continue;
                }
                String rawTarget = matcher.group(1);
                String problem = validateTarget(normalizedRoot, rawTarget);
                if (problem != null) {
                    violations.add(relSource + ":" + (index + 1) + " -> " + rawTarget + " (" + problem + ")");
                }
            }
        }

        if (!violations.isEmpty()) {
            throw new IllegalArgumentException(
                "Invalid // @ref: documentation pointers:\n" + String.join("\n", violations)
            );
        }
    }

    private static String validateTarget(Path normalizedRoot, String rawTarget) {
        int hash = rawTarget.indexOf('#');
        String pathPart = hash >= 0 ? rawTarget.substring(0, hash) : rawTarget;
        if (pathPart.isEmpty()) {
            return "empty target path";
        }
        if (pathPart.startsWith("/")) {
            return "absolute path is forbidden";
        }
        String[] segments = pathPart.split("/");
        for (String segment : segments) {
            if ("..".equals(segment)) {
                return "parent-directory traversal '..' is forbidden";
            }
        }
        Path resolved = normalizedRoot.resolve(pathPart).normalize();
        if (!resolved.startsWith(normalizedRoot)) {
            return "target escapes repository root";
        }
        if (!Files.isRegularFile(resolved)) {
            return "target file does not exist";
        }
        return null;
    }

    private static List<Path> collectSourceFiles(List<Path> sourceRoots) throws IOException {
        List<Path> collected = new ArrayList<>();
        for (Path root : sourceRoots) {
            if (!Files.isDirectory(root)) {
                continue;
            }
            Files.walkFileTree(root, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    if (!dir.equals(root) && SKIPPED_DIRS.contains(dir.getFileName().toString())) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (attrs.isRegularFile() && hasSupportedExtension(file.getFileName().toString())) {
                        collected.add(file);
                    }
                    return FileVisitResult.CONTINUE;
                }
            });
        }
        collected.sort(Comparator.comparing(path -> path.toAbsolutePath().normalize().toString()));
        return collected;
    }

    private static boolean hasSupportedExtension(String filename) {
        for (String ext : SUPPORTED_EXTENSIONS) {
            if (filename.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }
}
