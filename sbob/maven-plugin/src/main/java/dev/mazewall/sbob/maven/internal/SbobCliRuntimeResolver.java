package dev.mazewall.sbob.maven.internal;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.function.IntSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.logging.Log;
import org.apache.maven.project.MavenProject;
import org.apache.maven.toolchain.Toolchain;
import org.apache.maven.toolchain.ToolchainManager;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.repository.LocalRepository;
import org.eclipse.aether.repository.RemoteRepository;
import org.eclipse.aether.resolution.ArtifactRequest;
import org.eclipse.aether.resolution.ArtifactResolutionException;
import org.eclipse.aether.resolution.ArtifactResult;

/**
 * Resolves the {@code sbob-cli} invocation command using a strict 3-tier fail-closed strategy:
 * <ol>
 *   <li>Explicit {@code cliExecutable} or {@code cliJar} override (optional SHA-256 verification).</li>
 *   <li>JDK 25+ discovery + Maven {@link RepositorySystem} resolution of {@code dev.mazewall:sbob-cli:jar:all:<version>}.</li>
 *   <li>Verified HTTPS download of the self-contained {@code jlink} archive into the local Maven repository cache.</li>
 * </ol>
 */
public final class SbobCliRuntimeResolver {
    public static final String DEFAULT_RELEASE_BASE_URL = "https://github.com/Pilleo/mazewall/releases/download";
    public static final String POM_PROPERTIES_RESOURCE =
            "META-INF/maven/dev.mazewall.sbob/sbob-maven-plugin/pom.properties";

    private static final int MIN_JDK_FOR_JAR = 25;
    private static final int MAX_REDIRECTS = 5;
    private static final int DOWNLOAD_BUFFER_SIZE = 8192;
    private static final int MAX_RELEASE_FILE_BYTES = 64 * 1024;
    private static final Duration HTTP_CONNECT_TIMEOUT = Duration.ofSeconds(15);
    private static final Duration HTTP_REQUEST_TIMEOUT = Duration.ofSeconds(120);
    private static final Pattern SHA256_HEX = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern UNSAFE_VERSION = Pattern.compile(".*([/\\\\\\s%?#\\x00-\\x1F\\x7F]|\\.\\.).*");
    private static final ConcurrentHashMap<Path, ReentrantLock> PROCESS_LOCKS = new ConcurrentHashMap<>();

    public record ResolvedCliCommand(List<String> commandPrefix, String sourceDescription) {}

    public record ResolverConfig(
            String cliExecutable,
            File cliJar,
            String cliJarSha256,
            String javaHome,
            String releaseBaseUrl,
            String cliArchiveSha256,
            String pluginVersion,
            MavenProject project,
            MavenSession session,
            RepositorySystem repositorySystem,
            ToolchainManager toolchainManager,
            Log log) {}

    private final HttpClient httpClient;
    private final SbobArchiveExtractor extractor;
    private final IntSupplier currentJavaFeature;
    private final Function<String, String> envLookup;
    private final Function<Path, Integer> jdkFeatureProbe;
    private final Supplier<String> platformSupplier;
    private final Path localRepoRootOverride;

    public SbobCliRuntimeResolver() {
        this(
                HttpClient.newBuilder()
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .connectTimeout(HTTP_CONNECT_TIMEOUT)
                        .build(),
                new SbobArchiveExtractor(),
                () -> Runtime.version().feature(),
                System::getenv,
                SbobCliRuntimeResolver::probeJdkFeatureVersion,
                SbobCliRuntimeResolver::resolvePlatform,
                null);
    }

    SbobCliRuntimeResolver(
            HttpClient httpClient,
            SbobArchiveExtractor extractor,
            IntSupplier currentJavaFeature,
            Function<String, String> envLookup,
            Function<Path, Integer> jdkFeatureProbe,
            Supplier<String> platformSupplier,
            Path localRepoRootOverride) {
        this.httpClient = httpClient;
        this.extractor = extractor;
        this.currentJavaFeature = currentJavaFeature;
        this.envLookup = envLookup;
        this.jdkFeatureProbe = jdkFeatureProbe;
        this.platformSupplier = platformSupplier;
        this.localRepoRootOverride = localRepoRootOverride;
    }

    public static String readBundledPluginVersion() {
        ClassLoader loader = SbobCliRuntimeResolver.class.getClassLoader();
        try (InputStream in = loader.getResourceAsStream(POM_PROPERTIES_RESOURCE)) {
            if (in == null) {
                return "0.1.0-SNAPSHOT";
            }
            Properties props = new Properties();
            props.load(in);
            String version = props.getProperty("version", "").trim();
            return version.isEmpty() ? "0.1.0-SNAPSHOT" : version;
        } catch (IOException ex) {
            return "0.1.0-SNAPSHOT";
        }
    }

    public static String resolvePlatform() {
        return resolvePlatform(
                System.getProperty("os.name", ""),
                System.getProperty("os.arch", ""));
    }

    public static String resolvePlatform(String osName, String osArch) {
        String os = osName == null ? "" : osName.toLowerCase(Locale.ROOT);
        String arch = osArch == null ? "" : osArch.toLowerCase(Locale.ROOT);
        String normOs;
        if (os.contains("win")) {
            normOs = "windows";
        } else if (os.contains("mac") || os.contains("darwin")) {
            normOs = "darwin";
        } else {
            normOs = "linux";
        }
        String normArch;
        if ("amd64".equals(arch) || "x86_64".equals(arch)) {
            normArch = "x64";
        } else if ("aarch64".equals(arch) || "arm64".equals(arch)) {
            normArch = "aarch64";
        } else {
            normArch = arch.replaceAll("[^a-z0-9_]", "");
        }
        return normOs + "-" + normArch;
    }

    public ResolvedCliCommand resolve(ResolverConfig config) throws MojoExecutionException {
        // Tier 1: Explicit executable or JAR override
        ResolvedCliCommand tier1 = resolveTier1(config);
        if (tier1 != null) {
            return tier1;
        }

        // Tier 2: JDK 25+ with Maven RepositorySystem resolution of sbob-cli:all
        ResolvedCliCommand tier2 = resolveTier2(config);
        if (tier2 != null) {
            return tier2;
        }

        // Tier 3: Verified self-contained jlink release archive
        return resolveTier3(config);
    }

    private ResolvedCliCommand resolveTier1(ResolverConfig config) throws MojoExecutionException {
        boolean hasExe = isNonBlank(config.cliExecutable());
        boolean hasJar = config.cliJar() != null;
        if (hasExe && hasJar) {
            throw new MojoExecutionException("Configure only one of 'cliExecutable' or 'cliJar', not both.");
        }
        if (hasExe) {
            Path exePath = Path.of(config.cliExecutable().trim());
            validateRegularExecutableNoSymlink(exePath, "cliExecutable");
            return new ResolvedCliCommand(List.of(exePath.toAbsolutePath().toString()), "cliExecutable:" + exePath);
        }
        if (hasJar) {
            Path jarPath = config.cliJar().toPath();
            validateRegularFileNoSymlink(jarPath, "cliJar");
            if (isNonBlank(config.cliJarSha256())) {
                String expected = validateSha256Hex(config.cliJarSha256(), "cliJarSha256");
                verifySha256(jarPath, expected, "cliJar");
            }
            Path jdk25 = findJdk25Home(config, true);
            if (jdk25 == null) {
                throw new MojoExecutionException(
                        "Explicit cliJar requires JDK 25+ (set javaHome or JAVA_25_HOME, or configure cliExecutable / Tier 3 archive).");
            }
            return buildJavaJarCommand(jdk25, jarPath, "cliJar:" + jarPath);
        }
        return null;
    }

    private ResolvedCliCommand resolveTier2(ResolverConfig config) throws MojoExecutionException {
        Path jdk25 = findJdk25Home(config, true);
        if (jdk25 == null || config.repositorySystem() == null || config.session() == null) {
            return null;
        }
        String version = validatePluginVersion(config.pluginVersion());
        RepositorySystemSession repoSession = config.session().getRepositorySession();
        if (repoSession == null) {
            return null;
        }
        List<RemoteRepository> remoteRepos =
                config.project() != null && config.project().getRemoteProjectRepositories() != null
                        ? config.project().getRemoteProjectRepositories()
                        : List.of();
        ArtifactRequest request = new ArtifactRequest(
                new DefaultArtifact("dev.mazewall", "sbob-cli", "all", "jar", version),
                remoteRepos,
                null);
        try {
            ArtifactResult result = config.repositorySystem().resolveArtifact(repoSession, request);
            if (result.isResolved() && result.getArtifact() != null && result.getArtifact().getFile() != null) {
                Path jarPath = result.getArtifact().getFile().toPath();
                validateRegularFileNoSymlink(jarPath, "resolved sbob-cli-all.jar");
                return buildJavaJarCommand(jdk25, jarPath, "maven:dev.mazewall:sbob-cli:jar:all:" + version);
            }
        } catch (ArtifactResolutionException ex) {
            config.log().warn("Could not resolve dev.mazewall:sbob-cli:jar:all:" + version + " via Maven: " + ex.getMessage());
        }
        return null;
    }

    private ResolvedCliCommand resolveTier3(ResolverConfig config) throws MojoExecutionException {
        String version = validatePluginVersion(config.pluginVersion());
        String expectedSha = validateSha256Hex(config.cliArchiveSha256(), "cliArchiveSha256");
        String platform = platformSupplier.get();
        boolean isWindows = platform.startsWith("windows-");
        String extension = isWindows ? "zip" : "tar.gz";
        String archiveName = "sbob-cli-" + version + "-" + platform + "." + extension;
        String baseUrl = normalizeBaseUrl(
                isNonBlank(config.releaseBaseUrl()) ? config.releaseBaseUrl() : DEFAULT_RELEASE_BASE_URL);
        URI downloadUri = validateReleaseUrl(baseUrl + "/v" + version + "/" + archiveName, null, false);

        Path cacheRoot = resolveLocalRepoRoot(config.session()).resolve("dev/mazewall/sbob-cli-runtime");
        String dirName = version + "-" + platform + "-" + expectedSha;
        Path targetDir = cacheRoot.resolve(dirName);
        Path launcher = targetDir.resolve(isWindows ? "bin/sbob.bat" : "bin/sbob");
        if (isReadyLauncher(launcher, isWindows)) {
            return new ResolvedCliCommand(List.of(launcher.toAbsolutePath().toString()), "cache:" + targetDir);
        }

        try {
            Files.createDirectories(cacheRoot);
            Path lockFile = cacheRoot.resolve("." + dirName + ".lock");
            Path lockKey = resolveLockKey(cacheRoot, lockFile);
            ReentrantLock jvmLock = PROCESS_LOCKS.computeIfAbsent(lockKey, ignored -> new ReentrantLock());
            jvmLock.lock();
            try {
                if (isReadyLauncher(launcher, isWindows)) {
                    return new ResolvedCliCommand(List.of(launcher.toAbsolutePath().toString()), "cache:" + targetDir);
                }
                if (Files.isSymbolicLink(lockFile)) {
                    throw new IOException("Refusing symlinked lock file: " + lockFile);
                }
                try (FileChannel lockChannel = FileChannel.open(
                        lockFile,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE,
                        LinkOption.NOFOLLOW_LINKS);
                        FileLock lock = lockChannel.lock()) {
                    if (!lock.isValid()) {
                        throw new IOException("Failed to acquire valid lock for " + lockFile);
                    }
                    if (isReadyLauncher(launcher, isWindows)) {
                        return new ResolvedCliCommand(List.of(launcher.toAbsolutePath().toString()), "cache:" + targetDir);
                    }
                    if (config.session() != null && config.session().isOffline()) {
                        throw new MojoExecutionException(
                                "Maven is running offline and cached sbob-cli runtime is missing: " + targetDir);
                    }
                    downloadVerifyAndExtract(downloadUri, expectedSha, extension, isWindows, cacheRoot, targetDir);
                }
            } finally {
                jvmLock.unlock();
            }
        } catch (IOException ex) {
            throw new MojoExecutionException("Failed to prepare Tier 3 sbob-cli runtime: " + ex.getMessage(), ex);
        }
        if (!isReadyLauncher(launcher, isWindows)) {
            throw new MojoExecutionException("Extracted sbob-cli runtime is missing launcher: " + launcher);
        }
        return new ResolvedCliCommand(List.of(launcher.toAbsolutePath().toString()), "download:" + downloadUri);
    }

    private static Path resolveLockKey(Path cacheRoot, Path lockFile) {
        try {
            return cacheRoot.toRealPath().resolve(lockFile.getFileName());
        } catch (IOException ex) {
            return lockFile.toAbsolutePath().normalize();
        }
    }

    private void downloadVerifyAndExtract(
            URI downloadUri,
            String expectedSha,
            String extension,
            boolean isWindows,
            Path cacheRoot,
            Path targetDir) throws IOException, MojoExecutionException {
        Path tempArchive = Files.createTempFile(cacheRoot, "sbob-cli-dl-", "." + extension);
        Path tempExtract = Files.createTempDirectory(cacheRoot, "sbob-cli-ext-");
        Throwable primary = null;
        try {
            downloadWithValidatedRedirects(downloadUri, tempArchive);
            verifySha256(tempArchive, expectedSha, "downloaded sbob-cli archive");
            extractor.extract(tempArchive, tempExtract);
            Path payloadRoot = locateExtractedRoot(tempExtract, isWindows);
            moveAtomically(payloadRoot, targetDir);
        } catch (Throwable ex) {
            primary = ex;
            throw ex;
        } finally {
            IOException cleanupError = null;
            try {
                Files.deleteIfExists(tempArchive);
            } catch (IOException ex) {
                cleanupError = ex;
            }
            try {
                deleteTreeRecursively(tempExtract);
            } catch (IOException ex) {
                if (cleanupError == null) {
                    cleanupError = ex;
                } else {
                    cleanupError.addSuppressed(ex);
                }
            }
            if (cleanupError != null) {
                if (primary != null) {
                    primary.addSuppressed(cleanupError);
                } else {
                    throw cleanupError;
                }
            }
        }
    }

    private void downloadWithValidatedRedirects(URI initialUri, Path destination) throws IOException, MojoExecutionException {
        URI loopbackOrigin = isLoopbackHttp(initialUri) ? initialUri : null;
        URI current = initialUri;
        for (int attempt = 0; attempt <= MAX_REDIRECTS; attempt++) {
            HttpRequest request = HttpRequest.newBuilder(current)
                    .timeout(HTTP_REQUEST_TIMEOUT)
                    .GET()
                    .build();
            HttpResponse<InputStream> response;
            try {
                response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted downloading " + current, ex);
            }
            int status = response.statusCode();
            try (InputStream body = response.body()) {
                if (status >= 200 && status < 300) {
                    writeStreamBounded(body, destination, SbobArchiveExtractor.MAX_TOTAL_BYTES);
                    return;
                }
                if (isRedirectStatus(status)) {
                    String location = response.headers().firstValue("Location").orElse("");
                    if (location.isEmpty()) {
                        throw new MojoExecutionException("Redirect response missing Location header from " + current);
                    }
                    URI next;
                    try {
                        next = current.resolve(location);
                    } catch (IllegalArgumentException ex) {
                        throw new MojoExecutionException("Invalid redirect Location header from " + current + ": " + location, ex);
                    }
                    current = validateReleaseUrl(next.toString(), loopbackOrigin, true);
                    if ("https".equalsIgnoreCase(current.getScheme())) {
                        loopbackOrigin = null;
                    }
                    continue;
                }
                throw new MojoExecutionException("Failed to download sbob-cli archive from " + current + " (HTTP " + status + ")");
            }
        }
        throw new MojoExecutionException("Exceeded maximum redirects downloading sbob-cli archive from " + initialUri);
    }

    private static boolean isRedirectStatus(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    private static void writeStreamBounded(InputStream body, Path destination, long maxBytes) throws IOException {
        if (Files.isSymbolicLink(destination)) {
            throw new IOException("Refusing to write downloaded sbob-cli archive over symbolic link: " + destination);
        }
        long written = 0L;
        byte[] buffer = new byte[DOWNLOAD_BUFFER_SIZE];
        try (OutputStream out = Files.newOutputStream(
                destination,
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS)) {
            int read;
            while ((read = body.read(buffer)) >= 0) {
                written += read;
                if (written > maxBytes) {
                    throw new IOException("Downloaded sbob-cli archive exceeds size limit (" + maxBytes + " bytes)");
                }
                out.write(buffer, 0, read);
            }
        }
    }

    private static Path locateExtractedRoot(Path tempExtract, boolean isWindows) throws MojoExecutionException, IOException {
        String relLauncher = isWindows ? "bin/sbob.bat" : "bin/sbob";
        if (Files.isRegularFile(tempExtract.resolve(relLauncher), LinkOption.NOFOLLOW_LINKS)) {
            return tempExtract;
        }
        List<Path> children;
        try (Stream<Path> stream = Files.list(tempExtract)) {
            children = stream.toList();
        }
        if (children.size() == 1
                && Files.isDirectory(children.get(0), LinkOption.NOFOLLOW_LINKS)
                && Files.isRegularFile(children.get(0).resolve(relLauncher), LinkOption.NOFOLLOW_LINKS)) {
            return children.get(0);
        }
        throw new MojoExecutionException("Archive layout did not contain " + relLauncher);
    }

    private static void moveAtomically(Path sourceDir, Path targetDir) throws IOException {
        if (Files.exists(targetDir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try {
            Files.move(sourceDir, targetDir, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException ex) {
            Files.move(sourceDir, targetDir);
        }
    }

    private static void deleteTreeRecursively(Path root) throws IOException {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
            for (Path path : paths) {
                Files.deleteIfExists(path);
            }
        }
    }

    private Path findJdk25Home(ResolverConfig config, boolean failOnInvalidExplicitJavaHome) throws MojoExecutionException {
        if (isNonBlank(config.javaHome())) {
            Path explicit = Path.of(config.javaHome().trim());
            int feature = jdkFeatureProbe.apply(explicit);
            if (feature >= MIN_JDK_FOR_JAR) {
                return explicit;
            }
            if (failOnInvalidExplicitJavaHome) {
                throw new MojoExecutionException(
                        "Configured javaHome '" + explicit + "' is not a JDK 25+ installation (detected feature: " + feature + ").");
            }
        }
        String envJava25 = envLookup.apply("JAVA_25_HOME");
        if (isNonBlank(envJava25)) {
            Path candidate = Path.of(envJava25.trim());
            if (jdkFeatureProbe.apply(candidate) >= MIN_JDK_FOR_JAR) {
                return candidate;
            }
            config.log().warn("JAVA_25_HOME does not point to a JDK 25+ installation: " + candidate);
        }
        if (currentJavaFeature.getAsInt() >= MIN_JDK_FOR_JAR) {
            String currentHome = System.getProperty("java.home");
            if (isNonBlank(currentHome)) {
                return Path.of(currentHome);
            }
        }
        if (config.toolchainManager() != null && config.session() != null) {
            Path toolchainHome = findToolchainJdk25(config.toolchainManager(), config.session());
            if (toolchainHome != null) {
                return toolchainHome;
            }
        }
        return findPathJdk25();
    }

    private Path findToolchainJdk25(ToolchainManager manager, MavenSession session) {
        Toolchain active = manager.getToolchainFromBuildContext("jdk", session);
        Path home = extractJdkHomeFromToolchain(active);
        if (home != null && jdkFeatureProbe.apply(home) >= MIN_JDK_FOR_JAR) {
            return home;
        }
        List<Toolchain> toolchains = manager.getToolchains(session, "jdk", Map.of());
        if (toolchains != null) {
            for (Toolchain tc : toolchains) {
                Path candidate = extractJdkHomeFromToolchain(tc);
                if (candidate != null && jdkFeatureProbe.apply(candidate) >= MIN_JDK_FOR_JAR) {
                    return candidate;
                }
            }
        }
        return null;
    }

    private static Path extractJdkHomeFromToolchain(Toolchain toolchain) {
        if (toolchain == null) {
            return null;
        }
        String javaTool = toolchain.findTool("java");
        if (!isNonBlank(javaTool)) {
            return null;
        }
        Path bin = Path.of(javaTool).getParent();
        return bin != null ? bin.getParent() : null;
    }

    private Path findPathJdk25() {
        String pathEnv = envLookup.apply("PATH");
        if (!isNonBlank(pathEnv)) {
            return null;
        }
        boolean isWindows = platformSupplier.get().startsWith("windows-");
        String exeName = isWindows ? "java.exe" : "java";
        for (String segment : pathEnv.split(Pattern.quote(File.pathSeparator))) {
            if (segment.isBlank()) {
                continue;
            }
            Path candidateExe = Path.of(segment.trim()).resolve(exeName);
            if (!Files.isExecutable(candidateExe)) {
                continue;
            }
            Path resolvedExe = resolveRealPathOrSelf(candidateExe);
            Path bin = resolvedExe.getParent();
            Path home = bin != null ? bin.getParent() : null;
            if (home != null && jdkFeatureProbe.apply(home) >= MIN_JDK_FOR_JAR) {
                return home;
            }
        }
        return null;
    }

    private static Path resolveRealPathOrSelf(Path path) {
        try {
            return path.toRealPath();
        } catch (IOException ex) {
            return path;
        }
    }

    static int probeJdkFeatureVersion(Path jdkHome) {
        if (jdkHome == null || !Files.isDirectory(jdkHome)) {
            return -1;
        }
        Path releaseFile = jdkHome.resolve("release");
        if (Files.isRegularFile(releaseFile, LinkOption.NOFOLLOW_LINKS)) {
            try (InputStream in = Files.newInputStream(releaseFile, LinkOption.NOFOLLOW_LINKS)) {
                byte[] bytes = in.readNBytes(MAX_RELEASE_FILE_BYTES + 1);
                if (bytes.length > MAX_RELEASE_FILE_BYTES) {
                    return -1;
                }
                String content = new String(bytes, StandardCharsets.UTF_8);
                for (String line : content.split("\\R")) {
                    if (line.startsWith("JAVA_VERSION=")) {
                        String raw = line.substring("JAVA_VERSION=".length()).trim();
                        raw = raw.replace("\"", "");
                        return parseMajorFeature(raw);
                    }
                }
            } catch (IOException ex) {
                return -1;
            }
        }
        return -1;
    }

    static int parseMajorFeature(String versionString) {
        if (!isNonBlank(versionString)) {
            return -1;
        }
        String trimmed = versionString.trim();
        if (trimmed.startsWith("1.")) {
            int dot = trimmed.indexOf('.', 2);
            String second = dot > 2 ? trimmed.substring(2, dot) : trimmed.substring(2);
            return parseLeadingDigits(second);
        }
        return parseLeadingDigits(trimmed);
    }

    private static int parseLeadingDigits(String raw) {
        int end = 0;
        while (end < raw.length() && Character.isDigit(raw.charAt(end))) {
            end++;
        }
        if (end == 0) {
            return -1;
        }
        try {
            return Integer.parseInt(raw.substring(0, end));
        } catch (NumberFormatException ex) {
            return -1;
        }
    }

    private ResolvedCliCommand buildJavaJarCommand(Path jdkHome, Path jarPath, String source) {
        boolean isWindows = platformSupplier.get().startsWith("windows-");
        Path javaExe = jdkHome.resolve(isWindows ? "bin/java.exe" : "bin/java");
        List<String> cmd = new ArrayList<>();
        cmd.add(javaExe.toAbsolutePath().toString());
        cmd.add("--enable-native-access=ALL-UNNAMED");
        cmd.add("-Dfile.encoding=UTF-8");
        cmd.add("-Dsun.jnu.encoding=UTF-8");
        cmd.add("-jar");
        cmd.add(jarPath.toAbsolutePath().toString());
        return new ResolvedCliCommand(List.copyOf(cmd), source);
    }

    private Path resolveLocalRepoRoot(MavenSession session) {
        if (localRepoRootOverride != null) {
            return localRepoRootOverride;
        }
        if (session != null && session.getRepositorySession() != null) {
            LocalRepository localRepo = session.getRepositorySession().getLocalRepository();
            if (localRepo != null && localRepo.getBasedir() != null) {
                return localRepo.getBasedir().toPath();
            }
        }
        return Path.of(System.getProperty("user.home", "."), ".m2", "repository");
    }

    private static boolean isReadyLauncher(Path launcher, boolean isWindows) {
        Path binDir = launcher.getParent();
        Path targetDir = binDir != null ? binDir.getParent() : null;
        if (targetDir != null
                && (Files.isSymbolicLink(targetDir) || !Files.isDirectory(targetDir, LinkOption.NOFOLLOW_LINKS))) {
            return false;
        }
        if (binDir != null
                && (Files.isSymbolicLink(binDir) || !Files.isDirectory(binDir, LinkOption.NOFOLLOW_LINKS))) {
            return false;
        }
        if (Files.isSymbolicLink(launcher) || !Files.isRegularFile(launcher, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        return isWindows || Files.isExecutable(launcher);
    }

    private static String normalizeBaseUrl(String raw) {
        String trimmed = raw.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    static URI validateReleaseUrl(String rawUrl, URI loopbackOrigin, boolean isRedirect) throws MojoExecutionException {
        if (!isNonBlank(rawUrl)) {
            throw new MojoExecutionException("releaseBaseUrl must not be blank.");
        }
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException ex) {
            throw new MojoExecutionException("Invalid release URL: " + rawUrl, ex);
        }
        if (uri.getRawUserInfo() != null) {
            throw new MojoExecutionException("Refusing release URL containing userinfo: " + uri.getHost());
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        if (host.isEmpty()) {
            throw new MojoExecutionException("Release URL is missing host: " + rawUrl);
        }
        if ("https".equals(scheme)) {
            return uri;
        }
        if ("http".equals(scheme) && isLoopbackHost(host)) {
            if (isRedirect) {
                if (loopbackOrigin != null && sameOrigin(uri, loopbackOrigin)) {
                    return uri;
                }
            } else if (loopbackOrigin == null || sameOrigin(uri, loopbackOrigin)) {
                return uri;
            }
        }
        throw new MojoExecutionException("Refusing insecure or unsupported release URL scheme/host: " + rawUrl);
    }

    private static boolean isLoopbackHttp(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        return "http".equals(scheme) && isLoopbackHost(host);
    }

    private static boolean isLoopbackHost(String normalizedHost) {
        return "127.0.0.1".equals(normalizedHost)
                || "localhost".equals(normalizedHost)
                || "::1".equals(normalizedHost)
                || "[::1]".equals(normalizedHost);
    }

    private static boolean sameOrigin(URI a, URI b) {
        int portA = a.getPort() >= 0 ? a.getPort() : ("https".equalsIgnoreCase(a.getScheme()) ? 443 : 80);
        int portB = b.getPort() >= 0 ? b.getPort() : ("https".equalsIgnoreCase(b.getScheme()) ? 443 : 80);
        return a.getScheme().equalsIgnoreCase(b.getScheme())
                && a.getHost().equalsIgnoreCase(b.getHost())
                && portA == portB;
    }

    private static String validatePluginVersion(String version) throws MojoExecutionException {
        if (!isNonBlank(version) || ".".equals(version.trim()) || UNSAFE_VERSION.matcher(version).matches()) {
            throw new MojoExecutionException("Invalid plugin version for sbob-cli resolution: " + version);
        }
        return version.trim();
    }

    private static String validateSha256Hex(String raw, String paramName) throws MojoExecutionException {
        if (!isNonBlank(raw)) {
            throw new MojoExecutionException(
                    "Missing required '" + paramName + "' (64-character lowercase hex SHA-256) for verified sbob-cli download.");
        }
        String trimmed = raw.trim();
        if (!SHA256_HEX.matcher(trimmed).matches()) {
            throw new MojoExecutionException(
                    "Invalid '" + paramName + "': expected 64 lowercase hexadecimal characters.");
        }
        return trimmed;
    }

    static void verifySha256(Path file, String expectedLowerHex, String label) throws MojoExecutionException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                byte[] buffer = new byte[DOWNLOAD_BUFFER_SIZE];
                int read;
                while ((read = in.read(buffer)) >= 0) {
                    digest.update(buffer, 0, read);
                }
            }
            byte[] actualBytes = digest.digest();
            byte[] expectedBytes = HexFormat.of().parseHex(expectedLowerHex);
            if (!MessageDigest.isEqual(actualBytes, expectedBytes)) {
                String actualHex = HexFormat.of().formatHex(actualBytes);
                throw new MojoExecutionException(
                        "SHA-256 mismatch for " + label + " (expected " + expectedLowerHex + ", got " + actualHex + ").");
            }
        } catch (IOException | NoSuchAlgorithmException ex) {
            throw new MojoExecutionException("Failed to verify SHA-256 for " + label + ": " + ex.getMessage(), ex);
        }
    }

    private static void validateRegularFileNoSymlink(Path path, String label) throws MojoExecutionException {
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new MojoExecutionException(label + " must be an existing regular non-symlink file: " + path);
        }
    }

    private static void validateRegularExecutableNoSymlink(Path path, String label) throws MojoExecutionException {
        validateRegularFileNoSymlink(path, label);
        if (!Files.isExecutable(path)) {
            throw new MojoExecutionException(label + " is not executable: " + path);
        }
    }

    private static boolean isNonBlank(String value) {
        return value != null && !value.trim().isEmpty();
    }
}
