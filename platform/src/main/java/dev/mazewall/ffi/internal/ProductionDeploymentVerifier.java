package dev.mazewall.ffi.internal;

import java.io.File;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.CharBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.jar.JarFile;

/** Observes the running JVM for Manifest v2; the native startup snapshot remains the authority. */
final class ProductionDeploymentVerifier {
    private static final long MAX_ARTIFACT_BYTES = 1L << 30;
    private static final int MAX_CMDLINE_BYTES = 1048576;
    private static final int MAX_CMDLINE_ARGS = 128;
    private static final String PINNED_OS = "Linux";
    private static final String PINNED_ARCH = "amd64";

    private static final List<String> FORBIDDEN_EXACT_ARGS = List.of(
            "-XX:-DisableAttachMechanism", "-XX:+EnableDynamicAgentLoading",
            "-XX:+EnableJVMCI", "-XX:+UnlockDiagnosticVMOptions",
            "-XX:+HeapDumpOnOutOfMemoryError", "-Xshare:on", "-Xshare:auto", "-p",
            "--module-path", "--add-modules",
            "--enable-native-access=ALL-UNNAMED",
            "--illegal-native-access=permit", "--illegal-native-access=warn",
            "--sun-misc-unsafe-memory-access=allow", "--sun-misc-unsafe-memory-access=warn");

    private static final List<String> V2_REQUIRED_FLAGS = List.of(
            "-XX:+DisableAttachMechanism", "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off", "-XX:-EnableJVMCI",
            "--enable-native-access=dev.mazewall.platform",
            "--illegal-native-access=deny",
            "--sun-misc-unsafe-memory-access=deny");

    private static final String ALLOWED_ADD_OPENS = "--add-opens=java.base/sun.nio.fs=dev.mazewall.enforcer";
    private static final String ENFORCER_MODULE = "dev.mazewall.enforcer";
    private static final String PLATFORM_MODULE = "dev.mazewall.platform";

    private static final List<String> V2_CORE_WITNESSES = List.of(
            "dev.mazewall.ffi.internal.LiveStackBootstrap",
            "dev.mazewall.ffi.internal.ProductionDeploymentVerifier",
            "dev.mazewall.ffi.internal.RealNativeStackContexts",
            "dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap",
            "dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt");

    @FunctionalInterface
    interface WitnessLookup {
        Class<?> load(String name) throws ClassNotFoundException;
    }

    record ObservationEnv(
            String runtimeVersion,
            String vmName,
            String vendor,
            String osName,
            String osArch,
            Path javaHome,
            List<String> vmArguments,
            List<String> modulePath,
            List<String> classpath,
            WitnessLookup witnessLookup,
            Optional<List<String>> processCmdline) {
        ObservationEnv(
                String runtimeVersion,
                String vmName,
                String vendor,
                String osName,
                String osArch,
                Path javaHome,
                List<String> vmArguments,
                List<String> classpath,
                WitnessLookup witnessLookup) {
            this(runtimeVersion, vmName, vendor, osName, osArch, javaHome, vmArguments, List.of(), classpath, witnessLookup, Optional.empty());
        }

        private static List<String> splitPathProperty(String value) {
            if (value == null || value.isBlank()) return List.of();
            return List.of(value.split(File.pathSeparator, -1));
        }

        static ObservationEnv current() {
            ClassLoader systemLoader = ClassLoader.getSystemClassLoader();
            List<String> cmdline;
            try {
                cmdline = readSelfCmdline();
            } catch (IOException failure) {
                throw new UnsupportedOperationException("live deployment: cmdline unavailable", failure);
            }
            return new ObservationEnv(
                    System.getProperty("java.runtime.version"),
                    System.getProperty("java.vm.name"),
                    System.getProperty("java.vendor"),
                    System.getProperty("os.name"),
                    System.getProperty("os.arch"),
                    Path.of(System.getProperty("java.home")),
                    ManagementFactory.getRuntimeMXBean().getInputArguments(),
                    splitPathProperty(System.getProperty("jdk.module.path")),
                    splitPathProperty(System.getProperty("java.class.path")),
                    name -> Class.forName(name, false, systemLoader),
                    Optional.of(cmdline));
        }
    }

    private ProductionDeploymentVerifier() {}

    static String[] observeV2(LiveStackBootstrap.LiveDeploymentIdentity identity, String[] witnessNames) {
        try {
            return observeCheckedV2(identity, witnessNames);
        } catch (Exception failure) {
            throw new UnsupportedOperationException("live deployment: managed v2 observation failed", failure);
        }
    }

    static void checkRequiredFlags(List<String> arguments, List<String> requiredFlags, boolean includeFlagInMessage) {
        for (String flag : requiredFlags) {
            if (arguments.stream().filter(flag::equals).count() != 1) {
                throw new UnsupportedOperationException(
                        includeFlagInMessage ? "live deployment: missing required flag " + flag : "live deployment: required flag");
            }
        }
    }

    static void checkNoForbiddenVmArguments(List<String> arguments, boolean allowJavaAgent, String message) {
        // Last-option-wins overrides are not admitted merely because a required flag appeared.
        for (String arg : arguments) {
            if (FORBIDDEN_EXACT_ARGS.contains(arg)
                    || (!allowJavaAgent && arg.startsWith("-javaagent:"))
                    || arg.startsWith("-agentlib:") || arg.startsWith("-Xrun")
                    || arg.startsWith("-XX:SharedArchiveFile=") || arg.startsWith("-Djava.system.class.loader=")
                    || arg.startsWith("-XX:OnError=") || arg.startsWith("-XX:OnOutOfMemoryError=")
                    || arg.startsWith("-XX:Flags=") || arg.startsWith("-XX:HeapDumpPath=")
                    || arg.startsWith("-XX:CompileCommand") || arg.startsWith("-XX:StartFlightRecording")
                    || arg.startsWith("-XX:FlightRecorderOptions") || arg.startsWith("-XX:ReplayDataFile=")
                    || arg.startsWith("-Djava.") || arg.startsWith("-Djavax.")
                    || arg.startsWith("-Djdk.") || arg.startsWith("-Dsun.")
                    || arg.startsWith("-Dcom.sun.") || arg.startsWith("-Dmazewall.")
                    || arg.startsWith("-Ddev.mazewall.")
                    || arg.startsWith("--patch-module") || arg.startsWith("--upgrade-module-path")
                    || arg.startsWith("--add-exports") || arg.startsWith("--add-reads")
                    || (arg.startsWith("--add-opens=") && !ALLOWED_ADD_OPENS.equals(arg))
                    || arg.startsWith("-p=")
                    || arg.startsWith("-Xbootclasspath")) {
                throw new UnsupportedOperationException(message);
            }
        }
    }

    static List<String> readSelfCmdline() throws IOException {
        byte[] raw;
        try (var input = Files.newInputStream(Path.of("/proc/self/cmdline"))) {
            raw = input.readNBytes(MAX_CMDLINE_BYTES + 1);
        }
        if (raw.length == 0 || raw.length > MAX_CMDLINE_BYTES || raw[raw.length - 1] != 0) {
            throw new UnsupportedOperationException("live deployment: cmdline unavailable");
        }
        var args = new ArrayList<String>();
        var decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        int offset = 0;
        while (offset < raw.length) {
            int end = offset;
            while (end < raw.length && raw[end] != 0) end++;
            if (end == offset || end >= raw.length || args.size() >= MAX_CMDLINE_ARGS) {
                throw new UnsupportedOperationException("live deployment: cmdline malformed");
            }
            args.add(decoder.decode(java.nio.ByteBuffer.wrap(raw, offset, end - offset)).toString());
            offset = end + 1;
        }
        return List.copyOf(args);
    }

    static void verifyCmdlineJvmArgsMatch(List<String> vmArguments, List<String> cmdlineArgs) {
        if (cmdlineArgs.size() < vmArguments.size() + 4) {
            throw new UnsupportedOperationException("live deployment: cmdline jvm args mismatch");
        }
        for (int i = 0; i < vmArguments.size(); i++) {
            if (!cmdlineArgs.get(1 + i).equals(vmArguments.get(i))) {
                throw new UnsupportedOperationException("live deployment: cmdline jvm args mismatch");
            }
        }
        if (!"-cp".equals(cmdlineArgs.get(1 + vmArguments.size()))) {
            throw new UnsupportedOperationException("live deployment: cmdline jvm args mismatch");
        }
    }

    static String sha256File(Path path, long maxBytes, String tooLargeMessage) throws IOException, NoSuchAlgorithmException {
        if (maxBytes > 0 && Files.size(path) > maxBytes) {
            throw new UnsupportedOperationException(tooLargeMessage);
        }
        var digest = MessageDigest.getInstance("SHA-256");
        try (var input = Files.newInputStream(path)) {
            byte[] buffer = new byte[65536];
            long total = 0;
            for (int n; (n = input.read(buffer)) != -1;) {
                if (maxBytes > 0 && n > maxBytes - total) {
                    throw new UnsupportedOperationException(tooLargeMessage);
                }
                total += n;
                digest.update(buffer, 0, n);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static String[] observeCheckedV2(LiveStackBootstrap.LiveDeploymentIdentity identity, String[] witnessNames) throws Exception {
        return observeCheckedV2(identity, witnessNames, ObservationEnv.current());
    }

    static String[] observeCheckedV2(LiveStackBootstrap.LiveDeploymentIdentity identity, String[] witnessNames, ObservationEnv env) throws Exception {
        if (identity == null || witnessNames == null || witnessNames.length < 5 || witnessNames.length > 512) {
            throw new UnsupportedOperationException("live deployment: invalid v2 inputs");
        }
        var seenWitnesses = new HashSet<String>();
        for (String name : witnessNames) {
            if (name == null || name.isBlank() || !seenWitnesses.add(name)) {
                throw new UnsupportedOperationException("live deployment: duplicate or blank witness");
            }
        }
        if (!seenWitnesses.containsAll(V2_CORE_WITNESSES)) {
            throw new UnsupportedOperationException("live deployment: missing core witness");
        }
        var runtimeVersion = env.runtimeVersion();
        var vmName = env.vmName();
        var vendor = env.vendor();
        var osName = env.osName();
        var osArch = env.osArch();
        if (runtimeVersion == null || runtimeVersion.isBlank()
                || vmName == null || vmName.isBlank()
                || vendor == null || vendor.isBlank()
                || !PINNED_OS.equals(osName) || !PINNED_ARCH.equals(osArch)) {
            throw new UnsupportedOperationException("live deployment: runtime mismatch");
        }
        var runtime = List.of(runtimeVersion, vmName, vendor, osName, osArch);
        var arguments = env.vmArguments();
        if (arguments.size() > 128) throw new UnsupportedOperationException("live deployment: too many arguments");
        checkRequiredFlags(arguments, V2_REQUIRED_FLAGS, false);
        checkNoForbiddenVmArguments(arguments, false, "live deployment: launch participant");
        if (env.processCmdline().isPresent()) {
            verifyCmdlineJvmArgsMatch(arguments, env.processCmdline().get());
        }
        var routes = identity.routeSubset();
        if (routes.isEmpty() || routes.stream().distinct().count() != routes.size()
                || !routes.stream().allMatch(route -> route == 2 || route == 257)) {
            throw new UnsupportedOperationException("live deployment: requested routes");
        }
        checkAgentArgument(identity, arguments);
        var modulePath = env.modulePath();
        if (modulePath.size() < 2 || modulePath.size() > 512) {
            throw new UnsupportedOperationException("live deployment: module path count");
        }
        validateModularFlags(arguments, modulePath);
        var classpath = env.classpath();
        if (classpath.isEmpty() || classpath.size() > 512) {
            throw new UnsupportedOperationException("live deployment: classpath count");
        }
        var allSeenPaths = new ArrayList<Path>();
        var protectedNames = new HashSet<String>();
        var modulePaths = new ArrayList<Path>();
        var moduleHashes = new ArrayList<String>();
        measureJarEntries(modulePath, modulePaths, moduleHashes, seenWitnesses, false, allSeenPaths, protectedNames, "module path");
        var paths = new ArrayList<Path>();
        var hashes = new ArrayList<String>();
        measureJarEntries(classpath, paths, hashes, seenWitnesses, true, allSeenPaths, protectedNames, "classpath");
        var projection = new ArrayList<String>();
        appendObservedHeader(projection, "mazewall-observed-java/2", runtime, env.javaHome(), arguments, modulePaths, moduleHashes, paths, hashes);
        projection.add(Integer.toString(witnessNames.length));
        var systemLoader = ClassLoader.getSystemClassLoader();
        var unnamedModule = systemLoader.getUnnamedModule();
        var bootLayer = ModuleLayer.boot();
        for (int i = 0; i < witnessNames.length; i++) {
            var type = env.witnessLookup().load(witnessNames[i]);
            var source = type.getProtectionDomain().getCodeSource();
            if (type.getClassLoader() != systemLoader || source == null) {
                throw new UnsupportedOperationException("live deployment: witness loader/module");
            }
            var actualPath = Path.of(source.getLocation().toURI()).toRealPath();
            var module = type.getModule();
            String moduleName;
            if (modulePaths.contains(actualPath)) {
                String name = module.getName();
                if (!module.isNamed()
                        || (!PLATFORM_MODULE.equals(name) && !ENFORCER_MODULE.equals(name))
                        || bootLayer.findModule(name).map(m -> m == module).orElse(false) != Boolean.TRUE) {
                    throw new UnsupportedOperationException("live deployment: witness loader/module");
                }
                moduleName = name;
            } else if (paths.contains(actualPath)) {
                if (module != unnamedModule) {
                    throw new UnsupportedOperationException("live deployment: witness loader/module");
                }
                moduleName = "unnamed";
            } else {
                throw new UnsupportedOperationException("live deployment: witness source");
            }
            projection.add(Integer.toString(i));
            projection.add(type.getName());
            projection.add("system");
            projection.add(moduleName);
            projection.add(actualPath.toString());
        }
        return validateAndCopyProjection(projection);
    }

    static void validateModularFlags(List<String> arguments, List<String> modulePath) {
        String expectedMp = "--module-path=" + String.join(File.pathSeparator, modulePath);
        if (arguments.stream().filter(a -> a.startsWith("--module-path=")).count() != 1
                || !arguments.contains(expectedMp)) {
            throw new UnsupportedOperationException("live deployment: module path flag mismatch");
        }
        var addModulesArgs = arguments.stream().filter(a -> a.startsWith("--add-modules=")).toList();
        if (addModulesArgs.size() != 1 || !isValidAddModulesArg(addModulesArgs.get(0))) {
            throw new UnsupportedOperationException("live deployment: add-modules flag invalid");
        }
    }

    static boolean isValidAddModulesArg(String arg) {
        String prefix = "--add-modules=";
        if (arg == null || !arg.startsWith(prefix)) return false;
        String body = arg.substring(prefix.length());
        if (body.isEmpty() || body.length() > 512) return false;
        var seen = new HashSet<String>();
        boolean hasEnforcer = false;
        for (String token : body.split(",", -1)) {
            if (token.isEmpty() || token.startsWith(".") || token.endsWith(".") || token.contains("..")) return false;
            if ("ALL-MODULE-PATH".equals(token) || "ALL-SYSTEM".equals(token) || "ALL-DEFAULT".equals(token)) return false;
            for (int i = 0; i < token.length(); i++) {
                char c = token.charAt(i);
                boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9') || c == '_' || c == '.';
                if (!ok) return false;
            }
            if (seen.size() >= 16 || !seen.add(token)) return false;
            if (ENFORCER_MODULE.equals(token)) hasEnforcer = true;
        }
        return hasEnforcer;
    }

    static void appendObservedHeader(
            List<String> projection,
            String version,
            List<String> runtime,
            Path javaHome,
            List<String> arguments,
            List<Path> modulePaths,
            List<String> moduleHashes,
            List<Path> paths,
            List<String> hashes) throws Exception {
        projection.add(version);
        projection.add("CLOSED_V1");
        projection.add("ONLY");
        projection.addAll(runtime);
        if (!javaHome.isAbsolute() || !javaHome.toRealPath().equals(javaHome)) {
            throw new UnsupportedOperationException("live deployment: Java home");
        }
        projection.add(javaHome.toString());
        projection.add(Integer.toString(arguments.size()));
        for (int i = 0; i < arguments.size(); i++) {
            projection.add(Integer.toString(i));
            projection.add(arguments.get(i));
        }
        projection.add(Integer.toString(modulePaths.size()));
        for (int i = 0; i < modulePaths.size(); i++) {
            projection.add(Integer.toString(i));
            projection.add(modulePaths.get(i).toString());
            projection.add(moduleHashes.get(i));
        }
        projection.add(Integer.toString(paths.size()));
        for (int i = 0; i < paths.size(); i++) {
            projection.add(Integer.toString(i));
            projection.add(paths.get(i).toString());
            projection.add(hashes.get(i));
        }
    }

    private static final String LIVE_ONLY_OPTION = "live-stack=only";
    private static final String LIVE_ONLY_WITH_DIR_PREFIX = "live-stack=only,live-dir=";

    static boolean isValidLiveDirPath(String path) {
        if (path == null || path.length() < 2 || path.length() > 4000
                || path.charAt(0) != '/' || path.charAt(path.length() - 1) == '/'
                || path.contains("//")) {
            return false;
        }
        int start = 1;
        while (start < path.length()) {
            int end = path.indexOf('/', start);
            if (end < 0) end = path.length();
            String part = path.substring(start, end);
            if (part.isEmpty() || part.length() > 255 || part.equals(".") || part.equals("..")) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                boolean allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                        || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '+';
                if (!allowed) return false;
            }
            start = end + 1;
        }
        return true;
    }

    static boolean isValidLiveOnlyOptions(String options) {
        if (LIVE_ONLY_OPTION.equals(options)) return true;
        return options.startsWith(LIVE_ONLY_WITH_DIR_PREFIX)
                && isValidLiveDirPath(options.substring(LIVE_ONLY_WITH_DIR_PREFIX.length()));
    }

    static Path extractCheckedAgentPath(List<String> arguments) throws IOException {
        var agentArgs = arguments.stream().filter(arg -> arg.startsWith("-agentpath:")).toList();
        if (agentArgs.size() != 1) {
            throw new UnsupportedOperationException("live deployment: agent selection");
        }
        String body = agentArgs.get(0).substring("-agentpath:".length());
        int eq = body.indexOf('=');
        if (eq <= 0) {
            throw new UnsupportedOperationException("live deployment: agent selection");
        }
        String actualAgent = body.substring(0, eq);
        String options = body.substring(eq + 1);
        if (!isValidLiveOnlyOptions(options)) {
            throw new UnsupportedOperationException("live deployment: agent selection");
        }
        var agentPath = Path.of(actualAgent);
        if (!agentPath.isAbsolute() || !agentPath.toRealPath().equals(agentPath) || !Files.isRegularFile(agentPath)) {
            throw new UnsupportedOperationException("live deployment: requested agent path");
        }
        return agentPath;
    }

    static void checkAgentArgument(LiveStackBootstrap.LiveDeploymentIdentity identity, List<String> arguments) throws Exception {
        var agents = identity.artifacts().stream().filter(artifact -> artifact.role().equals("agent")).toList();
        if (agents.size() != 1) throw new UnsupportedOperationException("live deployment: requested agent");
        Path agentPath = extractCheckedAgentPath(arguments);
        if (!agents.get(0).canonicalPath().equals(agentPath.toString())) {
            throw new UnsupportedOperationException("live deployment: requested agent path");
        }
    }

    static void measureClasspath(List<String> classpath, List<Path> paths, List<String> hashes) throws Exception {
        measureClasspath(classpath, paths, hashes, Set.of());
    }

    static void measureClasspath(
            List<String> classpath,
            List<Path> paths,
            List<String> hashes,
            Set<String> witnessClassNames) throws Exception {
        measureJarEntries(classpath, paths, hashes, witnessClassNames, false, new ArrayList<>(), new HashSet<>(), "classpath");
    }

    static void measureJarEntries(
            List<String> entries,
            List<Path> paths,
            List<String> hashes,
            Set<String> witnessClassNames,
            boolean forbidMazewallClasses,
            List<Path> allSeenPaths,
            Set<String> protectedNames,
            String label) throws Exception {
        var protectedEntries = new HashSet<String>();
        for (String witness : witnessClassNames) {
            protectedEntries.add(witness.replace('.', '/') + ".class");
        }
        for (String entry : entries) {
            var path = Path.of(entry);
            if (!path.isAbsolute() || !path.toRealPath().equals(path) || !Files.isRegularFile(path)) {
                throw new UnsupportedOperationException("live deployment: " + label + " path");
            }
            for (Path previous : allSeenPaths) {
                if (Files.isSameFile(previous, path)) {
                    throw new UnsupportedOperationException("live deployment: " + label + " alias");
                }
            }
            allSeenPaths.add(path);
            paths.add(path);
            hashes.add(sha256File(path, MAX_ARTIFACT_BYTES, "live deployment: artifact too large"));
            try (var jar = new JarFile(path.toFile(), false, JarFile.OPEN_READ, Runtime.version())) {
                var manifest = jar.getManifest();
                if (manifest != null && manifest.getMainAttributes().getValue("Class-Path") != null) {
                    throw new UnsupportedOperationException("live deployment: manifest classpath");
                }
                for (var iterator = jar.versionedStream().iterator(); iterator.hasNext();) {
                    var entryName = iterator.next().getName();
                    if (!entryName.endsWith(".class") || entryName.equals("module-info.class")) continue;
                    boolean isMazewall = entryName.startsWith("dev/mazewall/");
                    if (forbidMazewallClasses && isMazewall) {
                        throw new UnsupportedOperationException("live deployment: mazewall class on classpath");
                    }
                    boolean isProtected = isMazewall || protectedEntries.contains(entryName);
                    if (isProtected && !protectedNames.add(entryName)) {
                        throw new UnsupportedOperationException("live deployment: duplicate class");
                    }
                }
            }
        }
    }

    static String[] validateAndCopyProjection(List<String> projection) throws Exception {
        int total = 0;
        for (String field : projection) {
            if (field.indexOf('\0') >= 0) throw new UnsupportedOperationException("live deployment: NUL field");
            var encoder = StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            int bytes = encoder.encode(CharBuffer.wrap(field)).remaining();
            if (bytes > 4096 || total > 1048576 - bytes) throw new UnsupportedOperationException("live deployment: projection size");
            total += bytes;
        }
        if (projection.size() > 8192) throw new UnsupportedOperationException("live deployment: projection count");
        return projection.toArray(String[]::new);
    }
}
