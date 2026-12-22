package io.mazewall.ffi.internal;

import java.io.File;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URISyntaxException;
import java.nio.CharBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.jar.JarFile;

/** Observes the running JVM; the native startup snapshot remains the authority. */
final class ProductionDeploymentVerifier {
    private static final long MAX_ARTIFACT_BYTES = 1L << 30;
    private static final String PINNED_RUNTIME_VERSION = "25.0.5+8-LTS";
    private static final String PINNED_VM_NAME = "OpenJDK 64-Bit Server VM";
    private static final String PINNED_VENDOR = "Eclipse Adoptium";
    private static final String PINNED_OS = "Linux";
    private static final String PINNED_ARCH = "amd64";

    static final List<String> MANAGED_ROLES = List.of(
            "helper", "enforcer", "kotlin_stdlib", "serialization_core",
            "serialization_json", "jetbrains_annotations", "managed_fixture");

    static final List<String> BASE_NATIVE_ROLES = List.of(
            "agent", "helper", "java", "release", "modules",
            "libjvm", "libjava", "libnio", "libc", "loader");

    static final List<String> EXTENDED_NATIVE_ROLES = List.of(
            "agent", "helper", "java", "release", "modules", "libjvm", "libjava", "libnio",
            "libc", "loader", "libstdc++", "libgcc_s", "libm", "libdl", "libpthread", "librt",
            "libnet", "libjli", "libjimage", "libmanagement", "libmanagement_ext", "libsyslookup");

    private static final List<String> PROJECTION_BASE_ROLES = List.of(
            "agent", "java", "libjvm", "libjava", "libnio", "libc", "loader", "libstdc++",
            "libgcc_s", "libm", "libdl", "libpthread", "librt", "libnet", "libjli", "libjimage",
            "libmanagement", "libmanagement_ext");

    private static final List<String> FORBIDDEN_EXACT_ARGS = List.of(
            "-XX:-DisableAttachMechanism", "-XX:+EnableDynamicAgentLoading",
            "-XX:+EnableJVMCI", "-Xshare:on", "-Xshare:auto", "-p");

    private static final List<String> BASE_REQUIRED_FLAGS = List.of(
            "-XX:+DisableAttachMechanism", "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off", "-XX:-EnableJVMCI");

    private static final List<String> V2_REQUIRED_FLAGS = List.of(
            "-XX:+DisableAttachMechanism", "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off", "-XX:-EnableJVMCI", "--enable-native-access=ALL-UNNAMED");

    private static final List<String> V1_WITNESSES = List.of(
            "io.mazewall.ffi.internal.LiveStackBootstrap", "io.mazewall.ffi.internal.ProductionDeploymentVerifier",
            "io.mazewall.ffi.internal.RealNativeStackContexts",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap", "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt",
            "kotlin.jvm.internal.Intrinsics", "kotlinx.serialization.KSerializer", "kotlinx.serialization.json.Json",
            "org.jetbrains.annotations.NotNull", "io.mazewall.ffi.internal.OwnedStackScopingPackagedFixture",
            "io.mazewall.ffi.internal.OwnedStackScopingPackagedBridge", "io.mazewall.ffi.internal.OwnedStackScopingPackagedWorkload");

    private static final List<Integer> V1_WITNESS_INDICES = List.of(0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 6, 6);

    private static final List<String> V2_CORE_WITNESSES = List.of(
            "io.mazewall.ffi.internal.LiveStackBootstrap",
            "io.mazewall.ffi.internal.ProductionDeploymentVerifier",
            "io.mazewall.ffi.internal.RealNativeStackContexts",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt");

    private static final Map<String, String> FIXED_RUNTIME_HASHES = Map.of(
            "java", "1bf1aaef01e4f8d7c85d913c60fb2ee4624cbe54d4053254c59657b7ea913b25",
            "release", "8545053a54a73969a65db2c8157f40f89bcdcf7526ae90a7ce9b3061c01bc34a",
            "modules", "f5463cffa81c51b3c13f57e2c23eacceab2b12e842069acf2facd5485f63bc85",
            "libjvm", "30b96b2f2b69f313f4c85d9b437511a1d97e64c29a3d13b0abd6b07c7f50335b",
            "libjava", "af54a944d819ebfdec651a9b6b77dc7a4126c871f6b74dcf1fd69aa8edd17053",
            "libnio", "1db89f7ef9251543c9bf46c6355046d8ba8b6620ed908c7f9487e52db3ecee08",
            "libc", "85e64f97e348786a8fb4d9f3d52fec289e2fb86bba20f0731dfe61990525e0f7",
            "loader", "bda779ea9e9ad234f60315477d7cfd0bdde861cd8ddd9df8cdaf62f18c4cec14");

    private static final String RETRANSFORM_LIBINSTRUMENT_HASH =
            "ff58ba0bde5c5354ac8c491e7f20332d56e29496f33d0aa5fc6e298ae0e6abcf";

    private static final List<LiveStackBootstrap.BindingTarget> AUDITED_BINDING_TARGETS = List.of(
            new LiveStackBootstrap.BindingTarget(1, "libnio", 0xe950),
            new LiveStackBootstrap.BindingTarget(2, "libnio", 0xe9e0));

    private static final List<LiveStackBootstrap.DependencyTarget> AUDITED_DEPENDENCY_TARGETS = List.of(
            new LiveStackBootstrap.DependencyTarget("libnio", 0x15ee0, "libc", 0x127990),
            new LiveStackBootstrap.DependencyTarget("libnio", 0x16100, "libc", 0x127a90),
            new LiveStackBootstrap.DependencyTarget("libnio", 0x15c18, "libc", 0x2a980),
            new LiveStackBootstrap.DependencyTarget("libnio", 0x15f40, "libjava", 0x1a0a0),
            new LiveStackBootstrap.DependencyTarget("libjvm", 0x178cad0, "libjvm", 0xb03f90),
            new LiveStackBootstrap.DependencyTarget("libjvm", 0x178cb08, "libjvm", 0xb01220),
            new LiveStackBootstrap.DependencyTarget("libjvm", 0x178cb58, "libjvm", 0xaf7300),
            new LiveStackBootstrap.DependencyTarget("libjvm", 0x178cb70, "libjvm", 0xaf6980),
            new LiveStackBootstrap.DependencyTarget("libjvm", 0x178cb88, "libjvm", 0xb0f040),
            new LiveStackBootstrap.DependencyTarget("libjvm", 0x178cba8, "libjvm", 0xb05e90));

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
            List<String> classpath,
            Map<String, String> fixedHashes,
            WitnessLookup witnessLookup) {
        static ObservationEnv current() {
            ClassLoader systemLoader = ClassLoader.getSystemClassLoader();
            return new ObservationEnv(
                    System.getProperty("java.runtime.version"),
                    System.getProperty("java.vm.name"),
                    System.getProperty("java.vendor"),
                    System.getProperty("os.name"),
                    System.getProperty("os.arch"),
                    Path.of(System.getProperty("java.home")),
                    ManagementFactory.getRuntimeMXBean().getInputArguments(),
                    List.of(System.getProperty("java.class.path").split(File.pathSeparator, -1)),
                    FIXED_RUNTIME_HASHES,
                    name -> Class.forName(name, false, systemLoader));
        }
    }

    private ProductionDeploymentVerifier() {}

    static String[] observe(LiveStackBootstrap.LiveDeploymentIdentity identity) {
        try {
            return observeChecked(identity);
        } catch (Exception failure) {
            throw new UnsupportedOperationException("live deployment: managed observation failed", failure);
        }
    }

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
                    || arg.startsWith("--patch-module") || arg.startsWith("--module-path") || arg.startsWith("-p=")
                    || arg.startsWith("-Xbootclasspath")) {
                throw new UnsupportedOperationException(message);
            }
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

    static void checkManagedWitness(Class<?> type, String path) throws IOException, URISyntaxException {
        var location = type.getProtectionDomain().getCodeSource();
        if (type.getClassLoader() != ClassLoader.getSystemClassLoader()
                || type.getModule() != ClassLoader.getSystemClassLoader().getUnnamedModule()
                || location == null
                || !Path.of(location.getLocation().toURI()).toRealPath().toString().equals(path)) {
            throw new UnsupportedOperationException("live deployment: managed witness origin");
        }
    }

    static void checkFixtureSignature(Class<?> type) throws NoSuchMethodException {
        checkStaticVoid(type.getDeclaredMethod("main", String[].class), "live deployment: managed fixture main");
    }

    static void checkBridgeSignature(Class<?> type) throws NoSuchMethodException {
        checkStaticVoid(type.getDeclaredMethod("run", String[].class), "live deployment: managed bridge signature");
    }

    private static void checkStaticVoid(Method method, String message) {
        if (method.getReturnType() != void.class || !Modifier.isPublic(method.getModifiers()) || !Modifier.isStatic(method.getModifiers())) {
            throw new UnsupportedOperationException(message);
        }
    }

    static String[] buildNativeProjectionV1(
            Map<String, LiveStackBootstrap.ArtifactIdentity> artifacts,
            String headerVersion,
            LiveStackBootstrap.Profile profile,
            boolean closedOnly,
            int routeMask,
            boolean zipPresent,
            boolean simdPresent,
            boolean includeSyslookup) {
        if ((closedOnly ? profile != LiveStackBootstrap.Profile.CLOSED_V1 : profile == null) || routeMask < 1 || routeMask > 3) {
            throw new UnsupportedOperationException("live projection: profile/routes");
        }
        var roles = new ArrayList<>(PROJECTION_BASE_ROLES);
        if (includeSyslookup) roles.add("libsyslookup");
        if (zipPresent) roles.add("libzip");
        if (simdPresent) roles.add("libsimdsort");
        if (!closedOnly && profile == LiveStackBootstrap.Profile.RETRANSFORM_TEST_V1) roles.add("libinstrument");
        var result = new ArrayList<String>(List.of(
                headerVersion,
                profile == LiveStackBootstrap.Profile.CLOSED_V1 ? "closed" : "retransform",
                zipPresent ? "zip-present" : "zip-absent",
                simdPresent ? "simd-present" : "simd-absent",
                Integer.toString(routeMask)));
        for (var role : roles) {
            var artifact = artifacts.get(role);
            if (artifact == null || !role.equals(artifact.role()) || !projectionPath(artifact.canonicalPath()) || !projectionBuild(artifact.buildId())) {
                throw new UnsupportedOperationException("live projection: artifact");
            }
            result.add(role);
            result.add(artifact.canonicalPath());
            result.add(artifact.buildId());
        }
        return result.toArray(String[]::new);
    }

    private static boolean projectionPath(String path) {
        if (path.length() > 4096 || !path.startsWith("/") || path.endsWith("/") || path.contains("//") || path.indexOf('\0') >= 0) return false;
        int bytes = 0;
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            bytes += c <= 0x7f ? 1 : c <= 0x7ff ? 2 : 3;
        }
        if (bytes > 4096) return false;
        for (var part : path.split("/", -1)) {
            if (part.equals(".") || part.equals("..")) return false;
        }
        return true;
    }

    private static boolean projectionBuild(String id) {
        return id.length() >= 2 && id.length() <= 128 && id.length() % 2 == 0 && id.matches("[0-9a-f]+");
    }

    static void checkManagedPrefix(
            LiveStackBootstrap.LiveDeploymentIdentity identity,
            Map<String, LiveStackBootstrap.ArtifactIdentity> artifacts,
            List<String> classpath,
            List<String> baseNativeRoles,
            boolean allowOptionalZipSimd) {
        var expected = new HashSet<>(baseNativeRoles);
        if (allowOptionalZipSimd) {
            if (artifacts.containsKey("libzip")) expected.add("libzip");
            if (artifacts.containsKey("libsimdsort")) expected.add("libsimdsort");
        }
        expected.addAll(MANAGED_ROLES);
        if (identity.artifacts().size() != expected.size() || artifacts.size() != expected.size() || !artifacts.keySet().equals(expected)) {
            throw new UnsupportedOperationException("live deployment: managed role set");
        }
        for (var artifact : identity.artifacts()) {
            if (artifacts.get(artifact.role()) != artifact) {
                throw new UnsupportedOperationException("live deployment: duplicate managed role");
            }
        }
        var ordered = MANAGED_ROLES.stream().map(role -> artifacts.get(role).canonicalPath()).toList();
        if (!identity.orderedClasspath().equals(classpath) || !ordered.equals(classpath)) {
            throw new UnsupportedOperationException("live deployment: managed classpath order");
        }
        for (String path : classpath) {
            if (!path.startsWith("/") || path.endsWith("/") || path.contains("//") || path.indexOf('\0') >= 0) {
                throw new UnsupportedOperationException("live deployment: managed path structure");
            }
            for (String part : path.split("/", -1)) {
                if (part.equals(".") || part.equals("..")) {
                    throw new UnsupportedOperationException("live deployment: managed path structure");
                }
            }
        }
    }

    static void checkManagedLayout(
            LiveStackBootstrap.LiveDeploymentIdentity identity,
            Map<String, LiveStackBootstrap.ArtifactIdentity> artifacts,
            List<String> classpath,
            List<String> baseNativeRoles,
            boolean allowOptionalZipSimd) {
        checkManagedLayout(identity, artifacts, classpath, baseNativeRoles, allowOptionalZipSimd, ObservationEnv.current());
    }

    static void checkManagedLayout(
            LiveStackBootstrap.LiveDeploymentIdentity identity,
            Map<String, LiveStackBootstrap.ArtifactIdentity> artifacts,
            List<String> classpath,
            List<String> baseNativeRoles,
            boolean allowOptionalZipSimd,
            ObservationEnv env) {
        checkManagedPrefix(identity, artifacts, classpath, baseNativeRoles, allowOptionalZipSimd);
        try {
            if (!env.classpath().equals(classpath)) {
                throw new UnsupportedOperationException("live deployment: actual managed classpath");
            }
            var files = new ArrayList<Path>();
            for (String role : MANAGED_ROLES) {
                var artifact = artifacts.get(role);
                if (List.of("helper", "enforcer", "managed_fixture").contains(role)) {
                    if (identity.sourceEvidenceId().isBlank() || !identity.sourceEvidenceId().equals(artifact.sourceBuildEvidenceId())) {
                        throw new UnsupportedOperationException("live deployment: managed source association");
                    }
                } else if (artifact.sourceBuildEvidenceId().isBlank()) {
                    throw new UnsupportedOperationException("live deployment: managed external evidence");
                }
                var path = Path.of(artifact.canonicalPath());
                if (!path.isAbsolute() || !path.toRealPath().equals(path) || !Files.isRegularFile(path)) {
                    throw new UnsupportedOperationException("live deployment: managed canonical file");
                }
                for (var previous : files) {
                    if (Files.isSameFile(previous, path)) {
                        throw new UnsupportedOperationException("live deployment: managed file alias");
                    }
                }
                files.add(path);
                var actual = sha256File(path, -1L, "live deployment: artifact too large");
                if (!actual.equals(artifact.sha256()) || !artifact.buildId().equals("sha256:" + actual)) {
                    throw new UnsupportedOperationException("live deployment: managed test digest");
                }
                try (var jar = new JarFile(path.toFile(), false)) {
                    var manifest = jar.getManifest();
                    if (manifest != null && manifest.getMainAttributes().getValue("Class-Path") != null) {
                        throw new UnsupportedOperationException("live deployment: managed manifest classpath");
                    }
                }
            }
            var witnesses = Map.of(
                    "helper", List.of("io.mazewall.ffi.internal.LiveStackBootstrap", "io.mazewall.ffi.internal.RealNativeStackContexts"),
                    "enforcer", List.of("io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap", "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt"),
                    "kotlin_stdlib", List.of("kotlin.jvm.internal.Intrinsics"),
                    "serialization_core", List.of("kotlinx.serialization.KSerializer"),
                    "serialization_json", List.of("kotlinx.serialization.json.Json"),
                    "jetbrains_annotations", List.of("org.jetbrains.annotations.NotNull"),
                    "managed_fixture", List.of(
                            "io.mazewall.ffi.internal.OwnedStackScopingPackagedFixture",
                            "io.mazewall.ffi.internal.OwnedStackScopingPackagedBridge",
                            "io.mazewall.ffi.internal.OwnedStackScopingPackagedWorkload"));
            for (String role : MANAGED_ROLES) {
                for (String name : witnesses.get(role)) {
                    var type = env.witnessLookup().load(name);
                    checkManagedWitness(type, artifacts.get(role).canonicalPath());
                    String expectedPackage = role.equals("enforcer") ? "io.mazewall.ffi.enforcer.internal" : LiveStackBootstrap.class.getPackageName();
                    if (List.of("helper", "enforcer", "managed_fixture").contains(role)
                            && !type.getPackageName().equals(expectedPackage)) {
                        throw new UnsupportedOperationException("live deployment: managed runtime package");
                    }
                }
            }
            checkBridgeSignature(env.witnessLookup().load("io.mazewall.ffi.internal.OwnedStackScopingPackagedBridge"));
            checkFixtureSignature(env.witnessLookup().load("io.mazewall.ffi.internal.OwnedStackScopingPackagedFixture"));
        } catch (IOException | URISyntaxException | NoSuchAlgorithmException | ReflectiveOperationException failure) {
            throw new UnsupportedOperationException("live deployment: managed component inspection", failure);
        }
    }

    static Map<String, LiveStackBootstrap.ArtifactIdentity> verifyDeploymentInputs(
            LiveStackBootstrap.LiveDeploymentIdentity identity,
            boolean retransform,
            LiveStackBootstrap.RetransformFixture fixture,
            boolean requireStrictSource,
            boolean includeSyslookup,
            List<String> roles) throws IOException, URISyntaxException, NoSuchAlgorithmException, ClassNotFoundException {
        return verifyDeploymentInputs(identity, retransform, fixture, requireStrictSource, includeSyslookup, roles, ObservationEnv.current());
    }

    static Map<String, LiveStackBootstrap.ArtifactIdentity> verifyDeploymentInputs(
            LiveStackBootstrap.LiveDeploymentIdentity identity,
            boolean retransform,
            LiveStackBootstrap.RetransformFixture fixture,
            boolean requireStrictSource,
            boolean includeSyslookup,
            List<String> roles,
            ObservationEnv env) throws IOException, URISyntaxException, NoSuchAlgorithmException, ClassNotFoundException {
        if (!PINNED_RUNTIME_VERSION.equals(env.runtimeVersion())
                || !PINNED_VM_NAME.equals(env.vmName())
                || !PINNED_VENDOR.equals(env.vendor())
                || !PINNED_OS.equals(env.osName())
                || !PINNED_ARCH.equals(env.osArch())) {
            throw new UnsupportedOperationException("live deployment: runtime mismatch");
        }
        var actualArguments = env.vmArguments();
        if (!actualArguments.equals(identity.effectiveVmArguments())) {
            throw new UnsupportedOperationException("live deployment: effective VM arguments mismatch");
        }
        checkRequiredFlags(actualArguments, BASE_REQUIRED_FLAGS, true);
        checkNoForbiddenVmArguments(actualArguments, retransform, "live deployment: incompatible launch participant/override");
        var classpath = env.classpath();
        if (!classpath.equals(identity.orderedClasspath()) || classpath.isEmpty()
                || LiveStackBootstrap.class.getClassLoader() != ClassLoader.getSystemClassLoader()
                || LiveStackBootstrap.class.getModule() != ClassLoader.getSystemClassLoader().getUnnamedModule()) {
            throw new UnsupportedOperationException("live deployment: classpath/helper loader/module mismatch");
        }
        if (!identity.sourceEvidenceId().matches("sha256:[0-9a-f]{64}") || !identity.helperArtifactId().equals("helper")) {
            throw new UnsupportedOperationException("live deployment: missing source/build evidence identity");
        }
        var fixedHashes = new HashMap<>(env.fixedHashes());
        if (retransform) {
            fixedHashes.putIfAbsent("libinstrument", RETRANSFORM_LIBINSTRUMENT_HASH);
        }
        if (identity.artifacts().size() != roles.size()) {
            throw new UnsupportedOperationException("live deployment: artifact set");
        }
        var nonElfRoles = retransform ? List.of("helper", "release", "modules", "retransform_jar") : List.of("helper", "release", "modules");
        var artifacts = new HashMap<String, LiveStackBootstrap.ArtifactIdentity>();
        for (var artifact : identity.artifacts()) {
            if (!roles.contains(artifact.role()) || artifacts.put(artifact.role(), artifact) != null) {
                throw new UnsupportedOperationException("live deployment: duplicate/unknown artifact");
            }
            var path = Path.of(artifact.canonicalPath());
            if (!path.isAbsolute() || !path.toRealPath().equals(path) || !Files.isRegularFile(path)) {
                throw new UnsupportedOperationException("live deployment: noncanonical artifact");
            }
            String actual = sha256File(path, -1L, "live deployment: artifact too large");
            if (!actual.equals(artifact.sha256()) || !actual.equals(fixedHashes.getOrDefault(artifact.role(), actual))) {
                throw new UnsupportedOperationException("live deployment: artifact digest mismatch " + artifact.role());
            }
            if (requireStrictSource) {
                String source = List.of("agent", "helper", "retransform_jar").contains(artifact.role()) ? identity.sourceEvidenceId()
                        : List.of("libc", "loader").contains(artifact.role()) ? "ubuntu:libc6:2.43-2ubuntu2.4"
                        : "jdk25u:7ec19fb1eda7e42498b7ee4ebde29f77aa961a1c";
                if (!source.equals(artifact.sourceBuildEvidenceId())) {
                    throw new UnsupportedOperationException("live deployment: source association");
                }
            } else if (artifact.sourceBuildEvidenceId().isBlank()) {
                throw new UnsupportedOperationException("live deployment: source association");
            }
            if (nonElfRoles.contains(artifact.role()) && !artifact.buildId().equals("sha256:" + actual)) {
                throw new UnsupportedOperationException("live deployment: non-ELF build identity");
            }
        }
        var home = env.javaHome();
        var relative = new HashMap<>(Map.of(
                "java", "bin/java", "release", "release", "modules", "lib/modules",
                "libjvm", "lib/server/libjvm.so", "libjava", "lib/libjava.so", "libnio", "lib/libnio.so"));
        if (includeSyslookup) relative.put("libsyslookup", "lib/libsyslookup.so");
        if (retransform) relative.put("libinstrument", "lib/libinstrument.so");
        for (var entry : relative.entrySet()) {
            if (!home.resolve(entry.getValue()).toRealPath().toString().equals(artifacts.get(entry.getKey()).canonicalPath())) {
                throw new UnsupportedOperationException("live deployment: runtime artifact path");
            }
        }
        String helperPath = Path.of(LiveStackBootstrap.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath().toString();
        if (!helperPath.equals(artifacts.get("helper").canonicalPath()) || !classpath.contains(helperPath)) {
            throw new UnsupportedOperationException("live deployment: actual helper artifact");
        }
        if (retransform) {
            String retransformJarPath = artifacts.get("retransform_jar").canonicalPath();
            String expectedJavaAgent = "-javaagent:" + retransformJarPath;
            if (helperPath.equals(retransformJarPath)
                    || actualArguments.stream().filter(a -> a.startsWith("-javaagent:")).count() != 1
                    || !actualArguments.contains(expectedJavaAgent)) {
                throw new UnsupportedOperationException("live deployment: extra/renamed/substituted retransform javaagent");
            }
            Class<?> controller = env.witnessLookup().load(fixture.controllerClass());
            checkManagedWitness(controller, retransformJarPath);
        }
        for (String entry : classpath) {
            if (!Path.of(entry).toRealPath().toString().equals(entry)
                    || artifacts.values().stream().noneMatch(a -> a.canonicalPath().equals(entry))) {
                throw new UnsupportedOperationException("live deployment: unmeasured classpath participant");
            }
        }
        String expectedAgent = "-agentpath:" + artifacts.get("agent").canonicalPath() + "=live-stack="
                + (identity.variant() == LiveStackBootstrap.Variant.ONLY ? "only" : "shared");
        if (actualArguments.stream().filter(a -> a.startsWith("-agentpath:")).count() != 1 || !actualArguments.contains(expectedAgent)) {
            throw new UnsupportedOperationException("live deployment: extra/renamed/substituted agent");
        }
        if (!identity.bindingTargets().equals(AUDITED_BINDING_TARGETS)
                || !identity.dependencyTargets().equals(AUDITED_DEPENDENCY_TARGETS)
                || identity.routeSubset().isEmpty()
                || identity.routeSubset().stream().distinct().count() != identity.routeSubset().size()) {
            throw new UnsupportedOperationException("live deployment: unaudited binding/dependency/route");
        }
        return artifacts;
    }

    private static String[] observeCheckedV2(LiveStackBootstrap.LiveDeploymentIdentity identity, String[] witnessNames) throws Exception {
        return observeCheckedV2(identity, witnessNames, ObservationEnv.current());
    }

    static String[] observeCheckedV2(LiveStackBootstrap.LiveDeploymentIdentity identity, String[] witnessNames, ObservationEnv env) throws Exception {
        if (identity == null || witnessNames == null || witnessNames.length < 5 || witnessNames.length > 64) {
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
        var routes = identity.routeSubset();
        if (routes.isEmpty() || routes.stream().distinct().count() != routes.size()
                || !routes.stream().allMatch(route -> route == 2 || route == 257)) {
            throw new UnsupportedOperationException("live deployment: requested routes");
        }
        checkAgentArgument(identity, arguments);
        var classpath = env.classpath();
        if (classpath.size() < 2 || classpath.size() > 64) {
            throw new UnsupportedOperationException("live deployment: classpath count");
        }
        var paths = new ArrayList<Path>();
        var hashes = new ArrayList<String>();
        measureClasspath(classpath, paths, hashes);
        var projection = new ArrayList<String>();
        appendObservedHeader(projection, "mazewall-observed-java/2", runtime, env.javaHome(), arguments, paths, hashes);
        projection.add(Integer.toString(witnessNames.length));
        var systemLoader = ClassLoader.getSystemClassLoader();
        var unnamedModule = systemLoader.getUnnamedModule();
        for (int i = 0; i < witnessNames.length; i++) {
            var type = env.witnessLookup().load(witnessNames[i]);
            var source = type.getProtectionDomain().getCodeSource();
            if (type.getClassLoader() != systemLoader || type.getModule() != unnamedModule || source == null) {
                throw new UnsupportedOperationException("live deployment: witness loader/module");
            }
            var actualPath = Path.of(source.getLocation().toURI()).toRealPath();
            if (!paths.contains(actualPath)) {
                throw new UnsupportedOperationException("live deployment: witness source");
            }
            projection.add(Integer.toString(i));
            projection.add(type.getName());
            projection.add("system");
            projection.add("unnamed");
            projection.add(actualPath.toString());
        }
        return validateAndCopyProjection(projection);
    }

    static void appendObservedHeader(
            List<String> projection,
            String version,
            List<String> runtime,
            Path javaHome,
            List<String> arguments,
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
        projection.add(Integer.toString(paths.size()));
        for (int i = 0; i < paths.size(); i++) {
            projection.add(Integer.toString(i));
            projection.add(paths.get(i).toString());
            projection.add(hashes.get(i));
        }
    }

    static void checkAgentArgument(LiveStackBootstrap.LiveDeploymentIdentity identity, List<String> arguments) throws Exception {
        var agents = identity.artifacts().stream().filter(artifact -> artifact.role().equals("agent")).toList();
        if (agents.size() != 1) throw new UnsupportedOperationException("live deployment: requested agent");
        if (arguments.stream().filter(arg -> arg.startsWith("-agentpath:")).count() != 1
                || arguments.stream().noneMatch(arg -> arg.startsWith("-agentpath:") && arg.endsWith("=live-stack=only"))) {
            throw new UnsupportedOperationException("live deployment: agent selection");
        }
        String agentArgument = arguments.stream().filter(arg -> arg.startsWith("-agentpath:")).findFirst().orElseThrow();
        String actualAgent = agentArgument.substring("-agentpath:".length(), agentArgument.length() - "=live-stack=only".length());
        var agentPath = Path.of(actualAgent);
        if (!agentPath.isAbsolute() || !agentPath.toRealPath().equals(agentPath)
                || !agents.get(0).canonicalPath().equals(actualAgent)) {
            throw new UnsupportedOperationException("live deployment: requested agent path");
        }
    }

    static void measureClasspath(List<String> classpath, List<Path> paths, List<String> hashes) throws Exception {
        var names = new HashSet<String>();
        for (String entry : classpath) {
            var path = Path.of(entry);
            if (!path.isAbsolute() || !path.toRealPath().equals(path) || !Files.isRegularFile(path)) {
                throw new UnsupportedOperationException("live deployment: classpath path");
            }
            for (Path previous : paths) {
                if (Files.isSameFile(previous, path)) {
                    throw new UnsupportedOperationException("live deployment: classpath alias");
                }
            }
            paths.add(path);
            hashes.add(sha256File(path, MAX_ARTIFACT_BYTES, "live deployment: artifact too large"));
            try (var jar = new JarFile(path.toFile(), false, JarFile.OPEN_READ, Runtime.version())) {
                var manifest = jar.getManifest();
                if (manifest != null && manifest.getMainAttributes().getValue("Class-Path") != null) {
                    throw new UnsupportedOperationException("live deployment: manifest classpath");
                }
                for (var iterator = jar.versionedStream().iterator(); iterator.hasNext();) {
                    var entryName = iterator.next().getName();
                    if (entryName.endsWith(".class") && !entryName.equals("module-info.class") && !names.add(entryName)) {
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
            if (bytes > 4096 || total > 262144 - bytes) throw new UnsupportedOperationException("live deployment: projection size");
            total += bytes;
        }
        if (projection.size() > 2048) throw new UnsupportedOperationException("live deployment: projection count");
        return projection.toArray(String[]::new);
    }

    private static String[] observeChecked(LiveStackBootstrap.LiveDeploymentIdentity identity) throws Exception {
        return observeChecked(identity, ObservationEnv.current());
    }

    static String[] observeChecked(LiveStackBootstrap.LiveDeploymentIdentity identity, ObservationEnv env) throws Exception {
        if (!PINNED_RUNTIME_VERSION.equals(env.runtimeVersion())
                || !PINNED_VM_NAME.equals(env.vmName())
                || !PINNED_VENDOR.equals(env.vendor())
                || !PINNED_OS.equals(env.osName())
                || !PINNED_ARCH.equals(env.osArch())) {
            throw new UnsupportedOperationException("live deployment: runtime mismatch");
        }
        var runtime = List.of(env.runtimeVersion(), env.vmName(), env.vendor(), env.osName(), env.osArch());
        var arguments = env.vmArguments();
        if (arguments.size() > 128) throw new UnsupportedOperationException("live deployment: too many arguments");
        checkRequiredFlags(arguments, BASE_REQUIRED_FLAGS, false);
        checkNoForbiddenVmArguments(arguments, false, "live deployment: launch participant");
        if (!identity.routeSubset().equals(List.of(2, 257))) {
            throw new UnsupportedOperationException("live deployment: requested routes");
        }
        checkAgentArgument(identity, arguments);
        var classpath = env.classpath();
        if (classpath.size() != 7) throw new UnsupportedOperationException("live deployment: classpath count");
        var paths = new ArrayList<Path>();
        var hashes = new ArrayList<String>();
        measureClasspath(classpath, paths, hashes);
        var projection = new ArrayList<String>();
        appendObservedHeader(projection, "mazewall-observed-java/1", runtime, env.javaHome(), arguments, paths, hashes);
        projection.add(Integer.toString(V1_WITNESSES.size()));
        var systemLoader = ClassLoader.getSystemClassLoader();
        var unnamedModule = systemLoader.getUnnamedModule();
        for (int i = 0; i < V1_WITNESSES.size(); i++) {
            var type = env.witnessLookup().load(V1_WITNESSES.get(i));
            var source = type.getProtectionDomain().getCodeSource();
            if (type.getClassLoader() != systemLoader || type.getModule() != unnamedModule || source == null) {
                throw new UnsupportedOperationException("live deployment: witness loader/module");
            }
            var actualPath = Path.of(source.getLocation().toURI()).toRealPath();
            if (!actualPath.equals(paths.get(V1_WITNESS_INDICES.get(i)))) {
                throw new UnsupportedOperationException("live deployment: witness source");
            }
            projection.add(Integer.toString(i));
            projection.add(type.getName());
            projection.add("system");
            projection.add("unnamed");
            projection.add(actualPath.toString());
        }
        return validateAndCopyProjection(projection);
    }
}
