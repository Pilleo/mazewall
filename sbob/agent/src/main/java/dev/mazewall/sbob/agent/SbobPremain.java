package dev.mazewall.sbob.agent;

import java.io.IOException;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.management.ManagementFactory;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.jar.JarFile;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Pure-JDK `-javaagent` entry shim loaded on the application classloader.
 *
 * <p>Verifies HotSpot Leyden AOT Cache / AppCDS exclusions before appending the agent JAR to the
 * bootstrap classloader search path, then loads and invokes {@link SbobAgent#premain} strictly
 * from the bootstrap classloader ({@code loader == null}) so all agent and runtime enforcement
 * types share a single defining classloader.
 */
public final class SbobPremain {
    private static final int EXIT_FORBIDDEN_JVM_CACHE_FLAG = 22;

    private SbobPremain() {}

    /** Standard HotSpot `-javaagent` bootstrap entry point. */
    public static void premain(
            final String agentArgs,
            final Instrumentation instrumentation) {
        bootstrap(
                ManagementFactory.getRuntimeMXBean().getInputArguments(),
                agentArgs,
                instrumentation,
                null);
    }

    static void bootstrap(
            final List<String> vmArgs,
            final String agentArgs,
            final Instrumentation instrumentation,
            final ClassLoader agentLoader) {
        String forbiddenFlag = firstForbiddenCacheFlag(vmArgs);
        if (forbiddenFlag != null) {
            String message =
                    "[ERR_FORBIDDEN_JVM_CACHE_FLAG ("
                            + EXIT_FORBIDDEN_JVM_CACHE_FLAG
                            + ")] Forbidden HotSpot Leyden AOT Cache or AppCDS flag detected prior to bootstrap injection: '"
                            + forbiddenFlag
                            + "'";
            System.err.println(message);
            if (shouldHaltOnFailure(agentArgs)) {
                Runtime.getRuntime().halt(EXIT_FORBIDDEN_JVM_CACHE_FLAG);
                return;
            }
            throw new IllegalStateException(message);
        }

        if (!appendRequiredBootstrapJars(vmArgs, instrumentation, agentLoader == null, agentArgs)) {
            return;
        }

        try {
            Class<?> bootstrapAgentClass = Class.forName("dev.mazewall.sbob.agent.SbobAgent", true, agentLoader);
            MethodHandles.publicLookup()
                    .findStatic(
                            bootstrapAgentClass,
                            "premain",
                            MethodType.methodType(void.class, String.class, Instrumentation.class))
                    .invokeExact(agentArgs, instrumentation);
        } catch (Throwable err) {
            if (err instanceof Error error) {
                throw error;
            }
            if (err instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new IllegalStateException("Failed to bootstrap dev.mazewall.sbob.agent.SbobAgent", err);
        }
    }

    static String firstForbiddenCacheFlag(final List<String> vmArgs) {
        for (String raw : vmArgs) {
            String normalized = raw.trim();
            String lower = normalized.toLowerCase(Locale.ROOT);
            if ("-xx:aotmode=off".equals(lower) || "-xshare:off".equals(lower)) {
                continue;
            }
            if (normalized.startsWith("-XX:AOTCache")
                    || normalized.startsWith("-XX:AOTConfiguration")
                    || normalized.startsWith("-XX:AOTMode=")
                    || normalized.startsWith("-XX:SharedArchiveFile")
                    || normalized.startsWith("-XX:ArchiveClassesAtExit")
                    || "-xshare:on".equals(lower)
                    || "-xshare:dump".equals(lower)) {
                return raw;
            }
        }
        return null;
    }

    static boolean shouldHaltOnFailure(final String agentArgs) {
        boolean halt = true;
        if (agentArgs != null && !agentArgs.isBlank()) {
            for (String token : agentArgs.split(",")) {
                String trimmed = token.trim();
                int eq = trimmed.indexOf('=');
                if (eq > 0 && "haltOnFailure".equals(trimmed.substring(0, eq).trim())) {
                    String value = trimmed.substring(eq + 1).trim();
                    if ("false".equalsIgnoreCase(value)) {
                        halt = false;
                    } else if ("true".equalsIgnoreCase(value)) {
                        halt = true;
                    }
                }
            }
        }
        return halt;
    }

    private static final int EXIT_INTEGRITY_VERIFICATION_FAILED = 21;
    private static final List<String> REQUIRED_BOOTSTRAP_RESOURCES =
            List.of(
                    "dev/mazewall/sbob/agent/SbobAgent.class",
                    "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard.class",
                    "dev/mazewall/sbob/schema/Sha256.class",
                    "kotlin/Unit.class",
                    "dev/mazewall/enforcer/api/PolicyDefinition.class",
                    "dev/mazewall/platform/syscall/Syscall.class");

    private static final String PREMAIN_CLASS_NAME = "dev.mazewall.sbob.agent.SbobPremain";
    private static final String JAVAAGENT_PREFIX = "-javaagent:";
    private static final String KOTLINX_SERIALIZER_RESOURCE = "kotlinx/serialization/KSerializer.class";

    static boolean appendRequiredBootstrapJars(
            final Instrumentation instrumentation,
            final boolean strictBootstrap,
            final String agentArgs) {
        return appendRequiredBootstrapJars(List.of(), instrumentation, strictBootstrap, agentArgs);
    }

    static boolean appendRequiredBootstrapJars(
            final List<String> vmArgs,
            final Instrumentation instrumentation,
            final boolean strictBootstrap,
            final String agentArgs) {
        ClassLoader loader = SbobPremain.class.getClassLoader();
        if (loader == null) {
            loader = ClassLoader.getSystemClassLoader();
        }
        return appendRequiredBootstrapJars(vmArgs, instrumentation, loader, strictBootstrap, agentArgs);
    }

    static boolean appendRequiredBootstrapJars(
            final Instrumentation instrumentation,
            final ClassLoader loader,
            final boolean strictBootstrap,
            final String agentArgs) {
        return appendRequiredBootstrapJars(List.of(), instrumentation, loader, strictBootstrap, agentArgs);
    }

    static boolean appendRequiredBootstrapJars(
            final List<String> vmArgs,
            final Instrumentation instrumentation,
            final ClassLoader loader,
            final boolean strictBootstrap,
            final String agentArgs) {
        Path bundleJar = resolveJavaAgentBundleJar(vmArgs, agentArgs);
        if (bundleJar != null) {
            try {
                instrumentation.appendToBootstrapClassLoaderSearch(new JarFile(bundleJar.toFile()));
                return true;
            } catch (IOException ex) {
                if (strictBootstrap) {
                    return failBootstrap(
                            "Failed to append agent bootstrap JAR: " + bundleJar,
                            agentArgs,
                            ex);
                }
                return true;
            }
        }
        java.util.Set<Path> seenJars = new java.util.LinkedHashSet<>();
        for (String resource : REQUIRED_BOOTSTRAP_RESOURCES) {
            Path jarPath = resolveJarPathForResource(loader, resource);
            if (jarPath == null) {
                if (strictBootstrap) {
                    return failBootstrap(
                            "Unable to locate bootstrap JAR for required agent resource '" + resource + "'",
                            agentArgs,
                            null);
                }
                continue;
            }
            if (seenJars.add(jarPath)) {
                try {
                    instrumentation.appendToBootstrapClassLoaderSearch(new JarFile(jarPath.toFile()));
                } catch (IOException ex) {
                    if (strictBootstrap) {
                        return failBootstrap(
                                "Failed to append agent bootstrap JAR: " + jarPath,
                                agentArgs,
                                ex);
                    }
                }
            }
        }
        return true;
    }

    static Path resolveJavaAgentBundleJar(
            final List<String> vmArgs,
            final String agentArgs) {
        for (String arg : vmArgs) {
            if (arg == null || !arg.startsWith(JAVAAGENT_PREFIX)) {
                continue;
            }
            Path candidate = extractJavaAgentPath(arg.substring(JAVAAGENT_PREFIX.length()), agentArgs);
            if (candidate != null && isSelfContainedAgentBundle(candidate)) {
                try {
                    return candidate.toRealPath();
                } catch (IOException ex) {
                    return candidate.toAbsolutePath().normalize();
                }
            }
        }
        return null;
    }

    private static Path extractJavaAgentPath(
            final String spec,
            final String agentArgs) {
        String rawPath = spec;
        if (agentArgs != null && spec.endsWith("=" + agentArgs)) {
            rawPath = spec.substring(0, spec.length() - agentArgs.length() - 1);
        } else {
            int eq = spec.indexOf('=');
            if (eq > 0 && !isRegularFileQuiet(spec)) {
                rawPath = spec.substring(0, eq);
            }
        }
        if (rawPath.isBlank()) {
            return null;
        }
        try {
            Path path = Path.of(rawPath);
            return Files.isRegularFile(path) ? path : null;
        } catch (java.nio.file.InvalidPathException ex) {
            return null;
        }
    }

    private static boolean isRegularFileQuiet(final String rawPath) {
        try {
            return Files.isRegularFile(Path.of(rawPath));
        } catch (java.nio.file.InvalidPathException ex) {
            return false;
        }
    }

    private static boolean isSelfContainedAgentBundle(final Path candidate) {
        try (JarFile jf = new JarFile(candidate.toFile())) {
            java.util.jar.Manifest manifest = jf.getManifest();
            if (manifest == null
                    || !PREMAIN_CLASS_NAME.equals(manifest.getMainAttributes().getValue("Premain-Class"))) {
                return false;
            }
            if (jf.getEntry(KOTLINX_SERIALIZER_RESOURCE) == null) {
                return false;
            }
            for (String resource : REQUIRED_BOOTSTRAP_RESOURCES) {
                if (jf.getEntry(resource) == null) {
                    return false;
                }
            }
            return true;
        } catch (IOException ex) {
            return false;
        }
    }

    static Path resolveJarPathForResource(
            final ClassLoader loader,
            final String resourcePath) {
        URL url = loader != null ? loader.getResource(resourcePath) : ClassLoader.getSystemResource(resourcePath);
        if (url == null) {
            return null;
        }
        URL jarUrl = extractJarUrl(url);
        if (jarUrl == null) {
            return null;
        }
        Path candidate;
        try {
            candidate = Path.of(jarUrl.toURI());
        } catch (URISyntaxException | IllegalArgumentException ex) {
            return null;
        }
        if (!Files.isRegularFile(candidate) || !candidate.getFileName().toString().endsWith(".jar")) {
            return null;
        }
        try {
            return candidate.toRealPath();
        } catch (IOException ex) {
            return candidate.toAbsolutePath().normalize();
        }
    }

    static URL extractJarUrl(final URL url) {
        String protocol = url.getProtocol();
        if ("file".equals(protocol)) {
            return url;
        }
        if ("jar".equals(protocol)) {
            String inner = url.getFile();
            int sep = inner.indexOf("!/");
            if (sep >= 0) {
                inner = inner.substring(0, sep);
            }
            if (!inner.startsWith("file:")) {
                return null;
            }
            try {
                return java.net.URI.create(inner).toURL();
            } catch (IOException | IllegalArgumentException ex) {
                return null;
            }
        }
        return null;
    }

    private static boolean failBootstrap(
            final String detail,
            final String agentArgs,
            final Throwable cause) {
        String message = "[ERR_SBOB_INTEGRITY_VERIFICATION_FAILED (" + EXIT_INTEGRITY_VERIFICATION_FAILED + ")] " + detail;
        System.err.println(message);
        if (shouldHaltOnFailure(agentArgs)) {
            Runtime.getRuntime().halt(EXIT_INTEGRITY_VERIFICATION_FAILED);
            return false;
        }
        throw new IllegalStateException(message, cause);
    }
}
