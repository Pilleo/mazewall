package io.mazewall.sbob.agent;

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

        if (!appendRequiredBootstrapJars(instrumentation, agentLoader == null, agentArgs)) {
            return;
        }

        try {
            Class<?> bootstrapAgentClass = Class.forName("io.mazewall.sbob.agent.SbobAgent", true, agentLoader);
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
            throw new IllegalStateException("Failed to bootstrap io.mazewall.sbob.agent.SbobAgent", err);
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
                    "io/mazewall/sbob/agent/SbobAgent.class",
                    "io/mazewall/sbob/runtime/NativeLibraryLoadGuard.class",
                    "io/mazewall/sbob/schema/Sha256.class",
                    "kotlin/Unit.class",
                    "io/mazewall/enforcer/api/PolicyDefinition.class",
                    "io/mazewall/platform/syscall/Syscall.class");

    static boolean appendRequiredBootstrapJars(
            final Instrumentation instrumentation,
            final boolean strictBootstrap,
            final String agentArgs) {
        ClassLoader loader = SbobPremain.class.getClassLoader();
        if (loader == null) {
            loader = ClassLoader.getSystemClassLoader();
        }
        return appendRequiredBootstrapJars(instrumentation, loader, strictBootstrap, agentArgs);
    }

    static boolean appendRequiredBootstrapJars(
            final Instrumentation instrumentation,
            final ClassLoader loader,
            final boolean strictBootstrap,
            final String agentArgs) {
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
