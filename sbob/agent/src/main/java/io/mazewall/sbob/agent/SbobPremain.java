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
import java.security.CodeSource;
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

        appendSelfJarToBootstrap(instrumentation);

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

    private static void appendSelfJarToBootstrap(final Instrumentation instrumentation) {
        CodeSource codeSource = SbobPremain.class.getProtectionDomain().getCodeSource();
        if (codeSource == null) {
            return;
        }
        URL location = codeSource.getLocation();
        if (location == null || !"file".equals(location.getProtocol())) {
            return;
        }
        Path jarPath;
        try {
            jarPath = Path.of(location.toURI());
        } catch (URISyntaxException ex) {
            return;
        }
        if (!Files.isRegularFile(jarPath) || !jarPath.getFileName().toString().endsWith(".jar")) {
            return;
        }
        try {
            instrumentation.appendToBootstrapClassLoaderSearch(new JarFile(jarPath.toFile()));
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to append agent JAR to bootstrap classloader search: " + jarPath, ex);
        }
    }
}
