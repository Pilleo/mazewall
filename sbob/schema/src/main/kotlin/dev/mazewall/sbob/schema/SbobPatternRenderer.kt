package dev.mazewall.sbob.schema

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * SBoB v0.4.0 Appendix A pattern rendering helpers for `paths` (`*` / `⋯`) and `args` (`⋯⋯`).
 */
public object SbobPatternRenderer {
    /** SBoB Appendix A Clause A.1 multi-segment path wildcard. */
    public const val PATH_WILDCARD: String = "*"

    /** SBoB Appendix A single path-segment / single-part dynamic placeholder (`U+22EF`). */
    public const val PATH_DYNAMIC_SEGMENT: String = "\u22EF"

    /** SBoB Appendix A Clause A.2 zero-or-more argument wildcard / embedded multi-segment arg (`U+22EF U+22EF`). */
    public const val ARGV_WILDCARD: String = "\u22EF\u22EF"

    /** Leading JVM binary pattern matched across JDK installation prefixes. */
    public const val JAVA_EXECUTABLE_PATTERN: String = "/*/bin/java"

    private val deniedToolBinaries = listOf(
        "/*/sh",
        "/*/bash",
        "/*/dash",
        "/*/curl",
        "/*/wget",
        "/*/javac",
        "/*/jshell",
        "/*/jcmd",
        "/*/jattach",
    )

    private val deniedCapabilities = listOf(
        "CAP_SYS_ADMIN",
        "CAP_SYS_PTRACE",
        "CAP_BPF",
        "CAP_SYS_MODULE",
        "CAP_NET_ADMIN",
        "CAP_NET_RAW",
    )

    private val baseDeniedSyscalls = listOf(
        "ptrace",
        "bpf",
        "kexec_load",
        "kexec_file_load",
        "init_module",
        "finit_module",
        "delete_module",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "acct",
        "swapon",
        "swapoff",
        "userfaultfd",
        "perf_event_open",
    )

    private val ioUringSyscalls = listOf(
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
    )

    private val readWriteFlags = listOf("O_RDONLY", "O_WRONLY", "O_RDWR")
    private val mutateWriteFlags = listOf("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC")

    /** Ensures [pathPattern] obeys SBoB v0.4.0 Clause A.1 (forbids unmatchable `⋯⋯` in `path`). */
    public fun requireValidPathPattern(pathPattern: String): String {
        require(pathPattern.isNotEmpty()) { "SBoB path pattern must not be empty" }
        require(!pathPattern.contains(ARGV_WILDCARD)) {
            "SBoB v0.4.0 path patterns must use '$PATH_WILDCARD' instead of unmatchable '$ARGV_WILDCARD': $pathPattern"
        }
        return pathPattern
    }

    /** Formats an inbound HTTP endpoint pattern (`:<port>/<normalizedPath>`) compatible with SBoB v0.4.0. */
    public fun formatHttpEndpoint(
        port: Int,
        rawPath: String,
    ): String {
        val cleaned = normalizeHttpEndpointPath(rawPath)
        return ":$port$cleaned"
    }

    /** Renders `spec.execs` entries for the selected [layout] without emitting unmatchable `⋯⋯` path patterns. */
    public fun renderExecs(
        layout: PackagingLayout,
        jarName: String,
        containerJarPath: String? = null,
        launcherMainClass: String = ARGV_WILDCARD,
        nativeBinaryPath: String? = null,
    ): List<RuntimeProfileDocument.ExecCall> =
        when (layout) {
            PackagingLayout.FAT_JAR -> renderFatJarExecs(jarName, containerJarPath)
            PackagingLayout.EXTRACTED_LAUNCHER, PackagingLayout.CLASSPATH_DIR -> renderExtractedLauncherExecs(launcherMainClass)
            PackagingLayout.NATIVE_BINARY -> renderNativeExecs(jarName, nativeBinaryPath)
        }

    /** Renders deterministic SBoB v0.4.0 `spec.subtract` rules for the workload. */
    public fun defaultSubtract(
        layout: PackagingLayout,
        ioUringAbsent: Boolean,
        forbiddenJvmArgs: List<String> = emptyList(),
    ): RuntimeProfileDocument.Subtract {
        val execs = buildDeniedExecs(includeJvmHardening = layout != PackagingLayout.NATIVE_BINARY, forbiddenJvmArgs = forbiddenJvmArgs)
        val opens = buildDeniedOpens()
        val syscalls = if (ioUringAbsent) baseDeniedSyscalls + ioUringSyscalls else baseDeniedSyscalls
        return RuntimeProfileDocument.Subtract(
            capabilities = deniedCapabilities,
            execs = execs,
            opens = opens,
            syscalls = syscalls,
        )
    }

    private fun renderFatJarExecs(
        jarName: String,
        containerJarPath: String?,
    ): List<RuntimeProfileDocument.ExecCall> {
        if (!containerJarPath.isNullOrBlank()) {
            return listOf(
                RuntimeProfileDocument.ExecCall(
                    path = JAVA_EXECUTABLE_PATTERN,
                    args = listOf(ARGV_WILDCARD, "-jar", containerJarPath, ARGV_WILDCARD),
                ),
            )
        }
        val cleanJar = jarName.substringAfterLast('/')
        return listOf(
            RuntimeProfileDocument.ExecCall(
                path = JAVA_EXECUTABLE_PATTERN,
                args = listOf(ARGV_WILDCARD, "-jar", "/$ARGV_WILDCARD/$cleanJar", ARGV_WILDCARD),
            ),
            RuntimeProfileDocument.ExecCall(
                path = JAVA_EXECUTABLE_PATTERN,
                args = listOf(ARGV_WILDCARD, "-jar", cleanJar, ARGV_WILDCARD),
            ),
        )
    }

    private fun renderExtractedLauncherExecs(launcherMainClass: String): List<RuntimeProfileDocument.ExecCall> =
        listOf(
            RuntimeProfileDocument.ExecCall(
                path = JAVA_EXECUTABLE_PATTERN,
                args = listOf(ARGV_WILDCARD, launcherMainClass, ARGV_WILDCARD),
            ),
        )

    private fun renderNativeExecs(
        artifactName: String,
        nativeBinaryPath: String?,
    ): List<RuntimeProfileDocument.ExecCall> {
        val targetPath =
            if (!nativeBinaryPath.isNullOrBlank()) {
                nativeBinaryPath
            } else {
                "/*/${artifactName.substringAfterLast('/')}"
            }
        return listOf(
            RuntimeProfileDocument.ExecCall(
                path = requireValidPathPattern(targetPath),
                args = listOf(ARGV_WILDCARD),
            ),
        )
    }

    private fun buildDeniedExecs(
        includeJvmHardening: Boolean,
        forbiddenJvmArgs: List<String>,
    ): List<RuntimeProfileDocument.ExecCall> {
        val entries = mutableListOf<RuntimeProfileDocument.ExecCall>()
        for (tool in deniedToolBinaries) {
            entries.add(RuntimeProfileDocument.ExecCall(path = tool))
            entries.add(RuntimeProfileDocument.ExecCall(path = tool, args = listOf(ARGV_WILDCARD)))
        }
        if (includeJvmHardening) {
            val dangerousArgs = listOf(
                "/tmp/$ARGV_WILDCARD",
                "/var/tmp/$ARGV_WILDCARD",
                "/dev/shm/$ARGV_WILDCARD",
                "-javaagent:/tmp/$ARGV_WILDCARD",
                "-javaagent:/dev/shm/$ARGV_WILDCARD",
                "-agentpath:/tmp/$ARGV_WILDCARD",
                "-agentpath:/dev/shm/$ARGV_WILDCARD",
                "@/tmp/$ARGV_WILDCARD",
                "@/dev/shm/$ARGV_WILDCARD",
            )
            for (arg in dangerousArgs) {
                entries.add(
                    RuntimeProfileDocument.ExecCall(
                        path = JAVA_EXECUTABLE_PATTERN,
                        args = listOf(ARGV_WILDCARD, arg, ARGV_WILDCARD),
                    ),
                )
            }
            entries.add(
                RuntimeProfileDocument.ExecCall(
                    path = JAVA_EXECUTABLE_PATTERN,
                    args = listOf(ARGV_WILDCARD, "--source", ARGV_WILDCARD),
                ),
            )
            for (arg in forbiddenJvmArgs.distinct().sorted()) {
                entries.add(
                    RuntimeProfileDocument.ExecCall(
                        path = JAVA_EXECUTABLE_PATTERN,
                        args = listOf(ARGV_WILDCARD, arg, ARGV_WILDCARD),
                    ),
                )
            }
        }
        return entries
    }

    private fun buildDeniedOpens(): List<RuntimeProfileDocument.OpenCall> =
        listOf(
            RuntimeProfileDocument.OpenCall("/etc/shadow", readWriteFlags),
            RuntimeProfileDocument.OpenCall("/etc/gshadow", readWriteFlags),
            RuntimeProfileDocument.OpenCall("/proc/kcore", readWriteFlags),
            RuntimeProfileDocument.OpenCall("/var/run/docker.sock", readWriteFlags),
            RuntimeProfileDocument.OpenCall("/app/*", mutateWriteFlags),
            RuntimeProfileDocument.OpenCall("/workspace/*", mutateWriteFlags),
            RuntimeProfileDocument.OpenCall("/usr/*", mutateWriteFlags),
            RuntimeProfileDocument.OpenCall("/lib/*", mutateWriteFlags),
            RuntimeProfileDocument.OpenCall("/etc/*", mutateWriteFlags),
        )

    private fun normalizeHttpEndpointPath(rawPath: String): String {
        val withLeadingSlash = if (rawPath.startsWith('/')) rawPath else "/$rawPath"
        val segments = withLeadingSlash.split('/')
        val mapped =
            segments.map { segment ->
                when {
                    segment == "**" -> PATH_WILDCARD
                    segment.contains('{') && segment.contains('}') -> PATH_DYNAMIC_SEGMENT
                    segment.contains('*') -> PATH_DYNAMIC_SEGMENT
                    else -> segment
                }
            }
        return mapped.joinToString("/")
    }
}
