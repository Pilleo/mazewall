package io.mazewall.portal.spi

import io.mazewall.platform.lifecycle.MazewallInternal

/**
 * Shared fail-closed JVM argument and environment injection guards used by both
 * `PortalPreExecLauncher` (broker direct spawn) and `PortalSealedSpawnerMain` (FD-3 helper).
 */
@MazewallInternal
public object PortalWorkerLaunchSecurity {
    public const val USE_PERF_DATA_FLAG: String = "-XX:+UsePerfData"
    public const val USE_CONTAINER_SUPPORT_FLAG: String = "-XX:+UseContainerSupport"
    public const val JAVA_IO_TMPDIR_PREFIX: String = "-Djava.io.tmpdir="
    public const val IDLE_TIMEOUT_PROPERTY_PREFIX: String = "-Dio.mazewall.portal.worker.idleTimeoutMs="

    public val ENV_JVM_INJECTION_VARS: List<String> =
        listOf(
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "LD_PRELOAD",
            "LD_AUDIT",
            "LD_LIBRARY_PATH",
            "LD_DEBUG",
            "LD_PROFILE",
            "GLIBC_TUNABLES",
        )

    private val FORBIDDEN_CLASSPATH_SWITCHES: Set<String> =
        setOf("-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path", "-m", "--module", "-jar")

    public val FORBIDDEN_JVM_ARG_PREFIXES: List<String> =
        listOf(
            USE_PERF_DATA_FLAG,
            USE_CONTAINER_SUPPORT_FLAG,
            "-javaagent:",
            "-agentlib:",
            "-agentpath:",
            "-Xbootclasspath",
            "-Xlog:",
            "-XX:OnError=",
            "-XX:OnOutOfMemoryError=",
            "-XX:+UnlockDiagnosticVMOptions",
            "-XX:+UnlockExperimentalVMOptions",
            "-XX:HeapDumpPath=",
            "-XX:ErrorFile=",
            "-XX:LogFile=",
            "-XX:CompileCommandFile=",
            "-XX:FlightRecorderOptions=",
            "-XX:StartFlightRecording=",
            "--patch-module",
            "--enable-native-access",
            "--illegal-native-access",
            "--add-opens",
            "--add-exports",
            "--add-reads",
            "--add-modules",
            "-XX:+EnableJVMCI",
            "-XX:+UseJVMCICompiler",
            "--class-path=",
            "@",
            "-Xrun",
            "-XX:Flags=",
            "-XX:FlagsFile=",
            "-Djava.system.class.loader=",
            "-Djava.library.path=",
            "-Dsun.boot.library.path=",
            "-Djava.class.path=",
            "-Dcom.sun.management.jmxremote",
            JAVA_IO_TMPDIR_PREFIX,
            "-p=",
            "--module-path=",
            "--upgrade-module-path=",
            "--module=",
            "-XX:SharedArchiveFile=",
            "-XX:SharedArchiveConfigFile=",
            "-XX:ArchiveClassesAtExit=",
            "-XX:+UseAppCDS",
            "-XX:AOTCache=",
            "-XX:AOTCacheOutput=",
            "-XX:AOTConfiguration=",
            "-XX:AOTMode=",
            "-Xshare:dump",
            "-XX:SharedClassListFile=",
            "-XX:ExtraSharedClassListFile=",
            "-XX:+AutoCreateSharedArchive",
            "-XX:+HeapDumpOnOutOfMemoryError",
            "-XX:DumpLoadedClassList=",
            "-XX:ReplayDataFile=",
            "-XX:MaxHeapSize=",
            "-Xmx",
            "-Xms",
            "-XX:+EnableDynamicAgentLoading",
            "-XX:-DisableAttachMechanism",
            "-XX:+StartAttachListener",
        )

    public fun validateWorkerJvmArgs(
        args: List<String>,
        context: String = "portal worker",
    ) {
        for (arg in args) {
            val forbidden =
                !arg.startsWith("-") ||
                    arg in FORBIDDEN_CLASSPATH_SWITCHES ||
                    FORBIDDEN_JVM_ARG_PREFIXES.any(arg::startsWith) ||
                    (arg.startsWith("-Dio.mazewall.") && !arg.startsWith(IDLE_TIMEOUT_PROPERTY_PREFIX))
            require(!forbidden) { "Forbidden JVM argument in $context: $arg" }
        }
    }

    public fun rejectInjectionEnvVars(
        env: Map<String, String>,
        context: String = "portal worker",
    ) {
        val offending = env.keys.filter { it in ENV_JVM_INJECTION_VARS }
        require(offending.isEmpty()) {
            "Forbidden JVM/loader injection environment variable(s) in $context: ${offending.sorted()}"
        }
    }

    public fun stripInjectionEnvVars(env: Map<String, String>): Map<String, String> =
        if (env.keys.none { it in ENV_JVM_INJECTION_VARS }) {
            env
        } else {
            env.filterKeys { it !in ENV_JVM_INJECTION_VARS }
        }
}
