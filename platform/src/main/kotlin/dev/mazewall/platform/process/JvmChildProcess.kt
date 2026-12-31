package dev.mazewall.platform.process

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Which `-javaagent:` flags from this JVM to copy onto a child. */
@MazewallInternal
public sealed interface JavaAgentSelection {
    @MazewallInternal
    public data object None : JavaAgentSelection

    @MazewallInternal
    public data object All : JavaAgentSelection

    @MazewallInternal
    public data object JacocoOnly : JavaAgentSelection
}

/**
 * Arguments for spawning a sibling HotSpot JVM (daemon or portal worker).
 */
@MazewallInternal
public data class JvmChildSpec(
    val mainClass: String,
    val mainArgs: List<String> = emptyList(),
    val maxHeap: String = "64m",
    val extraJvmArgs: List<String> = emptyList(),
    val javaAgents: JavaAgentSelection = JavaAgentSelection.All,
    val enableNativeAccess: Boolean = true,
    val disableJvmci: Boolean = true,
    /**
     * Child `-cp`. `null` copies this JVM's `java.class.path` (daemons).
     * Portal workers must pass a curated classpath so guest classes are not
     * taken from the broker runtime.
     */
    val classpath: String? = null,
    /**
     * Optional JPMS `--module-path` entries for launching modular children via
     * `-m <mainModule>/<mainClass>`. When non-empty, [classpath] must be `null`.
     */
    val modulePath: List<Path> = emptyList(),
    /**
     * Optional explicit module names passed to `--enable-native-access=<names>`.
     * Replaces `ALL-UNNAMED` and emits `--illegal-native-access=deny`.
     */
    val nativeAccessModules: List<String> = emptyList(),
    /** Optional JPMS module name used with [modulePath] to emit `-m <mainModule>/<mainClass>`. */
    val mainModule: String? = null,
    /** Optional broker-owned JPMS module names passed to `--add-modules=<names>`. */
    val addModules: List<String> = emptyList(),
)

@MazewallInternal
public data class ChildStdoutPump(
    val ready: CountDownLatch,
    val thread: Thread,
@MazewallInternal
    public val readinessObserved: java.util.concurrent.atomic.AtomicBoolean = java.util.concurrent.atomic
        .AtomicBoolean(true),
)

/**
 * Shared `java` command-line construction for mazewall child JVMs.
 */
@MazewallInternal
public object JvmChildProcess {
    /** Baseline JVM hardening flags for Mazewall sidecar daemons and helper JVMs. */
    public val HARDENED_DAEMON_JVM_ARGS: List<String> =
        listOf(
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-XX:-UsePerfData",
        )

    public fun commandLine(spec: JvmChildSpec): List<String> {
        require(spec.modulePath.isEmpty() || spec.classpath == null) {
            "JvmChildSpec cannot specify both modulePath and classpath"
        }
        require(spec.mainModule == null || spec.modulePath.isNotEmpty()) {
            "JvmChildSpec.mainModule requires a non-empty modulePath"
        }
        require(spec.enableNativeAccess || spec.nativeAccessModules.isEmpty()) {
            "JvmChildSpec.nativeAccessModules requires enableNativeAccess = true"
        }
        require(spec.nativeAccessModules.all { it.isNotBlank() && ',' !in it }) {
            "JvmChildSpec.nativeAccessModules entries must be non-blank module names without commas"
        }
        require(spec.addModules.all { it.isNotBlank() && ',' !in it && !it.startsWith("-") }) {
            "JvmChildSpec.addModules entries must be non-blank module names without commas"
        }
        val javaBin = System.getProperty("java.home") + "/bin/java"
        val args = mutableListOf<String>()
        args.add(javaBin)
        appendNativeAccessFlags(args, spec)
        if (spec.addModules.isNotEmpty()) {
            args.add("--add-modules=" + spec.addModules.joinToString(","))
        }
        args.add("-Xmx" + spec.maxHeap.removePrefix("-Xmx"))
        if (spec.disableJvmci) {
            // UnlockExperimentalVMOptions must precede the flags it unlocks. On
            // GraalVM-flavored JDKs these are product options and the unlock is a
            // no-op; on standard OpenJDK builds (Temurin CI image) mentioning
            // EnableJVMCI without prior unlock aborts JVM startup entirely.
            args.add("-XX:+UnlockExperimentalVMOptions")
            args.add("-XX:-EnableJVMCI")
            args.add("-XX:-UseJVMCICompiler")
        }
        args.addAll(selectedJavaAgents(spec.javaAgents))
        args.addAll(spec.extraJvmArgs)
        appendEntryPoint(args, spec)
        args.addAll(spec.mainArgs)
        return args
    }

    private fun appendNativeAccessFlags(
        args: MutableList<String>,
        spec: JvmChildSpec,
    ) {
        if (!spec.enableNativeAccess) return
        when {
            spec.nativeAccessModules.isNotEmpty() -> {
                args.add("--enable-native-access=" + spec.nativeAccessModules.joinToString(","))
                args.add("--illegal-native-access=deny")
                if (spec.mainModule == "dev.mazewall.enforcer") {
                    args.add("--sun-misc-unsafe-memory-access=deny")
                }
            }
            spec.modulePath.isEmpty() -> args.add("--enable-native-access=ALL-UNNAMED")
            else -> args.add("--illegal-native-access=deny")
        }
    }

    private fun appendEntryPoint(
        args: MutableList<String>,
        spec: JvmChildSpec,
    ) {
        if (spec.modulePath.isNotEmpty()) {
            val mp = spec.modulePath.joinToString(File.pathSeparator) { it.toString() }
            if (spec.mainModule == "dev.mazewall.enforcer") {
                args.add("--module-path=$mp")
            } else {
                args.add("--module-path")
                args.add(mp)
            }
            args.add("-m")
            args.add(resolveModuleEntry(spec))
        } else {
            val classpath = spec.classpath ?: System.getProperty("java.class.path")
            args.add("-cp")
            args.add(classpath)
            args.add(spec.mainClass)
        }
    }

    private fun resolveModuleEntry(spec: JvmChildSpec): String =
        when {
            spec.mainModule != null -> {
                require(spec.mainModule.isNotBlank() && '/' !in spec.mainModule) {
                    "invalid JvmChildSpec.mainModule: ${spec.mainModule}"
                }
                "${spec.mainModule}/${spec.mainClass}"
            }
            '/' in spec.mainClass -> spec.mainClass
            else -> throw IllegalArgumentException("JvmChildSpec.modulePath requires mainModule or 'module/mainClass'")
        }

    public fun start(
        launcher: ProcessLauncher,
        spec: JvmChildSpec,
        redirectErrorStream: Boolean = true,
    ): Process = launcher.startProcess(commandLine(spec), redirectErrorStream)

    /** Explicit trusted operator preparation; no environment selection or copying is owned here. */
    public fun start(
        launcher: ProcessLauncher,
        spec: JvmChildSpec,
        redirectErrorStream: Boolean = true,
        preparation: JvmLaunchPreparation,
    ): Process = launcher.startProcess(commandLine(spec), redirectErrorStream, preparation)

    public fun startStdoutPump(
        process: Process,
        readySentinel: String?,
        onLine: (String) -> Unit,
        threadName: String,
        onStreamClosed: () -> Unit = {},
    ): ChildStdoutPump = startStdoutPump(process, readySentinel, onLine, threadName, onStreamClosed, BufferedReader::readLine)

@MazewallInternal
    public fun startBoundedStdoutPump(
    process: Process,
    readySentinel: String,
    maxLineChars: Int,
    onLine: (String) -> Unit,
    onOversizedLine: () -> Unit,
    threadName: String,
    onStreamClosed: () -> Unit,
): ChildStdoutPump {
        require(maxLineChars > 0)
        val boundedReader = BoundedOutputReader(maxLineChars, onOversizedLine)
        return startStdoutPump(process, readySentinel, onLine, threadName, onStreamClosed, boundedReader::readLine)
    }

    private fun startStdoutPump(
        process: Process,
        readySentinel: String?,
        onLine: (String) -> Unit,
        threadName: String,
        onStreamClosed: () -> Unit,
        readLine: (BufferedReader) -> String?,
    ): ChildStdoutPump {
        val ready = CountDownLatch(1)
        val observed = java.util.concurrent.atomic
            .AtomicBoolean(false)
        val thread =
            Thread {
                try {
                    process.inputStream.bufferedReader().use { reader ->
                        while (true) {
                            val line = readLine(reader) ?: break
                            if (readySentinel != null && line == readySentinel) {
                                observed.set(true)
                                ready.countDown()
                            }
                            onLine(line)
                        }
                    }
                } catch (_: IOException) {
                    // Child closed stdout.
                } finally {
                    ready.countDown()
                    onStreamClosed()
                }
            }.apply {
                isDaemon = true
                name = threadName
            }
        thread.start()
        return ChildStdoutPump(ready, thread, observed)
    }

    private class BoundedOutputReader(
        private val maxLineChars: Int,
        private val onOversizedLine: () -> Unit,
    ) {
        private var skipLineFeed = false

        fun readLine(reader: BufferedReader): String? {
            val line = StringBuilder()
            var oversized = false
            while (true) {
                val next = readCharSkippingPendingLf(reader)
                when (next) {
                    -1 -> return line.takeIf { !oversized && it.isNotEmpty() }?.toString()
                    '\r'.code, '\n'.code -> {
                        skipLineFeed = next == '\r'.code
                        if (!oversized) return line.toString()
                        line.setLength(0)
                        oversized = false
                    }
                    else -> if (!oversized && !appendWithinBound(line, next.toChar())) {
                        oversized = true
                        onOversizedLine()
                    }
                }
            }
        }

        private fun readCharSkippingPendingLf(reader: BufferedReader): Int {
            val ch = reader.read()
            if (skipLineFeed) {
                skipLineFeed = false
                if (ch == '\n'.code) return reader.read()
            }
            return ch
        }

        private fun appendWithinBound(
            line: StringBuilder,
            ch: Char,
        ): Boolean {
            if (line.length >= maxLineChars) return false
            line.append(ch)
            return true
        }
    }

    public fun awaitReady(
        pump: ChildStdoutPump,
        timeoutSeconds: Long,
    ): Boolean = pump.ready.await(timeoutSeconds, TimeUnit.SECONDS) && pump.readinessObserved.get()

    public fun stripInheritedJvmOptions(env: MutableMap<String, String>) {
        INHERITED_JVM_OPTION_KEYS.forEach { env.remove(it) }
    }

@MazewallInternal
    public fun selectedJavaAgents(selection: JavaAgentSelection): List<String> {
        val jvmArgs =
            java.lang.management.ManagementFactory
                .getRuntimeMXBean()
                .inputArguments
        val agents = jvmArgs.filter { it.startsWith("-javaagent:") }
        return when (selection) {
            is JavaAgentSelection.None -> emptyList()
            is JavaAgentSelection.All -> agents
            is JavaAgentSelection.JacocoOnly -> agents.filter { it.contains("jacoco") }
        }
    }

    private val INHERITED_JVM_OPTION_KEYS =
        listOf("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")
}
