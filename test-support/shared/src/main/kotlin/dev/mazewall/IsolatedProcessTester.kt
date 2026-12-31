package dev.mazewall.enforcer.api

import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.lifecycle.TestProcessLauncher
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.time.Duration
import java.util.concurrent.TimeUnit

/**
 * Standardized utility for running integration tests in an isolated JVM process.
 * This is required for tests that install irreversible seccomp or Landlock filters,
 * preventing them from "poisoning" the shared Gradle test worker thread/process.
 *
 * Do not use [dev.mazewall.platform.process.JvmChildProcess] here. Daemon children use a different
 * argv. Isolated children also drop inherited JAVA_TOOL_OPTIONS so GraalVM JVMCI
 * is not enabled (C1 mmap PROT_EXEC EPERM / exit 1).
 *
 * The external waiter owns the child and every observed descendant until bounded
 * cleanup completes, including successful exits. This cooperative test fixture
 * does not contain processes that escape ancestry before they can be observed.
 */
object IsolatedProcessTester {
    private const val DEFAULT_TIMEOUT_SECONDS = 120L
    private const val REAP_TIMEOUT_SECONDS = 2L

    /** Injectable process-tree boundary used by lifecycle contract tests. */
    interface ProcessLifecycleOperations {
        @Throws(InterruptedException::class)
        fun waitFor(
            process: Process,
            timeout: Duration,
        ): Boolean

        fun descendants(process: Process): List<ProcessHandle>

        fun destroy(process: Process)

        fun destroy(handle: ProcessHandle)

        fun destroyForcibly(process: Process)

        fun destroyForcibly(handle: ProcessHandle)

        fun awaitExit(
            process: Process,
            descendants: List<ProcessHandle>,
        ): Boolean
    }

    private class JdkProcessLifecycle(
        private val onDescendantsObserved: (List<ProcessHandle>) -> Unit,
    ) : ProcessLifecycleOperations {
        private val observedDescendants = linkedMapOf<Long, ProcessHandle>()

        override fun waitFor(
            process: Process,
            timeout: Duration,
        ): Boolean {
            val deadline = System.nanoTime() + timeout.toNanos()
            do {
                val _ = descendants(process)
                val remaining = deadline - System.nanoTime()
                if (remaining <= 0) return !process.isAlive
                if (process.waitFor(minOf(remaining, TimeUnit.MILLISECONDS.toNanos(10)), TimeUnit.NANOSECONDS)) {
                    val _ = descendants(process)
                    return true
                }
            } while (true)
        }

        override fun descendants(process: Process): List<ProcessHandle> {
            process.descendants().use { handles -> handles.forEach { observedDescendants[it.pid()] = it } }
            // Retain authority to discover grandchildren even after their parent
            // has outlived and been reparented away from the isolated JVM.
            observedDescendants.values.toList().forEach { child ->
                child.descendants().use { handles -> handles.forEach { observedDescendants[it.pid()] = it } }
            }
            return observedDescendants.values
                .toList()
                .asReversed()
                .also(onDescendantsObserved)
        }

        override fun destroy(process: Process) {
            // Process.destroy closes output pipes before their owners can drain buffered evidence.
            process.toHandle().destroy()
        }

        override fun destroy(handle: ProcessHandle) {
            handle.destroy()
        }

        override fun destroyForcibly(process: Process) {
            process.toHandle().destroyForcibly()
        }

        override fun destroyForcibly(handle: ProcessHandle) {
            handle.destroyForcibly()
        }

        override fun awaitExit(
            process: Process,
            descendants: List<ProcessHandle>,
        ): Boolean {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(REAP_TIMEOUT_SECONDS)
            var interrupted = Thread.interrupted()
            try {
                while (process.isAlive || descendants.any(ProcessHandle::isAlive)) {
                    val remaining = deadline - System.nanoTime()
                    if (remaining <= 0) return false
                    try {
                        TimeUnit.NANOSECONDS.sleep(minOf(remaining, TimeUnit.MILLISECONDS.toNanos(10)))
                    } catch (_: InterruptedException) {
                        interrupted = true
                    }
                }
                return true
            } finally {
                if (interrupted) Thread.currentThread().interrupt()
            }
        }
    }

    /**
     * Spawns a new JVM process to run the specified [testClassName]'s [main] method with [args].
     * Asserts that the process exits with code 0.
     * [onDescendantsObserved] is a synchronous, nonblocking observation seam for
     * lifecycle fixture barriers; it must not transfer or dispose process ownership.
     */
    fun runIsolatedTest(
        testClassName: String,
        vararg args: String,
        onDescendantsObserved: (List<ProcessHandle>) -> Unit = {},
    ) = runIsolatedTestWithJvmArgs(testClassName, emptyList(), *args, onDescendantsObserved = onDescendantsObserved)

    fun runIsolatedTestWithJvmArgs(
        testClassName: String,
        extraJvmArgs: List<String>,
        vararg args: String,
        onDescendantsObserved: (List<ProcessHandle>) -> Unit = {},
    ) {
        // Validate configuration before acquiring a child-process resource. A bad
        // test setting must never launch an unowned process.
        val timeout = configuredTimeout()
        val javaHome = System.getProperty("java.home")
        val javaBin = javaHome + File.separator + "bin" + File.separator + "java"
        val classpath = System.getProperty("java.class.path")

        val command = mutableListOf(
            javaBin,
            "-Xmx128m",
            "-XX:+UnlockExperimentalVMOptions",
            "-XX:-EnableJVMCI",
            "-XX:-UseJVMCICompiler",
            // Seccomp process-wide tests must exercise execve in the JVM process itself.
            // JDK 25's posix_spawn helper performs an earlier exec that the NO_EXEC filter
            // correctly denies, hiding the behavior under test.
            "-Djdk.lang.Process.launchMechanism=FORK",
        )
        command.addAll(extraJvmArgs)
        command.addAll(
            listOf(
                "-cp",
                classpath,
                "--enable-native-access=ALL-UNNAMED",
                testClassName,
            ),
        )
        command.addAll(args)

        val builder = ProcessBuilder(command)
        // Parent Gradle/Graal workers inject EnableJVMCIProduct via these.
        // Isolated children inherit them and then crash in C1 mmap(PROT_EXEC).
        dev.mazewall.platform.process.JvmChildProcess
            .stripInheritedJvmOptions(builder.environment())
        val process = TestProcessLauncher.startInherited(builder)
        verifyLifecycleForTesting(process, timeout, command, JdkProcessLifecycle(onDescendantsObserved))
    }

    /**
     * Owns [process] through post-start verification and unconditional cleanup.
     * Original failures retain identity; cleanup failures are suppressed and
     * interruption is restored only after all bounded cleanup attempts finish.
     */
    fun verifyLifecycleForTesting(
        process: Process,
        timeout: Duration,
        command: List<String>,
        lifecycle: ProcessLifecycleOperations,
    ) = withLifecycle(process, timeout, lifecycle, {}) { completed ->
        check(completed) {
            "Isolated test process exceeded ${timeout.seconds}s and was terminated.\n" +
                "Command: ${command.joinToString(" ")}"
        }
        val exitCode = process.exitValue()
        check(exitCode == 0) {
            "Isolated test process failed with exit code $exitCode.\nCommand: ${command.joinToString(" ")}"
        }
    }

    /** Finished-JAR reviewers need actual nonzero outcomes and evidence before timeout cleanup. */
    fun awaitOwnedProcess(
        process: Process,
        timeout: Duration,
        beforeWait: () -> Unit,
        waitCompleted: (Boolean) -> Unit,
    ) = withLifecycle(process, timeout, JdkProcessLifecycle {}, beforeWait, waitCompleted)

    private fun withLifecycle(
        process: Process,
        timeout: Duration,
        lifecycle: ProcessLifecycleOperations,
        beforeWait: () -> Unit,
        waitCompleted: (Boolean) -> Unit,
    ) {
        var failure: Throwable? = null
        var interrupted = Thread.interrupted()
        try {
            val waitFailure =
                dev.mazewall.platform.fd.FailureBoundary.captureThrowable {
                    if (interrupted) throw InterruptedException("Isolated test waiter was already interrupted")
                    beforeWait()
                    waitCompleted(lifecycle.waitFor(process, timeout))
                }
            if (waitFailure != null) {
                failure =
                    if (waitFailure is InterruptedException) {
                        interrupted = true
                        IllegalStateException("Interrupted while waiting for isolated test process", waitFailure)
                    } else {
                        waitFailure
                    }
            }
        } finally {
            try {
                interrupted = Thread.interrupted() || interrupted
                val cleanupFailure =
                    dev.mazewall.platform.fd.FailureBoundary
                        .captureThrowable { terminateTree(process, lifecycle) }
                if (cleanupFailure != null) {
                    failure = CleanupFailures.merge(failure, cleanupFailure)
                }
            } finally {
                interrupted = Thread.interrupted() || interrupted
                if (interrupted) Thread.currentThread().interrupt()
            }
        }
        failure?.let { throw it }
    }

    private fun configuredTimeout(): Duration {
        val raw = System.getProperty("dev.mazewall.isolatedTestTimeoutSeconds") ?: return Duration.ofSeconds(DEFAULT_TIMEOUT_SECONDS)
        val seconds = raw.toLongOrNull()
            ?: throw IllegalArgumentException("dev.mazewall.isolatedTestTimeoutSeconds must be an integer")
        require(seconds in 1..3600) { "dev.mazewall.isolatedTestTimeoutSeconds must be between 1 and 3600" }
        return Duration.ofSeconds(seconds)
    }

    private fun terminateTree(
        process: Process,
        lifecycle: ProcessLifecycleOperations,
    ) {
        var failure: Throwable? = null
        var interrupted = Thread.interrupted()

        fun attempt(action: () -> Unit) {
            val caught = dev.mazewall.platform.fd.FailureBoundary
                .captureThrowable(action)
            if (caught != null) {
                if (caught is InterruptedException) interrupted = true
                failure = CleanupFailures.merge(failure, caught)
            }
            interrupted = Thread.interrupted() || interrupted
        }
        try {
            var descendants = emptyList<ProcessHandle>()
            attempt { descendants = lifecycle.descendants(process) }
            descendants.forEach { child -> attempt { lifecycle.destroy(child) } }
            attempt { lifecycle.destroy(process) }
            var reaped = false
            attempt { reaped = lifecycle.awaitExit(process, descendants) }
            if (!reaped) {
                attempt { descendants = (descendants + lifecycle.descendants(process)).distinctBy(ProcessHandle::pid) }
                descendants.forEach { child -> attempt { lifecycle.destroyForcibly(child) } }
                attempt { lifecycle.destroyForcibly(process) }
                attempt { reaped = lifecycle.awaitExit(process, descendants) }
                if (!reaped) attempt { error("Process cleanup could not confirm termination after forced cleanup") }
            }
            failure?.let { throw it }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    /**
     * Spawns a new JVM process to instantiate [className] and invoke [methodName] via reflection.
     * Any additional [args] are passed to the method as strings.
     */
    fun runIsolatedMethod(
        className: String,
        methodName: String,
        vararg args: String,
    ) {
        runIsolatedTest(IsolatedTestRunner::class.java.name, className, methodName, *args)
    }
}

/**
 * Internal runner used by [IsolatedProcessTester.runIsolatedMethod].
 * Not intended for direct use.
 */
object IsolatedTestRunner {
    @JvmStatic
    fun main(args: Array<String>) {
        if (args.size < 2) {
            System.err.println("Usage: IsolatedTestRunner <className> <methodName> [args...]")
            System.exit(1)
        }
        val className = args[0]
        val methodName = args[1]
        val methodArgs = args.drop(2).toTypedArray()

        val failure: Throwable? =
            try {
                val clazz = Class.forName(className)
                val instance = try {
                    clazz.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
                } catch (e: NoSuchMethodException) {
                    // Handle objects/singletons
                    System.err.println("No no-argument constructor for $className; trying INSTANCE: $e")
                    try {
                        clazz.getField("INSTANCE").get(null)
                    } catch (singletonFailure: Exception) {
                        if (singletonFailure !== e) singletonFailure.addSuppressed(e)
                        throw singletonFailure
                    }
                }

                val methods = clazz.declaredMethods.filter { it.name == methodName }
                if (methods.isEmpty()) {
                    throw NoSuchMethodException("Method $methodName not found in $className")
                }

                // Prioritize the method with matching parameter count
                val method = methods.find { it.parameterCount == methodArgs.size }
                    ?: methods.find { it.parameterCount == 1 && it.parameterTypes[0] == Array<String>::class.java }
                    ?: methods.first()

                method.isAccessible = true

                when (method.parameterCount) {
                    0 -> method.invoke(instance)
                    1 -> {
                        if (method.parameterTypes[0] == Array<String>::class.java) {
                            method.invoke(instance, methodArgs)
                        } else {
                            method.invoke(instance, methodArgs[0])
                        }
                    }

                    else -> method.invoke(instance, *methodArgs)
                }
                null
            } catch (caught: Exception) {
                caught
            }
        if (failure == null) {
            System.exit(0)
            return
        }
        val cause = invocationFailure(failure)
        System.err.println("IsolatedTestRunner failed to execute $className.$methodName: ${cause.message}")
        cause.printStackTrace(System.err)
        System.exit(2)
    }

    /** Per-invocation classification boundary; direct non-Exception failures are never reported as exit 2. */
    fun invocationFailure(failure: Throwable): Throwable =
        when (failure) {
        is InvocationTargetException -> failure.cause ?: failure
        is Exception -> failure
        else -> throw failure
    }

    /** Subprocess control compiled beside the internal boundary, without cross-module access overrides. */
    object FailureClassificationFixture {
        @JvmStatic
        fun main(args: Array<String>) {
            check(args.isEmpty())
            val wrapper = InvocationTargetException(null)
            check(invocationFailure(wrapper) === wrapper)
            val cause = IllegalStateException("actual wrapper cause receipt")
            check(invocationFailure(InvocationTargetException(cause)) === cause)
            val fatal = AssertionError("direct fatal identity receipt")
            val observed = try {
                val _ = invocationFailure(fatal)
                null
            } catch (error: Error) {
                error
            }
            check(observed === fatal)
            println("null-wrapper and direct-fatal identities retained")
        }
    }
}
