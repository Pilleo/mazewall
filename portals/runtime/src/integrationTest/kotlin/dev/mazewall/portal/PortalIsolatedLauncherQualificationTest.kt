package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.zip.ZipFile
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** Explicit disposable-host gate; normal integrationTest excludes this root/systemd qualification. */
class PortalIsolatedLauncherQualificationTest {
    @Test
    fun `production launcher isolates a packaged worker and owns replacement retirement`(
        @TempDir directory: Path,
    ) {
        require(Runtime.version().feature() == 25) { "isolated launcher qualification requires JDK 25" }
        require(command("/usr/bin/sudo", "-n", "/usr/bin/true").exitCode == 0) {
            "isolated launcher qualification requires passwordless disposable-host sudo"
        }
        val fixture = validatedReplyBrokerFixture(directory)
        RootDeployment.install(fixture).use { deployment ->
            deployment.start()
            deployment.rejectUnauthorizedPeer()
            val profile = PortalLaunchProfile.isolated(deployment.socketPath, expectedServiceUid = 0, expectedServiceGid = 0)
            val broker =
                ProcessBroker(
                    workerClasspath = fixture.brokerClasspath,
                    workerProfile = PortalWorkerProfile(),
                    workerLaunch = fixture.workerLaunch,
                    launchProfile = profile,
                )
            val retired = mutableListOf<Long>()
            broker.use {
                broker.start()
                val stub = ValidatedReplyServicePortalStub(broker)
                val firstReply = stub.call("isolated-first")
                assertTrue(firstReply.startsWith("pid=1,calls=1,mode=isolated-first"), firstReply)
                val first = broker.workerPids.single()
                deployment.verifyIsolation(first, ProcessHandle.current().pid())
                retired += first

                broker.crashIdleWorkerProcess()
                assertFailsWith<PortalCallException> { stub.call("crash-observation") }
                awaitCondition("isolated replacement publication") { broker.idleSize() == 1 }
                val secondReply = stub.call("isolated-replacement")
                assertTrue(secondReply.startsWith("pid=1,calls=1,mode=isolated-replacement"), secondReply)
                val second = broker.workerPids.single()
                assertNotEquals(first, second)
                deployment.verifyIsolation(second, ProcessHandle.current().pid())
                retired += second
            }
            retired.forEach { pid -> awaitProcessExit(pid, Duration.ofSeconds(15), "isolated worker $pid retirement") }
            deployment.verifyNoWorkerCgroups()
            deployment.verifyAbruptBrokerDeath(directory.resolve("abrupt-broker"))
            deployment.verifyServiceCrashAndRestart(fixture, directory.resolve("service-restart"))
            assertTrue(deployment.journal().contains("isolated launcher broker credentials are unauthorized"))
        }
    }

    private fun awaitCondition(
        description: String,
        condition: () -> Boolean,
    ) {
        val deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos()
        while (!condition()) {
            check(System.nanoTime() < deadline) { "timed out waiting for $description" }
            Thread.sleep(25)
        }
    }

    private class RootDeployment private constructor(
        private val stage: Path,
        private val cgroupRoot: Path,
        private val unit: String,
        private val serviceClasspath: String,
        val socketPath: Path,
        private val configPath: Path,
        private val installedBundle: Path,
        private val artifactDigest: String,
    ) : AutoCloseable {
        fun start() {
            val capabilities =
                "CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_CHOWN CAP_KILL CAP_SYS_PTRACE CAP_DAC_READ_SEARCH"
            run(
                "/usr/bin/sudo",
                "-n",
                "/usr/bin/systemd-run",
                "--unit=$unit",
                "--property=Type=exec",
                "--property=RuntimeMaxSec=180s",
                "--property=TimeoutStopSec=10s",
                "--property=KillMode=control-group",
                "--property=SuccessExitStatus=143",
                "--property=NoNewPrivileges=yes",
                "--property=CapabilityBoundingSet=$capabilities",
                "--property=AmbientCapabilities=$capabilities",
                "/usr/bin/java",
                "--enable-native-access=ALL-UNNAMED",
                "-Xmx128m",
                "-cp",
                serviceClasspath,
                "dev.mazewall.portal.internal.PortalIsolatedLauncherMain",
                configPath.toString(),
            )
            await("launcher socket") { Files.isRegularFile(socketPath) || Files.exists(socketPath) }
        }

        fun rejectUnauthorizedPeer() {
            val script =
                "import socket; s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); " +
                    "s.connect(${pythonLiteral(socketPath.toString())}); s.close()"
            run(
                "/usr/bin/sudo",
                "-n",
                "/usr/bin/setpriv",
                "--reuid",
                "65534",
                "--regid",
                currentGid().toString(),
                "--clear-groups",
                "/usr/bin/python3",
                "-I",
                "-c",
                script,
            )
        }

        fun verifyIsolation(
            workerPid: Long,
            brokerPid: Long,
        ) {
            val status = Files.readAllLines(Path.of("/proc/$workerPid/status"))
            val uid = values(status, "Uid:").distinct().single()
            val gid = values(status, "Gid:").distinct().single()
            assertTrue(uid in WORKER_UID until WORKER_UID + WORKER_CREDENTIAL_COUNT)
            assertEquals(WORKER_GID + (uid - WORKER_UID), gid)
            assertTrue(values(status, "Groups:").isEmpty())
            assertEquals(listOf(1L), values(status, "NoNewPrivs:"))
            assertEquals(listOf(2L), values(status, "Seccomp:"))
            assertEquals(0L, hex(status, "CapInh:"))
            assertEquals(0L, hex(status, "CapPrm:"))
            assertEquals(0L, hex(status, "CapEff:"))
            assertEquals(0L, hex(status, "CapBnd:"))
            assertEquals(0L, hex(status, "CapAmb:"))
            assertEquals(listOf(workerPid, 1L), values(status, "NSpid:"))
            val workerPidNamespace = sudoOutput("/usr/bin/readlink", "/proc/$workerPid/ns/pid").trim()
            val brokerPidNamespace = Files.readSymbolicLink(Path.of("/proc/self/ns/pid")).toString()
            assertNotEquals(brokerPidNamespace, workerPidNamespace)
            val workerIpcNamespace = sudoOutput("/usr/bin/readlink", "/proc/$workerPid/ns/ipc").trim()
            val brokerIpcNamespace = Files.readSymbolicLink(Path.of("/proc/self/ns/ipc")).toString()
            assertNotEquals(brokerIpcNamespace, workerIpcNamespace)
            val workerNetNamespace = sudoOutput("/usr/bin/readlink", "/proc/$workerPid/ns/net").trim()
            val brokerNetNamespace = Files.readSymbolicLink(Path.of("/proc/self/ns/net")).toString()
            assertNotEquals(brokerNetNamespace, workerNetNamespace)
            val workerMountNamespace = sudoOutput("/usr/bin/readlink", "/proc/$workerPid/ns/mnt").trim()
            val brokerMountNamespace = Files.readSymbolicLink(Path.of("/proc/self/ns/mnt")).toString()
            assertNotEquals(brokerMountNamespace, workerMountNamespace)
            val innerPids =
                sudoOutput(
                    "/usr/bin/find",
                    "/proc/$workerPid/root/proc",
                    "-mindepth",
                    "1",
                    "-maxdepth",
                    "1",
                    "-type",
                    "d",
                    "-printf",
                    "%f\n",
                ).lineSequence().filter { it.isNotEmpty() && it.all(Char::isDigit) }.toSet()
            assertEquals(setOf("1"), innerPids)
            assertEquals(
                0,
                command(
                    "/usr/bin/sudo",
                    "-n",
                    "/usr/bin/test",
                    "!",
                    "-e",
                    "/proc/$workerPid/root/proc/$brokerPid",
                ).exitCode,
            )
            val membership = Files.readString(Path.of("/proc/$workerPid/cgroup"))
            assertTrue(membership.contains(cgroupRoot.fileName.toString()), membership)
            val descriptors = sudoOutput("/usr/bin/ls", "-l", "/proc/$workerPid/fd")
            println("ISOLATED_WORKER pid=$workerPid status=${status.first { it.startsWith("NSpid:") }} cgroup=${membership.trim()}")
            println(descriptors)
        }

        fun verifyNoWorkerCgroups() {
            await("worker cgroup retirement") {
                Files.newDirectoryStream(cgroupRoot).use { entries -> entries.none { Files.isDirectory(it) } }
            }
        }

        fun verifyAbruptBrokerDeath(cache: Path) {
            val observed = startPersistentBroker(cache)
            stopPersistentBroker(observed)
            awaitProcessExit(
                observed.workerPid,
                Duration.ofSeconds(10),
                "worker retirement after abrupt broker death",
                ::journal,
            )
            verifyNoWorkerCgroups()
            println("ABRUPT_BROKER_RETIRED worker=${observed.workerPid}")
        }

        fun verifyServiceCrashAndRestart(
            fixture: ValidatedReplyBrokerFixture,
            cache: Path,
        ) {
            val observed = startPersistentBroker(cache)
            run(
                "/usr/bin/sudo",
                "-n",
                "/usr/bin/systemctl",
                "kill",
                "--kill-whom=main",
                "--signal=KILL",
                unit,
            )
            await("launcher service crash") {
                command("/usr/bin/sudo", "-n", "/usr/bin/systemctl", "is-active", "--quiet", unit).exitCode != 0
            }
            awaitProcessExit(
                observed.workerPid,
                Duration.ofSeconds(10),
                "worker retirement after launcher crash",
                ::journal,
            )
            stopPersistentBroker(observed)
            assertTrue(Files.exists(socketPath), "launcher crash did not preserve a stale socket for recovery qualification")
            val staleSocketIdentity = checkNotNull(socketIdentity())

            run("/usr/bin/sudo", "-n", "/usr/bin/systemctl", "restart", unit)
            await("launcher restart") {
                socketIdentity()?.let { it != staleSocketIdentity } == true &&
                    command("/usr/bin/sudo", "-n", "/usr/bin/systemctl", "is-active", "--quiet", unit).exitCode == 0
            }
            verifyNoWorkerCgroups()

            val replacement =
                ProcessBroker(
                    workerClasspath = fixture.brokerClasspath,
                    workerProfile = PortalWorkerProfile(),
                    workerLaunch = fixture.workerLaunch,
                    launchProfile = PortalLaunchProfile.isolated(socketPath, expectedServiceUid = 0, expectedServiceGid = 0),
                )
            var replacementPid = -1L
            replacement.use {
                replacement.start()
                val reply = ValidatedReplyServicePortalStub(replacement).call("service-restart")
                assertTrue(reply.startsWith("pid=1,calls=1,mode=service-restart"), reply)
                replacementPid = replacement.workerPids.single()
                verifyIsolation(replacementPid, ProcessHandle.current().pid())
            }
            awaitProcessExit(
                replacementPid,
                Duration.ofSeconds(10),
                "replacement retirement after launcher restart",
                ::journal,
            )
            verifyNoWorkerCgroups()
            println("SERVICE_RESTART_RETIRED crashed=${observed.workerPid} replacement=$replacementPid")
        }

        // Any child-start failure needs the captured process output and forced retirement.
        private fun startPersistentBroker(cache: Path): ObservedBroker {
            Files.createDirectories(
                cache,
                java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                    java.nio.file.attribute.PosixFilePermissions
                        .fromString("rwx------"),
                ),
            )
            val child =
                ProcessBuilder(
                    Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "--enable-native-access=ALL-UNNAMED",
                    "-Ddev.mazewall.portal.worker.classpath=${System.getProperty("dev.mazewall.portal.worker.classpath")}",
                    "-cp",
                    System.getProperty("java.class.path"),
                    "dev.mazewall.portal.PortalIsolatedBrokerDeathMain",
                    socketPath.toString(),
                    installedBundle.toString(),
                    artifactDigest,
                    cache.toString(),
                ).redirectErrorStream(true).start()
            val observed = CompletableFuture<Long>()
            val output = StringBuilder()
            val reader =
                Thread.ofVirtual().start {
                    child.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            synchronized(output) { output.appendLine(line) }
                            if (line.startsWith(BROKER_WORKER_PREFIX)) {
                                observed.complete(line.removePrefix(BROKER_WORKER_PREFIX).toLong())
                            }
                        }
                    }
                    if (!observed.isDone) observed.completeExceptionally(IllegalStateException("abrupt broker exited before publishing worker PID"))
                }
            val workerPid =
                try {
                    observed.get(30, TimeUnit.SECONDS)
                } catch (failure: Throwable) {
                    child.destroyForcibly()
                    throw AssertionError("abrupt broker did not start\n$output", failure)
                }
            return ObservedBroker(child, reader, workerPid, output)
        }

        private fun stopPersistentBroker(observed: ObservedBroker) {
            observed.process.destroyForcibly()
            assertTrue(observed.process.waitFor(5, TimeUnit.SECONDS), "abrupt broker did not exit")
            observed.reader.join(5_000)
            assertFalse(observed.reader.isAlive, "abrupt broker output reader did not exit: ${observed.output}")
        }

        private fun socketIdentity(): Pair<Long, Long>? =
            try {
                val attributes = Files.readAttributes(socketPath, "unix:dev,ino")
                (attributes.getValue("dev") as Number).toLong() to (attributes.getValue("ino") as Number).toLong()
            } catch (_: java.nio.file.NoSuchFileException) {
                null
            }

        private data class ObservedBroker(
            val process: Process,
            val reader: Thread,
            val workerPid: Long,
            val output: StringBuilder,
        )

        fun journal(): String = sudoOutput("/usr/bin/journalctl", "-u", unit, "--no-pager", "-o", "cat")

        override fun close() {
            command("/usr/bin/sudo", "-n", "/usr/bin/systemctl", "stop", unit)
            val log = journal()
            println(log)
            command("/usr/bin/sudo", "-n", "/usr/bin/systemctl", "reset-failed", unit)
            command("/usr/bin/sudo", "-n", "/usr/bin/rmdir", cgroupRoot.toString())
            require(stage.toString().startsWith("/run/mazewall-197-qualified."))
            command("/usr/bin/sudo", "-n", "/usr/bin/rm", "-rf", "--", stage.toString())
        }

        private fun await(
            description: String,
            condition: () -> Boolean,
        ) {
            val deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos()
            while (!condition()) {
                if (System.nanoTime() >= deadline) error("timed out waiting for $description\n${journal()}")
                Thread.sleep(25)
            }
        }

        companion object {
            private const val WORKER_UID = 61_297L
            private const val WORKER_GID = 71_297L
            private const val WORKER_CREDENTIAL_COUNT = 2L

            fun install(fixture: ValidatedReplyBrokerFixture): RootDeployment {
                val suffix = UUID
                    .randomUUID()
                    .toString()
                    .replace("-", "")
                    .take(12)
                val stage = Path.of(sudoOutput("/usr/bin/mktemp", "-d", "/run/mazewall-197-qualified.XXXXXXXX").trim())
                require(stage.toString().startsWith("/run/mazewall-197-qualified."))
                run("/usr/bin/sudo", "-n", "/usr/bin/chmod", "0755", stage.toString())
                val cgroupRoot = Path.of("/sys/fs/cgroup/mazewall-197-$suffix")
                val runDirectory = stage.resolve("run")
                val service = stage.resolve("service")
                val worker = stage.resolve("worker")
                listOf(runDirectory, service, worker).forEach { run("/usr/bin/sudo", "-n", "/usr/bin/install", "-d", "-m", "0755", it.toString()) }
                run("/usr/bin/sudo", "-n", "/usr/bin/mkdir", cgroupRoot.toString())
                val artifact = fixture.workerLaunch.artifact
                val installedBundle = stage.resolve("worker.zip")
                run("/usr/bin/sudo", "-n", "/usr/bin/install", "-m", "0644", artifact.path.toString(), installedBundle.toString())
                run("/usr/bin/sudo", "-n", "/usr/bin/unzip", "-q", installedBundle.toString(), "-d", worker.toString())

                val sourceClasspath = System.getProperty("dev.mazewall.portal.worker.classpath").split(File.pathSeparator)
                val installedServiceClasspath =
                    sourceClasspath.mapIndexed { index, raw ->
                        val source = Path.of(raw)
                        val target = service.resolve("$index-${source.fileName}")
                        run("/usr/bin/sudo", "-n", "/usr/bin/install", "-m", "0644", source.toString(), target.toString())
                        target
                    }
                val workerClasspath =
                    ZipFile(artifact.path.toFile()).use { zip ->
                        zip
                            .entries()
                            .asSequence()
                            .filter { !it.isDirectory && it.name.startsWith("lib/") && it.name.endsWith(".jar") }
                            .map { worker.resolve(it.name) }
                            .sortedBy(Path::toString)
                            .toList()
                    }
                val socket = runDirectory.resolve("launcher.sock")
                val config = stage.resolve("launcher.conf")
                val java = Path.of("/usr/bin/java").toRealPath()
                val unshare = Path.of("/usr/bin/unshare").toRealPath()
                val setpriv = Path.of("/usr/bin/setpriv").toRealPath()
                val record =
                    buildString {
                        appendLine("format=1")
                        appendLine("socket=$socket")
                        appendLine("brokerUid=${currentUid()}")
                        appendLine("brokerGid=${currentGid()}")
                        appendLine("workerUidStart=$WORKER_UID")
                        appendLine("workerGidStart=$WORKER_GID")
                        appendLine("credentialCount=$WORKER_CREDENTIAL_COUNT")
                        appendLine("java=$java")
                        appendLine("unshare=$unshare")
                        appendLine("setpriv=$setpriv")
                        appendLine("cgroupRoot=$cgroupRoot")
                        appendLine()
                        appendLine("entry=restricted|${artifact.sha256.lowercase(Locale.ROOT)}|validated-reply")
                        workerClasspath.forEach { appendLine("classpath=$it") }
                        appendLine("workerBundle=$installedBundle")
                        appendLine("maxHeapBytes=67108864")
                        appendLine("memoryMaxBytes=none")
                        appendLine("cpuQuotaMicros=none")
                        appendLine("cpuPeriodMicros=none")
                        appendLine("maxTasks=none")
                        appendLine("maxOpenFiles=none")
                        appendLine("startupTimeoutMs=30000")
                    }
                val temporaryConfig = Files.writeString(Files.createTempFile("mazewall-launcher-", ".conf"), record)
                try {
                    run("/usr/bin/sudo", "-n", "/usr/bin/install", "-m", "0600", temporaryConfig.toString(), config.toString())
                } finally {
                    Files.deleteIfExists(temporaryConfig)
                }
                return RootDeployment(
                    stage,
                    cgroupRoot,
                    "mazewall-197-$suffix.service",
                    installedServiceClasspath.joinToString(File.pathSeparator),
                    socket,
                    config,
                    installedBundle,
                    artifact.sha256,
                )
            }

            private fun values(
                lines: List<String>,
                key: String,
            ): List<Long> =
                lines
                    .single { it.startsWith(key) }
                    .substringAfter(key)
                    .trim()
                    .takeIf(String::isNotEmpty)
                    ?.split(Regex("\\s+"))
                    ?.map(String::toLong)
                    .orEmpty()

            private fun hex(
                lines: List<String>,
                key: String,
            ): Long =
                lines
                .single { it.startsWith(key) }
                .substringAfter(key)
                .trim()
                .toLong(16)

            private fun currentUid(): Long = (Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toLong()

            private fun currentGid(): Long = (Files.getAttribute(Path.of("/proc/self"), "unix:gid") as Number).toLong()

            private fun pythonLiteral(value: String): String = "'${value.replace("'", "'\\''")}'"

            private fun sudoOutput(vararg command: String): String = run("/usr/bin/sudo", "-n", *command).output

            private fun run(vararg command: String): CommandResult =
                command(*command).also { result ->
                    check(result.exitCode == 0) { "command failed (${result.exitCode}): ${command.joinToString(" ")}\n${result.output}" }
                }

            private fun command(vararg command: String): CommandResult =
                ProcessBuilder(command.toList())
                    .redirectErrorStream(true)
                    .start()
                    .let { process ->
                        val output = process.inputStream.bufferedReader().readText()
                        check(process.waitFor(30, TimeUnit.SECONDS)) { "command timed out: ${command.joinToString(" ")}" }
                        CommandResult(process.exitValue(), output)
                    }

            private const val BROKER_WORKER_PREFIX = "ABRUPT_BROKER_WORKER_PID="
        }
    }

    private data class CommandResult(
        val exitCode: Int,
        val output: String,
    )

    companion object {
        private fun awaitProcessExit(
            pid: Long,
            timeout: Duration,
            description: String,
            diagnostic: () -> String = { "" },
        ) {
            val handle = ProcessHandle.of(pid).orElse(null) ?: return
            try {
                handle.onExit().get(timeout.toMillis(), TimeUnit.MILLISECONDS)
            } catch (timeoutFailure: TimeoutException) {
                val details = diagnostic().takeIf(String::isNotEmpty)?.let { "\n$it" }.orEmpty()
                throw IllegalStateException("timed out waiting for $description$details", timeoutFailure)
            }
        }

        private fun command(vararg command: String): CommandResult =
            ProcessBuilder(command.toList())
                .redirectErrorStream(true)
                .start()
                .let { process ->
                    val output = process.inputStream.bufferedReader().readText()
                    check(process.waitFor(30, TimeUnit.SECONDS))
                    CommandResult(process.exitValue(), output)
                }
    }
}

internal object PortalIsolatedBrokerDeathMain {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == 4)
        val socket = Path.of(args[0])
        val artifact = PortalWorkerArtifact(Path.of(args[1]), args[2])
        val cache = Path.of(args[3])
        val manifest =
            PortalServiceManifest(
                PortalServiceId("validated-reply"),
                ValidatedReplyService::class.java.name,
                "fixture.ValidatedReplyImpl",
                "fixture.ValidatedReplyPortalDispatcher",
                "validated-reply-fixture",
                "validated-reply",
                PortalInstanceMode.STATELESS,
                "restricted",
                "worker",
            )
        val materialized = WorkerBundleMaterializer.materialize(artifact, cache)
        val classpath = WorkerBundleMaterializer.classpath(materialized.directory)
        val broker =
            ProcessBroker(
                workerClasspath = classpath,
                workerProfile = PortalWorkerProfile(),
                workerLaunch = PortalWorkerLaunch(listOf(manifest), artifact),
                launchProfile = PortalLaunchProfile.isolated(socket, expectedServiceUid = 0, expectedServiceGid = 0),
            )
        broker.start()
        val reply = ValidatedReplyServicePortalStub(broker).call("abrupt-broker")
        check(reply.startsWith("pid=1,calls=1,mode=abrupt-broker"))
        println("ABRUPT_BROKER_WORKER_PID=${broker.workerPids.single()}")
        System.out.flush()
        check(!System.out.checkError())
        Thread.sleep(120_000)
    }
}
