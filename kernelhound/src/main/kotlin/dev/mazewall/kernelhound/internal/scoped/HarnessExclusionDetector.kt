@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.scoped

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.kernelhound.api.SocketIdentity
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import java.io.File
import java.lang.management.ManagementFactory

/**
 * Automatically identifies and excludes test-harness loopback IPC sockets (GradleDaemon, Surefire,
 * IntelliJ JUnitStarter) plus JDWP/JMX local and remote ports.
 *
 * Uses unprivileged `/proc/net/tcp{,6}` peer-inode matching against ancestor PIDs
 * (`ProcessHandle.current().parent()`), falling back to a one-time `System.out` flush probe
 * when `/proc/<ppid>/fd` is unreadable (e.g., `hidepid=2`). Both ancestor matching and the stdout
 * probe are gated on [isKnownTestRunner]; JDWP/JMX JVM-arg port exclusions apply unconditionally.
 */
internal object HarnessExclusionDetector {
    private const val MAX_ANCESTOR_DEPTH = 12
    private const val LINK_BUFFER_BYTES = 256L
    private const val PROBE_SETTLE_MS = 25L
    private const val MAX_TCP_PORT = 65535
    private const val SOCKET_LINK_PREFIX = "socket:["

    data class DebugJmxPorts(
        val localPorts: Set<Int>,
        val remotePorts: Set<Int>,
    )

    data class Detection(
        val excludedSocketKeys: Set<SocketIdentity>,
        val excludedLocalPorts: Set<Int>,
        val excludedRemotePorts: Set<Int>,
    )

    fun detect(
        sensor: TcpConservationSensor,
        native: NativeEngine = LinuxNative.snapshot(),
        isKnownTestRunner: () -> Boolean = { HarnessExclusionDetector.isKnownTestRunner() },
        ancestorInodesProvider: () -> Set<Long> = { collectAncestorSocketInodes(native) },
        tupleToInodeProvider: () -> Map<String, Long> = { ProcNetTcpParser.parseAll() },
        jvmArgsProvider: () -> List<String> = { ManagementFactory.getRuntimeMXBean().inputArguments },
        snapshotProvider: () -> TcpSnapshot = { sensor.snapshot() },
    ): Detection {
        val snap = snapshotProvider()
        val ports = parseDebugAndJmxPorts(jvmArgsProvider())
        val knownRunner = isKnownTestRunner()
        val ancestorInodes = if (knownRunner) ancestorInodesProvider() else emptySet()
        val tupleToInode = if (ancestorInodes.isNotEmpty()) tupleToInodeProvider() else emptyMap()
        val matched = HashSet<SocketIdentity>()

        for (socket in snap.sockets.values) {
            if (isHarnessSocket(socket, ports, tupleToInode, ancestorInodes)) {
                matched += socket.key
            }
        }

        if (knownRunner && ancestorInodes.isEmpty()) {
            matched += probeStdoutSocket(sensor)
        }
        return Detection(matched, ports.localPorts, ports.remotePorts)
    }

    internal fun isKnownTestRunner(propertyProvider: (String) -> String? = System::getProperty): Boolean =
        propertyProvider("org.gradle.test.worker") != null ||
            propertyProvider("surefire.test.class.path") != null ||
            propertyProvider("idea.test.cyclic.buffer.size") != null ||
            propertyProvider("sun.java.command").orEmpty().contains("JUnitStarter")

    private fun isHarnessSocket(
        socket: TcpSocketRecord,
        ports: DebugJmxPorts,
        tupleToInode: Map<String, Long>,
        ancestorInodes: Set<Long>,
    ): Boolean {
        val local = socket.local
        return when {
            local == null -> false
            local.port in ports.localPorts -> true
            socket.remote.isLoopback && socket.remote.port in ports.remotePorts -> true
            !socket.remote.isLoopback -> false
            else -> tupleToInode[ProcNetTcpParser.formatTuple(socket.remote.host, socket.remote.port, local.host, local.port)] in ancestorInodes
        }
    }

    private fun probeStdoutSocket(sensor: TcpConservationSensor): Set<SocketIdentity> {
        val before = sensor.snapshot()
        System.out.println()
        System.out.flush()
        try {
            Thread.sleep(PROBE_SETTLE_MS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        val after = sensor.snapshot()
        val diff = TcpConservationDiff.diff(before, after, emptySet(), emptySet(), excludeInJvmListeningSockets = true)
        return diff.transfers
            .filter { isLoopbackHost(it.remoteHost) }
            .map { it.socketKey }
            .toSet()
    }

    internal fun parseDebugAndJmxPorts(jvmArgs: List<String>): DebugJmxPorts {
        val localPorts = HashSet<Int>()
        val remotePorts = HashSet<Int>()
        for (arg in jvmArgs) {
            when {
                arg.startsWith("-agentlib:jdwp=") || arg.startsWith("-Xrunjdwp:") ->
                    parseJdwpPort(arg, localPorts, remotePorts)
                arg.startsWith("-Dcom.sun.management.jmxremote.port=") ||
                    arg.startsWith("-Dcom.sun.management.jmxremote.rmi.port=") ->
                    parseValidPort(arg.substringAfter('='))?.let { localPorts += it }
            }
        }
        return DebugJmxPorts(localPorts, remotePorts)
    }

    private fun parseJdwpPort(
        arg: String,
        localPorts: MutableSet<Int>,
        remotePorts: MutableSet<Int>,
    ) {
        val params = arg.substringAfter(if (arg.startsWith("-agentlib:jdwp=")) "-agentlib:jdwp=" else "-Xrunjdwp:")
        val addr = params.substringAfter("address=", "").substringBefore(',')
        val port = parseValidPort(addr.substringAfterLast(':')) ?: return
        val isClient = params.split(',').any { it.trim() == "server=n" }
        if (isClient) {
            remotePorts += port
        } else {
            localPorts += port
        }
    }

    private fun parseValidPort(raw: String): Int? = raw.toIntOrNull()?.takeIf { it in 1..MAX_TCP_PORT }

    private fun collectAncestorSocketInodes(native: NativeEngine): Set<Long> {
        val inodes = HashSet<Long>()
        var current = ProcessHandle.current().parent()
        var depth = 0
        NativeArena.ofConfined().use { arena ->
            val linkBuf = arena.allocate(LINK_BUFFER_BYTES, 1L)
            while (current.isPresent && depth < MAX_ANCESTOR_DEPTH) {
                val pid = current.get().pid()
                val fds = File("/proc/$pid/fd").list()
                if (fds != null) {
                    collectPidSocketInodes(native, arena, pid, fds, linkBuf, inodes)
                }
                current = current.get().parent()
                depth++
            }
        }
        return inodes
    }

    private fun collectPidSocketInodes(
        native: NativeEngine,
        arena: NativeArena,
        pid: Long,
        fds: Array<String>,
        linkBuf: ManagedSegment,
        out: MutableSet<Long>,
    ) {
        for (fd in fds) {
            val target = ProcReadlink.read(native, arena, "/proc/$pid/fd/$fd", linkBuf) ?: continue
            if (target.startsWith(SOCKET_LINK_PREFIX) && target.endsWith(']')) {
                target.substring(SOCKET_LINK_PREFIX.length, target.length - 1).toLongOrNull()?.let { out += it }
            }
        }
    }
}
