@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.scoped

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.profiler.api.SocketIdentity
import java.io.File
import java.lang.management.ManagementFactory
import java.nio.file.Files
import java.nio.file.Path

/**
 * Automatically identifies and excludes test-harness loopback IPC sockets (GradleDaemon, Surefire,
 * IntelliJ JUnitStarter) plus JDWP/JMX local and remote ports.
 *
 * Uses unprivileged `/proc/net/tcp{,6}` peer-inode matching against ancestor PIDs
 * (`ProcessHandle.current().parent()`), falling back to a one-time `System.out` flush probe
 * when `/proc/<ppid>/fd` is unreadable (e.g., `hidepid=2`) under recognized test runners.
 */
internal object HarnessExclusionDetector {
    private const val MAX_ANCESTOR_DEPTH = 12
    private const val LINK_BUFFER_BYTES = 256L
    private const val PROBE_SETTLE_MS = 25L
    private const val MAX_TCP_PORT = 65535
    private const val MIN_PROC_TCP_COLUMNS = 10
    private const val HEX_RADIX = 16
    private const val IPV4_HEX_LEN = 8
    private const val IPV6_HEX_LEN = 32
    private const val IPV6_BYTE_LEN = 16
    private const val IPV6_WORD_COUNT = 4
    private const val IPV6_WORD_HEX_LEN = 8
    private const val IPV6_WORD_BYTES = 4
    private const val IPV4_MAPPED_HEX_START = 24
    private const val BYTE_MASK = 0xFFL
    private const val SHIFT_BYTE_1 = 8
    private const val SHIFT_BYTE_2 = 16
    private const val SHIFT_BYTE_3 = 24
    private const val HEX_PAIR_LEN = 2
    private const val HEX_OFF_2 = 2
    private const val HEX_OFF_4 = 4
    private const val HEX_OFF_6 = 6
    private const val HEX_OFF_8 = 8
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
    ): Detection {
        val snap = sensor.snapshot()
        val ports = parseDebugAndJmxPorts(ManagementFactory.getRuntimeMXBean().inputArguments)
        val ancestorInodes = collectAncestorSocketInodes(native)
        val tupleToInode = parseProcNetTcpAll()
        val matched = HashSet<SocketIdentity>()

        for (socket in snap.sockets.values) {
            if (isHarnessSocket(socket, ports, tupleToInode, ancestorInodes)) {
                matched += socket.key
            }
        }

        if (ancestorInodes.isEmpty() && isKnownTestRunner()) {
            matched += probeStdoutSocket(sensor)
        }
        return Detection(matched, ports.localPorts, ports.remotePorts)
    }

    private fun isKnownTestRunner(): Boolean =
        System.getProperty("org.gradle.test.worker") != null ||
            System.getProperty("surefire.test.class.path") != null ||
            System.getProperty("idea.test.cyclic.buffer.size") != null ||
            System.getProperty("sun.java.command").orEmpty().contains("JUnitStarter")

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
            else -> tupleToInode[formatTuple(socket.remote.host, socket.remote.port, local.host, local.port)] in ancestorInodes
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

    internal fun parseProcNetTcpLines(
        lines: List<String>,
        isV6: Boolean,
    ): Map<String, Long> {
        val result = HashMap<String, Long>()
        for (index in 1 until lines.size) {
            parseProcNetTcpLine(lines[index], isV6)?.let { (tuple, inode) ->
                result[tuple] = inode
            }
        }
        return result
    }

    private fun parseProcNetTcpLine(
        line: String,
        isV6: Boolean,
    ): Pair<String, Long>? {
        val parts = line.trim().split(WHITESPACE)
        val localParts = parts.getOrNull(1)?.split(':')
        val remoteParts = parts.getOrNull(2)?.split(':')
        val valid = parts.size >= MIN_PROC_TCP_COLUMNS && localParts?.size == 2 && remoteParts?.size == 2
        if (!valid) return null
        val localIp = decodeHexIp(localParts[0], isV6)
        val remoteIp = decodeHexIp(remoteParts[0], isV6)
        val localPort = localParts[1].toIntOrNull(HEX_RADIX)
        val remotePort = remoteParts[1].toIntOrNull(HEX_RADIX)
        val inode = parts[MIN_PROC_TCP_COLUMNS - 1].toLongOrNull()
        return if (localIp != null && remoteIp != null && localPort != null && remotePort != null && inode != null && inode > 0L) {
            formatTuple(localIp, localPort, remoteIp, remotePort) to inode
        } else {
            null
        }
    }

    private fun parseProcNetTcpAll(): Map<String, Long> {
        val map = HashMap<String, Long>()
        readLinesQuietly("/proc/net/tcp")?.let { map.putAll(parseProcNetTcpLines(it, isV6 = false)) }
        readLinesQuietly("/proc/net/tcp6")?.let { map.putAll(parseProcNetTcpLines(it, isV6 = true)) }
        return map
    }

    private fun readLinesQuietly(path: String): List<String>? =
        try {
            Files.readAllLines(Path.of(path))
        } catch (_: java.io.IOException) {
            null
        } catch (_: SecurityException) {
            null
        }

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

    private fun formatTuple(
        localIp: String,
        localPort: Int,
        remoteIp: String,
        remotePort: Int,
    ): String = "${normalizeIpHost(localIp)}:$localPort->${normalizeIpHost(remoteIp)}:$remotePort"

    private fun decodeHexIp(
        hex: String,
        isV6: Boolean,
    ): String? =
        if (!isV6 && hex.length == IPV4_HEX_LEN) {
            decodeIpv4Hex(hex)
        } else if (isV6 && hex.length == IPV6_HEX_LEN) {
            decodeIpv6Hex(hex)
        } else {
            null
        }

    private fun decodeIpv4Hex(hex: String): String? {
        val v = hex.toLongOrNull(HEX_RADIX) ?: return null
        return "${v and BYTE_MASK}.${(v shr SHIFT_BYTE_1) and BYTE_MASK}.${(v shr SHIFT_BYTE_2) and BYTE_MASK}.${(v shr SHIFT_BYTE_3) and BYTE_MASK}"
    }

    private fun decodeIpv6Hex(hex: String): String? {
        val upper = hex.uppercase()
        return when {
            upper.startsWith("0000000000000000FFFF0000") -> decodeIpv4Hex(hex.substring(IPV4_MAPPED_HEX_START))
            upper == "00000000000000000000000001000000" -> "::1"
            else -> decodeFullIpv6Bytes(hex)
        }
    }

    private fun decodeFullIpv6Bytes(hex: String): String? {
        val bytes = ByteArray(IPV6_BYTE_LEN)
        for (wordIdx in 0 until IPV6_WORD_COUNT) {
            val word = hex.substring(wordIdx * IPV6_WORD_HEX_LEN, wordIdx * IPV6_WORD_HEX_LEN + IPV6_WORD_HEX_LEN)
            val parsed = parseWordLittleEndian(word) ?: return null
            System.arraycopy(parsed, 0, bytes, wordIdx * IPV6_WORD_BYTES, IPV6_WORD_BYTES)
        }
        return try {
            java.net.InetAddress
                .getByAddress(bytes)
                .hostAddress
        } catch (_: java.net.UnknownHostException) {
            null
        }
    }

    private fun parseWordLittleEndian(word: String): ByteArray? {
        val b0 = word.substring(HEX_OFF_6, HEX_OFF_8).toIntOrNull(HEX_RADIX)
        val b1 = word.substring(HEX_OFF_4, HEX_OFF_6).toIntOrNull(HEX_RADIX)
        val b2 = word.substring(HEX_OFF_2, HEX_OFF_4).toIntOrNull(HEX_RADIX)
        val b3 = word.substring(0, HEX_PAIR_LEN).toIntOrNull(HEX_RADIX)
        return if (b0 != null && b1 != null && b2 != null && b3 != null) {
            byteArrayOf(b0.toByte(), b1.toByte(), b2.toByte(), b3.toByte())
        } else {
            null
        }
    }

    private val WHITESPACE = Regex("\\s+")
}
