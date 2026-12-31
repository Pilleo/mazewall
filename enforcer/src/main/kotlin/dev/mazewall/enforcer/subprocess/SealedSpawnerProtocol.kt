@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ArgSegment
import dev.mazewall.enforcer.api.ArgSlot
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.SealedCommandTemplate
import dev.mazewall.platform.socket.BoundedWireReader
import dev.mazewall.platform.socket.BoundedWireWriter
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Path

internal enum class SpawnerErrorCode(
    val wireId: Int,
) {
    INVALID_STATE(1),
    UNKNOWN_ENTRY(2),
    INVALID_ARGUMENT(3),
    CAPACITY_EXCEEDED(4),
    INTEGRITY_FAILURE(5),
    SPAWN_FAILED(6),
    UNKNOWN_HANDLE(7),
    ;

    companion object {
        fun fromWireId(id: Int): SpawnerErrorCode = entries.firstOrNull { it.wireId == id } ?: throw IOException("Unknown spawner error code: $id")
    }
}

internal const val MAX_SEALED_SPAWNER_DURATION_MILLIS: Long = 365L * 24L * 60L * 60L * 1000L

internal fun validateSealedSpawnerDurationMillis(value: Long): Long {
    require(value in 1L..MAX_SEALED_SPAWNER_DURATION_MILLIS) {
        "maxDurationMillis out of safe range (1..$MAX_SEALED_SPAWNER_DURATION_MILLIS): $value"
    }
    return value
}

internal enum class RedirectWireKind(
    val wireId: Int,
) {
    PIPE(1),
    DISCARD(2),
    ;

    fun toRedirect(): Redirect = if (this == PIPE) Redirect.PIPE else Redirect.DISCARD

    companion object {
        fun fromRedirect(redirect: Redirect): RedirectWireKind =
            when (redirect) {
                Redirect.PIPE -> PIPE
                Redirect.DISCARD -> DISCARD
                else -> throw IllegalArgumentException("Unsupported sealed redirect: ${redirect.type()}")
            }

        fun fromWireId(id: Int): RedirectWireKind = entries.firstOrNull { it.wireId == id } ?: throw IOException("Unknown redirect wire id: $id")
    }
}

internal data class WireCatalogEntry(
    val entryId: String,
    val executable: String,
    val executableIdentity: FileIdentity,
    val extraExecutables: Map<String, FileIdentity>,
    val segments: List<ArgSegment>,
    val workingDir: String,
    val readOnlyPaths: List<String>,
    val readWritePaths: List<String>,
    val environment: Map<String, String>,
    val includeSystemLibraries: Boolean,
    val procAccess: ProcAccess,
    val networkPolicy: ProcessNetworkPolicy,
    val stdinRedirect: RedirectWireKind,
    val stdoutRedirect: RedirectWireKind,
    val stderrRedirect: RedirectWireKind,
    val redirectErrorStream: Boolean,
    val maxDurationMillis: Long,
    val denyChildProcessFork: Boolean,
) {
    fun toSpawnSpec(resolvedArgs: List<String>): ProcessSandboxSpec =
        @OptIn(MazewallExperimental::class)
        ProcessSandboxSpec(
            command = listOf(executable) + resolvedArgs,
            workingDir = Path.of(workingDir),
            readOnlyPaths = readOnlyPaths.mapTo(LinkedHashSet(), Path::of),
            readWritePaths = readWritePaths.mapTo(LinkedHashSet(), Path::of),
            extraExecutables = extraExecutables.keys.mapTo(LinkedHashSet(), Path::of),
            environment = environment,
            options =
                dev.mazewall.enforcer.api.ProcessPolicyOptions(
                    includeSystemLibraries = includeSystemLibraries,
                    procAccess = procAccess,
                    networkPolicy = networkPolicy,
                    degradedPolicy = ProcessDegradedPolicy.STRICT,
                ),
            redirects =
                dev.mazewall.enforcer.api.ProcessRedirects(
                    stdinRedirect = stdinRedirect.toRedirect(),
                    stdoutRedirect = stdoutRedirect.toRedirect(),
                    stderrRedirect = stderrRedirect.toRedirect(),
                    redirectErrorStream = redirectErrorStream,
                ),
        )

    companion object {
        @OptIn(MazewallExperimental::class)
        fun fromTemplate(
            entryId: String,
            template: SealedCommandTemplate,
            executableIdentity: FileIdentity,
            extraIdentities: Map<String, FileIdentity>,
        ): WireCatalogEntry =
            WireCatalogEntry(
                entryId = entryId,
                executable = template.executable.toString(),
                executableIdentity = executableIdentity,
                extraExecutables = extraIdentities,
                segments = template.segments,
                workingDir = template.workingDir.toString(),
                readOnlyPaths = template.readOnlyPaths.map { it.toString() },
                readWritePaths = template.readWritePaths.map { it.toString() },
                environment = template.environment,
                includeSystemLibraries = template.includeSystemLibraries,
                procAccess = template.procAccess,
                networkPolicy = template.networkPolicy,
                stdinRedirect = RedirectWireKind.fromRedirect(template.stdinRedirect),
                stdoutRedirect = RedirectWireKind.fromRedirect(template.stdoutRedirect),
                stderrRedirect = RedirectWireKind.fromRedirect(template.stderrRedirect),
                redirectErrorStream = template.redirectErrorStream,
                maxDurationMillis = template.maxDuration.toMillis(),
                denyChildProcessFork = template.denyChildProcessFork,
            )
    }
}

internal sealed interface SealedSpawnerRequest {
    data class SealCatalog(
        val hostPid: Int,
        val hostPgid: Int,
        val maxConcurrentChildren: Int,
        val probeCanaryPath: String?,
        val entries: List<WireCatalogEntry>,
    ) : SealedSpawnerRequest

    data class Spawn(
        val entryId: String,
        val slotValues: Map<String, String>,
    ) : SealedSpawnerRequest

    data class Signal(
        val handleId: Long,
        val force: Boolean,
    ) : SealedSpawnerRequest

    data object Shutdown : SealedSpawnerRequest
}

internal sealed interface SealedSpawnerResponse {
    data class Ready(
        val helperPid: Int,
        val helperPgid: Int,
        val landlockAbi: Int,
    ) : SealedSpawnerResponse

    data class SpawnOk(
        val handleId: Long,
        val childPid: Int,
        val fdMask: Int,
    ) : SealedSpawnerResponse

    data object Ack : SealedSpawnerResponse

    data class Error(
        val code: SpawnerErrorCode,
        val message: String,
    ) : SealedSpawnerResponse
}

/**
 * Pure binary `SOCK_SEQPACKET` wire codec for `SealedProcessSpawner` host/helper IPC.
 *
 * Uses length-bounded primitives without reflection or `kotlinx-serialization` so helper boot and
 * W^X runtime closure stay minimal.
 */
@OptIn(MazewallExperimental::class)
internal object SealedSpawnerProtocol {
    const val MAGIC: Int = 0x4D575350 // "MWSP"
    const val VERSION: Int = 1
    const val MAX_PACKET_BYTES: Int = 256 * 1024
    const val MAX_REPLY_FDS: Int = 5

    const val FD_MASK_STDIN: Int = 1 shl 0
    const val FD_MASK_STDOUT: Int = 1 shl 1
    const val FD_MASK_STDERR: Int = 1 shl 2
    const val FD_MASK_PROXY: Int = 1 shl 3
    const val FD_MASK_EXIT: Int = 1 shl 4

    private const val MAX_LIST_ITEMS = 512
    private const val MAX_STRING_BYTES = 8192

    private const val REQ_SEAL_CATALOG = 1
    private const val REQ_SPAWN = 2
    private const val REQ_SIGNAL = 3
    private const val REQ_SHUTDOWN = 4

    private const val RESP_READY = 101
    private const val RESP_SPAWN_OK = 102
    private const val RESP_ACK = 103
    private const val RESP_ERROR = 104

    private const val SEG_LITERAL = 1
    private const val SEG_ENUM = 2
    private const val SEG_BOUNDED_INT = 3
    private const val SEG_TOKEN = 4
    private const val SEG_SCOPED_PATH = 5

    private const val NET_DENY_ALL = 1
    private const val NET_ALLOW_TCP = 2
    private const val NET_SOCKET_PAIR = 3

    fun encodeRequest(request: SealedSpawnerRequest): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.writeInt(MAGIC)
            out.writeInt(VERSION)
            when (request) {
                is SealedSpawnerRequest.SealCatalog -> encodeSealCatalog(out, request)
                is SealedSpawnerRequest.Spawn -> encodeSpawn(out, request)
                is SealedSpawnerRequest.Signal -> {
                    out.writeByte(REQ_SIGNAL)
                    out.writeLong(request.handleId)
                    out.writeBoolean(request.force)
                }
                SealedSpawnerRequest.Shutdown -> out.writeByte(REQ_SHUTDOWN)
            }
        }
        val bytes = baos.toByteArray()
        require(bytes.size <= MAX_PACKET_BYTES) { "Request packet exceeds $MAX_PACKET_BYTES bytes: ${bytes.size}" }
        return bytes
    }

    fun decodeRequest(bytes: ByteArray): SealedSpawnerRequest =
        withFrameReader(bytes) { input ->
            when (val op = input.readUnsignedByte()) {
                REQ_SEAL_CATALOG -> decodeSealCatalog(input)
                REQ_SPAWN -> decodeSpawn(input)
                REQ_SIGNAL -> SealedSpawnerRequest.Signal(input.readLong(), BoundedWireReader(input).readCanonicalBoolean("signal force"))
                REQ_SHUTDOWN -> SealedSpawnerRequest.Shutdown
                else -> throw IOException("Unknown spawner request opcode: $op")
            }
        }

    fun encodeResponse(response: SealedSpawnerResponse): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.writeInt(MAGIC)
            out.writeInt(VERSION)
            when (response) {
                is SealedSpawnerResponse.Ready -> {
                    out.writeByte(RESP_READY)
                    out.writeInt(response.helperPid)
                    out.writeInt(response.helperPgid)
                    out.writeInt(response.landlockAbi)
                }
                is SealedSpawnerResponse.SpawnOk -> {
                    out.writeByte(RESP_SPAWN_OK)
                    out.writeLong(response.handleId)
                    out.writeInt(response.childPid)
                    out.writeInt(response.fdMask)
                }
                SealedSpawnerResponse.Ack -> out.writeByte(RESP_ACK)
                is SealedSpawnerResponse.Error -> {
                    out.writeByte(RESP_ERROR)
                    out.writeInt(response.code.wireId)
                    writeString(out, response.message)
                }
            }
        }
        val bytes = baos.toByteArray()
        require(bytes.size <= MAX_PACKET_BYTES) { "Response packet exceeds $MAX_PACKET_BYTES bytes: ${bytes.size}" }
        return bytes
    }

    fun decodeResponse(bytes: ByteArray): SealedSpawnerResponse =
        withFrameReader(bytes) { input ->
            when (val op = input.readUnsignedByte()) {
                RESP_READY ->
                    SealedSpawnerResponse.Ready(
                        helperPid = input.readInt(),
                        helperPgid = input.readInt(),
                        landlockAbi = input.readInt(),
                    )
                RESP_SPAWN_OK ->
                    SealedSpawnerResponse.SpawnOk(
                        handleId = input.readLong(),
                        childPid = input.readInt(),
                        fdMask = input.readInt(),
                    )
                RESP_ACK -> SealedSpawnerResponse.Ack
                RESP_ERROR ->
                    SealedSpawnerResponse.Error(
                        code = SpawnerErrorCode.fromWireId(input.readInt()),
                        message = readString(input),
                    )
                else -> throw IOException("Unknown spawner response opcode: $op")
            }
        }

    private fun <T> withFrameReader(
        bytes: ByteArray,
        reader: (DataInputStream) -> T,
    ): T {
        requireWire(bytes.isNotEmpty() && bytes.size <= MAX_PACKET_BYTES) { "Invalid frame length: ${bytes.size}" }
        return try {
            DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                val magic = input.readInt()
                val version = input.readInt()
                requireWire(magic == MAGIC && version == VERSION) {
                    "Invalid spawner frame header (magic=$magic, version=$version)"
                }
                val result = reader(input)
                requireWire(input.read() == -1) { "Trailing bytes after decoded spawner frame" }
                result
            }
        } catch (eof: EOFException) {
            throw IOException("Truncated spawner protocol frame", eof)
        }
    }

    private inline fun requireWire(
        condition: Boolean,
        message: () -> String,
    ) {
        if (!condition) {
            throw IOException(message())
        }
    }

    private fun encodeSealCatalog(
        out: DataOutputStream,
        req: SealedSpawnerRequest.SealCatalog,
    ) {
        out.writeByte(REQ_SEAL_CATALOG)
        out.writeInt(req.hostPid)
        out.writeInt(req.hostPgid)
        out.writeInt(req.maxConcurrentChildren)
        out.writeBoolean(req.probeCanaryPath != null)
        req.probeCanaryPath?.let { writeString(out, it) }
        writeList(out, req.entries) { entry -> encodeEntry(out, entry) }
    }

    private fun decodeSealCatalog(input: DataInputStream): SealedSpawnerRequest.SealCatalog {
        val hostPid = input.readInt()
        val hostPgid = input.readInt()
        val maxConcurrent = input.readInt()
        val hasCanary = BoundedWireReader(input).readCanonicalBoolean("has canary")
        val canaryPath = if (hasCanary) readString(input) else null
        val entries = readList(input) { decodeEntry(input) }
        return SealedSpawnerRequest.SealCatalog(hostPid, hostPgid, maxConcurrent, canaryPath, entries)
    }

    private fun encodeSpawn(
        out: DataOutputStream,
        req: SealedSpawnerRequest.Spawn,
    ) {
        out.writeByte(REQ_SPAWN)
        writeString(out, req.entryId)
        writeStringMap(out, req.slotValues)
    }

    private fun decodeSpawn(input: DataInputStream): SealedSpawnerRequest.Spawn =
        SealedSpawnerRequest.Spawn(
            entryId = readString(input),
            slotValues = readStringMap(input),
        )

    private fun encodeEntry(
        out: DataOutputStream,
        entry: WireCatalogEntry,
    ) {
        writeString(out, entry.entryId)
        writeString(out, entry.executable)
        writeIdentity(out, entry.executableIdentity)
        writeIdentityMap(out, entry.extraExecutables)
        writeList(out, entry.segments) { segment -> encodeSegment(out, segment) }
        writeString(out, entry.workingDir)
        writeList(out, entry.readOnlyPaths) { writeString(out, it) }
        writeList(out, entry.readWritePaths) { writeString(out, it) }
        writeStringMap(out, entry.environment)
        out.writeBoolean(entry.includeSystemLibraries)
        out.writeInt(entry.procAccess.ordinal)
        encodeNetworkPolicy(out, entry.networkPolicy)
        out.writeByte(entry.stdinRedirect.wireId)
        out.writeByte(entry.stdoutRedirect.wireId)
        out.writeByte(entry.stderrRedirect.wireId)
        out.writeBoolean(entry.redirectErrorStream)
        out.writeLong(validateSealedSpawnerDurationMillis(entry.maxDurationMillis))
        out.writeBoolean(entry.denyChildProcessFork)
    }

    private fun decodeEntry(input: DataInputStream): WireCatalogEntry =
        WireCatalogEntry(
            entryId = readString(input),
            executable = readString(input),
            executableIdentity = readIdentity(input),
            extraExecutables = readIdentityMap(input),
            segments = readList(input) { decodeSegment(input) },
            workingDir = readString(input),
            readOnlyPaths = readList(input) { readString(input) },
            readWritePaths = readList(input) { readString(input) },
            environment = readStringMap(input),
            includeSystemLibraries = BoundedWireReader(input).readCanonicalBoolean("includeSystemLibraries"),
            procAccess = decodeProcAccess(input.readInt()),
            networkPolicy = decodeNetworkPolicy(input),
            stdinRedirect = RedirectWireKind.fromWireId(input.readUnsignedByte()),
            stdoutRedirect = RedirectWireKind.fromWireId(input.readUnsignedByte()),
            stderrRedirect = RedirectWireKind.fromWireId(input.readUnsignedByte()),
            redirectErrorStream = BoundedWireReader(input).readCanonicalBoolean("redirectErrorStream"),
            maxDurationMillis = validateSealedSpawnerDurationMillis(input.readLong()),
            denyChildProcessFork = BoundedWireReader(input).readCanonicalBoolean("denyChildProcessFork"),
        )

    private fun encodeSegment(
        out: DataOutputStream,
        segment: ArgSegment,
    ) {
        when (segment) {
            is ArgSegment.Literal -> {
                out.writeByte(SEG_LITERAL)
                writeString(out, segment.value)
            }
            is ArgSegment.Slot -> encodeSlot(out, segment.slot)
        }
    }

    private fun encodeSlot(
        out: DataOutputStream,
        slot: ArgSlot,
    ) {
        when (slot) {
            is ArgSlot.EnumChoice -> {
                out.writeByte(SEG_ENUM)
                writeString(out, slot.name)
                writeList(out, slot.allowed.toList()) { writeString(out, it) }
            }
            is ArgSlot.BoundedInt -> {
                out.writeByte(SEG_BOUNDED_INT)
                writeString(out, slot.name)
                out.writeLong(slot.min)
                out.writeLong(slot.max)
            }
            is ArgSlot.Token -> {
                out.writeByte(SEG_TOKEN)
                writeString(out, slot.name)
                writeString(out, slot.pattern)
                out.writeInt(slot.maxLength)
            }
            is ArgSlot.ScopedPath -> {
                out.writeByte(SEG_SCOPED_PATH)
                writeString(out, slot.name)
                writeString(out, slot.root.toString())
                out.writeBoolean(slot.writable)
            }
        }
    }

    private fun decodeSegment(input: DataInputStream): ArgSegment =
        when (val kind = input.readUnsignedByte()) {
            SEG_LITERAL -> ArgSegment.Literal(readString(input))
            SEG_ENUM -> {
                val name = readString(input)
                val rawList = readList(input) { readString(input) }
                val allowedSet = rawList.toSet()
                requireWire(allowedSet.size == rawList.size) { "Duplicate enum choice in wire slot" }
                ArgSegment.Slot(
                    ArgSlot.EnumChoice(
                        name = name,
                        allowed = allowedSet,
                    ),
                )
            }
            SEG_BOUNDED_INT ->
                ArgSegment.Slot(
                    ArgSlot.BoundedInt(
                        name = readString(input),
                        min = input.readLong(),
                        max = input.readLong(),
                    ),
                )
            SEG_TOKEN ->
                ArgSegment.Slot(
                    ArgSlot.Token(
                        name = readString(input),
                        pattern = readString(input),
                        maxLength = input.readInt(),
                    ),
                )
            SEG_SCOPED_PATH -> {
                val name = readString(input)
                val rawRoot = readString(input)
                val root = Path.of(rawRoot)
                requireWire(root.toString() == rawRoot) { "Noncanonical scoped path root: $rawRoot" }
                ArgSegment.Slot(
                    ArgSlot.ScopedPath(
                        name = name,
                        root = root,
                        writable = BoundedWireReader(input).readCanonicalBoolean("scoped path writable"),
                    ),
                )
            }
            else -> throw IOException("Unknown ArgSegment kind: $kind")
        }

    private fun encodeNetworkPolicy(
        out: DataOutputStream,
        policy: ProcessNetworkPolicy,
    ) {
        when (policy) {
            ProcessNetworkPolicy.DenyAll -> out.writeByte(NET_DENY_ALL)
            is ProcessNetworkPolicy.AllowTcpConnect -> {
                out.writeByte(NET_ALLOW_TCP)
                writeList(out, policy.ports.sorted()) { out.writeInt(it) }
            }
            ProcessNetworkPolicy.PreConnectedProxy.SocketPair -> out.writeByte(NET_SOCKET_PAIR)
            is ProcessNetworkPolicy.PreConnectedProxy.UnixSocket,
            ProcessNetworkPolicy.Unrestricted,
            -> throw IllegalArgumentException("Unsupported network policy in sealed catalog: $policy")
        }
    }

    private fun decodeNetworkPolicy(input: DataInputStream): ProcessNetworkPolicy =
        when (val kind = input.readUnsignedByte()) {
            NET_DENY_ALL -> ProcessNetworkPolicy.DenyAll
            NET_ALLOW_TCP -> {
                val rawPorts = readList(input) { input.readInt() }
                val canonicalPorts = rawPorts.distinct().sorted()
                requireWire(rawPorts == canonicalPorts) { "Noncanonical TCP port list" }
                ProcessNetworkPolicy.AllowTcpConnect(canonicalPorts.toSet())
            }
            NET_SOCKET_PAIR -> ProcessNetworkPolicy.PreConnectedProxy.SocketPair
            else -> throw IOException("Unknown network policy wire kind: $kind")
        }

    private fun decodeProcAccess(ordinal: Int): ProcAccess = ProcAccess.entries.getOrNull(ordinal) ?: throw IOException("Invalid ProcAccess ordinal: $ordinal")

    private fun writeIdentity(
        out: DataOutputStream,
        id: FileIdentity,
    ) {
        out.writeLong(id.device)
        out.writeLong(id.inode)
    }

    private fun readIdentity(input: DataInputStream): FileIdentity = FileIdentity(input.readLong(), input.readLong())

    private fun writeIdentityMap(
        out: DataOutputStream,
        map: Map<String, FileIdentity>,
    ) {
        writeBoundedSize(out, map.size)
        map.forEach { (k, v) ->
            writeString(out, k)
            writeIdentity(out, v)
        }
    }

    private fun readIdentityMap(input: DataInputStream): Map<String, FileIdentity> {
        val count = readBoundedSize(input)
        val map = LinkedHashMap<String, FileIdentity>(count)
        repeat(count) {
            val key = readString(input)
            val identity = readIdentity(input)
            if (map.put(key, identity) != null) throw IOException("Duplicate key in wire identity map")
        }
        return map
    }

    private fun writeStringMap(
        out: DataOutputStream,
        map: Map<String, String>,
    ) {
        BoundedWireWriter(out).writeStringMap(map, MAX_LIST_ITEMS, MAX_STRING_BYTES, "wire map")
    }

    private fun readStringMap(input: DataInputStream): Map<String, String> = BoundedWireReader(input).readStringMap(MAX_LIST_ITEMS, MAX_STRING_BYTES, "wire map")

    private inline fun <T> writeList(
        out: DataOutputStream,
        items: List<T>,
        writer: (T) -> Unit,
    ) {
        BoundedWireWriter(out).writeList(items, MAX_LIST_ITEMS, "collection") { _, item -> writer(item) }
    }

    private inline fun <T> readList(
        input: DataInputStream,
        reader: () -> T,
    ): List<T> = BoundedWireReader(input).readList(MAX_LIST_ITEMS, "wire collection") { reader() }

    private fun writeBoundedSize(
        out: DataOutputStream,
        size: Int,
    ) {
        BoundedWireWriter(out).writeBoundedSize(size, MAX_LIST_ITEMS, "Collection")
    }

    private fun readBoundedSize(input: DataInputStream): Int = BoundedWireReader(input).readBoundedInt(0..MAX_LIST_ITEMS, "wire collection size")

    private fun writeString(
        out: DataOutputStream,
        value: String,
    ) {
        BoundedWireWriter(out).writeUtf8(value, MAX_STRING_BYTES, "String")
    }

    private fun readString(input: DataInputStream): String = BoundedWireReader(input).readUtf8(MAX_STRING_BYTES, "wire string")
}
