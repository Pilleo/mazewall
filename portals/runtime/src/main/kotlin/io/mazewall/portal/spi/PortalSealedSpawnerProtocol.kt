package io.mazewall.portal.spi

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.socket.BoundedWireReader
import io.mazewall.platform.socket.BoundedWireWriter
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/** Pinned Linux `(st_dev, st_ino)` identity for a regular non-symlink file. */
@MazewallInternal
public data class PortalFilePin(
    public val device: Long,
    public val inode: Long,
) {
    @MazewallInternal
    public companion object {
        private const val UNIX_IDENTITY_ATTRS = "unix:mode,dev,ino"

        public fun capture(path: Path): PortalFilePin {
            val attrs = Files.readAttributes(path, UNIX_IDENTITY_ATTRS, LinkOption.NOFOLLOW_LINKS)
            val mode = (attrs.getValue("mode") as Number).toInt()
            require((mode and NativeConstants.S_IFMT) == NativeConstants.S_IFREG) {
                "Portal sealed spawner requires regular non-symlink file: $path"
            }
            return PortalFilePin(
                device = (attrs.getValue("dev") as Number).toLong(),
                inode = (attrs.getValue("ino") as Number).toLong(),
            )
        }

        public fun verifyUnchanged(
            path: Path,
            expected: PortalFilePin,
        ) {
            val actual = capture(path)
            check(actual == expected) {
                "Portal sealed file identity changed since seal for $path (expected=$expected, actual=$actual)"
            }
        }
    }
}

/** Observed kernel `SO_PEERCRED` tuple exposed to `:portals:worker` without widening `:platform` exports. */
@MazewallInternal
public data class PortalPeerCred(
    public val pid: Long,
    public val uid: Long,
    public val gid: Long,
)

/** One received `SOCK_SEQPACKET` packet and its owned `SCM_RIGHTS` descriptors. */
@MazewallInternal
public class PortalSeqpacketPacket(
    public val payload: ByteArray,
    public val descriptors: List<FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>>,
)

/** JPMS bridge exposing `:platform`'s `SeqpacketSocket` and `UnixPeerCredentials` to `:portals:worker`. */
@MazewallInternal
public object PortalSeqpacketBridge {
    public const val MAX_PACKET_FDS: Int = SeqpacketSocket.MAX_PACKET_FDS

    public fun createSeqpacketPair(
        engine: NativeEngine,
    ): Pair<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>> =
        SeqpacketSocket.createPair(engine)

    public fun createStreamPair(
        engine: NativeEngine,
    ): Pair<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>> =
        SeqpacketSocket.createStreamPair(engine)

    public fun adoptInheritedSeqpacket(
        engine: NativeEngine,
        rawFd: Int,
        minDupFd: Int,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = SeqpacketSocket.adoptInherited(engine, rawFd, minDupFd)

    public fun adoptInheritedStream(
        engine: NativeEngine,
        rawFd: Int,
        minDupFd: Int,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = SeqpacketSocket.adoptInheritedStream(engine, rawFd, minDupFd)

    public fun writePacket(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        payload: ByteArray,
    ) {
        SeqpacketSocket.writePacket(engine, socket, payload)
    }

    public fun sendPacket(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        payload: ByteArray,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>> = emptyList(),
    ) {
        SeqpacketSocket.sendPacket(engine, socket, payload, descriptors)
    }

    public fun recvPacket(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        maxPayloadBytes: Int,
        maxFds: Int = MAX_PACKET_FDS,
        rejectAnyAncillary: Boolean = false,
    ): PortalSeqpacketPacket? =
        SeqpacketSocket
            .recvPacket(engine, socket, maxPayloadBytes, maxFds, rejectAnyAncillary)
            ?.let { PortalSeqpacketPacket(it.payload, it.descriptors) }

    public fun observePeerCredentials(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
    ): PortalPeerCred {
        val creds = UnixPeerCredentials.observe(engine, socket)
        return PortalPeerCred(pid = creds.pid, uid = creds.uid, gid = creds.gid)
    }

    /**
     * Verifies `SO_PEERCRED` against [expectedPid] and the kernel's `geteuid(2)`/`getegid(2)`
     * rather than `/proc/self` ownership (which becomes `0:0` after `PR_SET_DUMPABLE = 0`).
     */
    public fun verifyPeerCredentials(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        expectedPid: Long,
    ) {
        val peer = UnixPeerCredentials.observe(engine, socket)
        val arch = io.mazewall.platform.syscall.Arch
            .current()
        val selfUid = engine.raw.syscall(arch[io.mazewall.platform.syscall.Syscall.GETEUID].toLong()).getOrThrow("geteuid")
        val selfGid = engine.raw.syscall(arch[io.mazewall.platform.syscall.Syscall.GETEGID].toLong()).getOrThrow("getegid")
        check(peer.pid == expectedPid && peer.uid == selfUid && peer.gid == selfGid) {
            "Unexpected control socket peer credentials: pid=${peer.pid} uid=${peer.uid} gid=${peer.gid} " +
                "(expected pid=$expectedPid uid=$selfUid gid=$selfGid)"
        }
    }
}

@MazewallInternal
public enum class PortalSpawnerErrorCode(
    public val wireId: Int,
) {
    INVALID_STATE(1),
    UNKNOWN_GROUP(2),
    INVALID_ARGUMENT(3),
    CAPACITY_EXCEEDED(4),
    INTEGRITY_FAILURE(5),
    SPAWN_FAILED(6),
    UNKNOWN_HANDLE(7),
    ;

    @MazewallInternal
    public companion object {
        public fun fromWireId(id: Int): PortalSpawnerErrorCode = entries.firstOrNull { it.wireId == id } ?: throw IOException("Unknown portal spawner error code: $id")
    }
}

/** Sealed catalog entry pinning Java classpath/bundle paths and immutable launch settings per group. */
@MazewallInternal
public data class PortalSealedGroupEntry(
    public val groupId: String,
    public val modulePath: List<String>,
    public val modulePathPins: List<PortalFilePin>,
    public val guestClasspath: List<String>,
    public val guestClasspathPins: List<PortalFilePin>,
    public val workerBundle: String?,
    public val workerBundlePin: PortalFilePin?,
    public val workingDir: String,
    public val maxHeapBytes: Long,
    public val maxOpenFiles: Int?,
    public val maxConcurrency: Int,
    public val activeProcessorCount: Int?,
    public val cgroupRoot: String?,
    public val memoryMaxBytes: Long?,
    public val cpuQuotaMicros: Long?,
    public val cpuPeriodMicros: Long?,
    public val maxTasks: Int?,
    public val environment: Map<String, String>,
    public val extraJvmArgs: List<String>,
    public val allowScratchFsWrites: Boolean = false,
    public val passWorkerGroup: Boolean = workerBundle != null,
    public val rawHandlerClassName: String? = null,
    public val runtimeContractClassName: String? = null,
    public val runtimeImplClassName: String? = null,
    public val runtimeSchemaFingerprint: String? = null,
) {
    init {
        require(GROUP_ID_REGEX.matches(groupId)) { "Invalid sealed portal groupId: '$groupId'" }
        require(modulePath.isNotEmpty() && modulePath.size == modulePathPins.size) { "modulePath and pins mismatch" }
        require(guestClasspath.size == guestClasspathPins.size) { "guestClasspath and pins mismatch" }
        require((workerBundle == null) == (workerBundlePin == null)) { "workerBundle and pin mismatch" }
        require(maxHeapBytes > 0L) { "maxHeapBytes must be positive" }
        require(maxOpenFiles == null || maxOpenFiles > 0) { "maxOpenFiles must be positive" }
        require(maxConcurrency >= 1) { "maxConcurrency must be >= 1" }
        require(activeProcessorCount == null || activeProcessorCount > 0) { "activeProcessorCount must be positive" }
        require((cpuQuotaMicros == null) == (cpuPeriodMicros == null)) { "cpuQuotaMicros and cpuPeriodMicros must be paired" }
    }

    @MazewallInternal
    public companion object {
        private val GROUP_ID_REGEX = Regex("^[A-Za-z0-9._-]{1,64}$")
    }
}

@MazewallInternal
public sealed interface PortalSealedSpawnerRequest {
    @MazewallInternal
    public data class Seal(
        public val hostPid: Int,
        public val hostPgid: Int,
        public val javaExecutable: String,
        public val javaExecutablePin: PortalFilePin,
        public val javaHome: String,
        public val maxConcurrentWorkers: Int,
        public val groups: List<PortalSealedGroupEntry>,
    ) : PortalSealedSpawnerRequest

    @MazewallInternal
    public data class SpawnWorker(
        public val groupId: String,
        public val parentSession: String,
        public val startupTimeoutMs: Long,
        public val launchContractArg: String,
        public val workerGeneration: String,
    ) : PortalSealedSpawnerRequest

    @MazewallInternal
    public data class TerminateWorker(
        public val handleId: Long,
        public val force: Boolean,
    ) : PortalSealedSpawnerRequest

    @MazewallInternal
    public data class WorkerStatus(
        public val handleId: Long,
    ) : PortalSealedSpawnerRequest

    @MazewallInternal
    public data object Shutdown : PortalSealedSpawnerRequest
}

@MazewallInternal
public sealed interface PortalSealedSpawnerResponse {
    @MazewallInternal
    public data class Ready(
        public val helperPid: Int,
        public val helperPgid: Int,
        public val landlockAbi: Int,
    ) : PortalSealedSpawnerResponse

    @MazewallInternal
    public data class Spawned(
        public val handleId: Long,
        public val workerPid: Int,
        public val landlockAbi: Int,
    ) : PortalSealedSpawnerResponse

    @MazewallInternal
    public data class Status(
        public val alive: Boolean,
        public val exitCode: Int?,
    ) : PortalSealedSpawnerResponse

    @MazewallInternal
    public data object Ack : PortalSealedSpawnerResponse

    @MazewallInternal
    public data class Error(
        public val code: PortalSpawnerErrorCode,
        public val message: String,
    ) : PortalSealedSpawnerResponse
}

/**
 * Bounded binary `SOCK_SEQPACKET` wire codec for [PortalSealedSpawnerMain] IPC.
 */
@MazewallInternal
public object PortalSealedSpawnerProtocol {
    public const val MAGIC: Int = 0x4D575053 // "MWPS"
    public const val VERSION: Int = 1
    public const val MAX_PACKET_BYTES: Int = 256 * 1024
    public const val MAX_REPLY_FDS: Int = 1
    public const val MAX_GROUPS: Int = 64
    public const val MAX_LIST_ITEMS: Int = 128
    public const val MAX_STRING_BYTES: Int = 8192

    private const val REQ_SEAL = 1
    private const val REQ_SPAWN_WORKER = 2
    private const val REQ_TERMINATE_WORKER = 3
    private const val REQ_WORKER_STATUS = 4
    private const val REQ_SHUTDOWN = 5

    private const val RESP_READY = 101
    private const val RESP_SPAWNED = 102
    private const val RESP_STATUS = 103
    private const val RESP_ACK = 104
    private const val RESP_ERROR = 105

    public fun encodeRequest(request: PortalSealedSpawnerRequest): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.writeInt(MAGIC)
            out.writeInt(VERSION)
            when (request) {
                is PortalSealedSpawnerRequest.Seal -> encodeSeal(out, request)
                is PortalSealedSpawnerRequest.SpawnWorker -> encodeSpawnWorker(out, request)
                is PortalSealedSpawnerRequest.TerminateWorker -> {
                    out.writeByte(REQ_TERMINATE_WORKER)
                    out.writeLong(request.handleId)
                    out.writeBoolean(request.force)
                }
                is PortalSealedSpawnerRequest.WorkerStatus -> {
                    out.writeByte(REQ_WORKER_STATUS)
                    out.writeLong(request.handleId)
                }
                PortalSealedSpawnerRequest.Shutdown -> out.writeByte(REQ_SHUTDOWN)
            }
        }
        return checkPacketSize(baos.toByteArray(), "Request")
    }

    public fun decodeRequest(bytes: ByteArray): PortalSealedSpawnerRequest =
        withFrameReader(bytes) { input ->
            when (val op = input.readUnsignedByte()) {
                REQ_SEAL -> decodeSeal(input)
                REQ_SPAWN_WORKER -> decodeSpawnWorker(input)
                REQ_TERMINATE_WORKER ->
                    PortalSealedSpawnerRequest.TerminateWorker(
                        handleId = input.readLong(),
                        force = BoundedWireReader(input).readCanonicalBoolean("terminate force"),
                    )
                REQ_WORKER_STATUS -> PortalSealedSpawnerRequest.WorkerStatus(input.readLong())
                REQ_SHUTDOWN -> PortalSealedSpawnerRequest.Shutdown
                else -> throw IOException("Unknown portal spawner request opcode: $op")
            }
        }

    public fun encodeResponse(response: PortalSealedSpawnerResponse): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { out ->
            out.writeInt(MAGIC)
            out.writeInt(VERSION)
            when (response) {
                is PortalSealedSpawnerResponse.Ready -> {
                    out.writeByte(RESP_READY)
                    out.writeInt(response.helperPid)
                    out.writeInt(response.helperPgid)
                    out.writeInt(response.landlockAbi)
                }
                is PortalSealedSpawnerResponse.Spawned -> {
                    out.writeByte(RESP_SPAWNED)
                    out.writeLong(response.handleId)
                    out.writeInt(response.workerPid)
                    out.writeInt(response.landlockAbi)
                }
                is PortalSealedSpawnerResponse.Status -> {
                    out.writeByte(RESP_STATUS)
                    out.writeBoolean(response.alive)
                    writeOptionalInt(out, response.exitCode)
                }
                PortalSealedSpawnerResponse.Ack -> out.writeByte(RESP_ACK)
                is PortalSealedSpawnerResponse.Error -> {
                    out.writeByte(RESP_ERROR)
                    out.writeInt(response.code.wireId)
                    writeString(out, response.message)
                }
            }
        }
        return checkPacketSize(baos.toByteArray(), "Response")
    }

    public fun decodeResponse(bytes: ByteArray): PortalSealedSpawnerResponse =
        withFrameReader(bytes) { input ->
            when (val op = input.readUnsignedByte()) {
                RESP_READY ->
                    PortalSealedSpawnerResponse.Ready(
                        helperPid = input.readInt(),
                        helperPgid = input.readInt(),
                        landlockAbi = input.readInt(),
                    )
                RESP_SPAWNED ->
                    PortalSealedSpawnerResponse.Spawned(
                        handleId = input.readLong(),
                        workerPid = input.readInt(),
                        landlockAbi = input.readInt(),
                    )
                RESP_STATUS ->
                    PortalSealedSpawnerResponse.Status(
                        alive = BoundedWireReader(input).readCanonicalBoolean("worker alive"),
                        exitCode = readOptionalInt(input),
                    )
                RESP_ACK -> PortalSealedSpawnerResponse.Ack
                RESP_ERROR ->
                    PortalSealedSpawnerResponse.Error(
                        code = PortalSpawnerErrorCode.fromWireId(input.readInt()),
                        message = readString(input),
                    )
                else -> throw IOException("Unknown portal spawner response opcode: $op")
            }
        }

    private fun checkPacketSize(
        bytes: ByteArray,
        label: String,
    ): ByteArray {
        require(bytes.size <= MAX_PACKET_BYTES) { "$label packet exceeds $MAX_PACKET_BYTES bytes: ${bytes.size}" }
        return bytes
    }

    private fun frameError(message: String): Nothing = throw IOException(message)

    private fun <T> withFrameReader(
        bytes: ByteArray,
        reader: (DataInputStream) -> T,
    ): T {
        if (bytes.isEmpty() || bytes.size > MAX_PACKET_BYTES) {
            frameError("Invalid portal spawner frame length: ${bytes.size}")
        }
        return try {
            DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                val magic = input.readInt()
                val version = input.readInt()
                if (magic != MAGIC || version != VERSION) {
                    frameError("Invalid portal spawner header (magic=$magic, version=$version)")
                }
                val result = reader(input)
                if (input.read() != -1) {
                    frameError("Trailing bytes after decoded portal spawner frame")
                }
                result
            }
        } catch (eof: EOFException) {
            throw IOException("Truncated portal spawner frame", eof)
        }
    }

    private fun encodeSeal(
        out: DataOutputStream,
        req: PortalSealedSpawnerRequest.Seal,
    ) {
        out.writeByte(REQ_SEAL)
        out.writeInt(req.hostPid)
        out.writeInt(req.hostPgid)
        writeString(out, req.javaExecutable)
        writePin(out, req.javaExecutablePin)
        writeString(out, req.javaHome)
        out.writeInt(req.maxConcurrentWorkers)
        BoundedWireWriter(out).writeList(req.groups, MAX_GROUPS, "groups") { _, entry -> encodeGroup(out, entry) }
    }

    private fun decodeSeal(input: DataInputStream): PortalSealedSpawnerRequest.Seal =
        PortalSealedSpawnerRequest.Seal(
            hostPid = input.readInt(),
            hostPgid = input.readInt(),
            javaExecutable = readString(input),
            javaExecutablePin = readPin(input),
            javaHome = readString(input),
            maxConcurrentWorkers = input.readInt(),
            groups = BoundedWireReader(input).readList(MAX_GROUPS, "groups") { decodeGroup(input) },
        )

    private fun encodeSpawnWorker(
        out: DataOutputStream,
        req: PortalSealedSpawnerRequest.SpawnWorker,
    ) {
        out.writeByte(REQ_SPAWN_WORKER)
        writeString(out, req.groupId)
        writeString(out, req.parentSession)
        out.writeLong(req.startupTimeoutMs)
        writeString(out, req.launchContractArg)
        writeString(out, req.workerGeneration)
    }

    private fun decodeSpawnWorker(input: DataInputStream): PortalSealedSpawnerRequest.SpawnWorker =
        PortalSealedSpawnerRequest.SpawnWorker(
            groupId = readString(input),
            parentSession = readString(input),
            startupTimeoutMs = input.readLong(),
            launchContractArg = readString(input),
            workerGeneration = readString(input),
        )

    private fun encodeGroup(
        out: DataOutputStream,
        entry: PortalSealedGroupEntry,
    ) {
        writeString(out, entry.groupId)
        writeStringList(out, entry.modulePath)
        writePinList(out, entry.modulePathPins)
        writeStringList(out, entry.guestClasspath)
        writePinList(out, entry.guestClasspathPins)
        writeOptionalString(out, entry.workerBundle)
        writeOptionalPin(out, entry.workerBundlePin)
        writeString(out, entry.workingDir)
        out.writeLong(entry.maxHeapBytes)
        writeOptionalInt(out, entry.maxOpenFiles)
        out.writeInt(entry.maxConcurrency)
        writeOptionalInt(out, entry.activeProcessorCount)
        writeOptionalString(out, entry.cgroupRoot)
        writeOptionalLong(out, entry.memoryMaxBytes)
        writeOptionalLong(out, entry.cpuQuotaMicros)
        writeOptionalLong(out, entry.cpuPeriodMicros)
        writeOptionalInt(out, entry.maxTasks)
        BoundedWireWriter(out).writeStringMap(entry.environment, MAX_LIST_ITEMS, MAX_STRING_BYTES, "environment")
        writeStringList(out, entry.extraJvmArgs)
        out.writeBoolean(entry.allowScratchFsWrites)
        out.writeBoolean(entry.passWorkerGroup)
        writeOptionalString(out, entry.rawHandlerClassName)
        writeOptionalString(out, entry.runtimeContractClassName)
        writeOptionalString(out, entry.runtimeImplClassName)
        writeOptionalString(out, entry.runtimeSchemaFingerprint)
    }

    private fun decodeGroup(input: DataInputStream): PortalSealedGroupEntry =
        PortalSealedGroupEntry(
            groupId = readString(input),
            modulePath = readStringList(input),
            modulePathPins = readPinList(input),
            guestClasspath = readStringList(input),
            guestClasspathPins = readPinList(input),
            workerBundle = readOptionalString(input),
            workerBundlePin = readOptionalPin(input),
            workingDir = readString(input),
            maxHeapBytes = input.readLong(),
            maxOpenFiles = readOptionalInt(input),
            maxConcurrency = input.readInt(),
            activeProcessorCount = readOptionalInt(input),
            cgroupRoot = readOptionalString(input),
            memoryMaxBytes = readOptionalLong(input),
            cpuQuotaMicros = readOptionalLong(input),
            cpuPeriodMicros = readOptionalLong(input),
            maxTasks = readOptionalInt(input),
            environment = BoundedWireReader(input).readStringMap(MAX_LIST_ITEMS, MAX_STRING_BYTES, "environment"),
            extraJvmArgs = readStringList(input),
            allowScratchFsWrites = BoundedWireReader(input).readCanonicalBoolean("allowScratchFsWrites"),
            passWorkerGroup = BoundedWireReader(input).readCanonicalBoolean("passWorkerGroup"),
            rawHandlerClassName = readOptionalString(input),
            runtimeContractClassName = readOptionalString(input),
            runtimeImplClassName = readOptionalString(input),
            runtimeSchemaFingerprint = readOptionalString(input),
        )

    private fun writePin(
        out: DataOutputStream,
        pin: PortalFilePin,
    ) {
        out.writeLong(pin.device)
        out.writeLong(pin.inode)
    }

    private fun readPin(input: DataInputStream): PortalFilePin = PortalFilePin(input.readLong(), input.readLong())

    private fun writeOptionalPin(
        out: DataOutputStream,
        pin: PortalFilePin?,
    ) {
        out.writeBoolean(pin != null)
        pin?.let { writePin(out, it) }
    }

    private fun readOptionalPin(input: DataInputStream): PortalFilePin? = if (BoundedWireReader(input).readCanonicalBoolean("optional pin")) readPin(input) else null

    private fun writePinList(
        out: DataOutputStream,
        pins: List<PortalFilePin>,
    ) {
        BoundedWireWriter(out).writeList(pins, MAX_LIST_ITEMS, "pins") { _, pin -> writePin(out, pin) }
    }

    private fun readPinList(input: DataInputStream): List<PortalFilePin> = BoundedWireReader(input).readList(MAX_LIST_ITEMS, "pins") { readPin(input) }

    private fun writeStringList(
        out: DataOutputStream,
        values: List<String>,
    ) {
        BoundedWireWriter(out).writeList(values, MAX_LIST_ITEMS, "strings") { _, value -> writeString(out, value) }
    }

    private fun readStringList(input: DataInputStream): List<String> = BoundedWireReader(input).readList(MAX_LIST_ITEMS, "strings") { readString(input) }

    private fun writeString(
        out: DataOutputStream,
        value: String,
    ) {
        BoundedWireWriter(out).writeUtf8(value, MAX_STRING_BYTES, "string")
    }

    private fun readString(input: DataInputStream): String = BoundedWireReader(input).readUtf8(MAX_STRING_BYTES, "string")

    private fun writeOptionalString(
        out: DataOutputStream,
        value: String?,
    ) {
        out.writeBoolean(value != null)
        value?.let { writeString(out, it) }
    }

    private fun readOptionalString(input: DataInputStream): String? = if (BoundedWireReader(input).readCanonicalBoolean("optional string")) readString(input) else null

    private fun writeOptionalInt(
        out: DataOutputStream,
        value: Int?,
    ) {
        out.writeBoolean(value != null)
        value?.let(out::writeInt)
    }

    private fun readOptionalInt(input: DataInputStream): Int? = if (BoundedWireReader(input).readCanonicalBoolean("optional int")) input.readInt() else null

    private fun writeOptionalLong(
        out: DataOutputStream,
        value: Long?,
    ) {
        out.writeBoolean(value != null)
        value?.let(out::writeLong)
    }

    private fun readOptionalLong(input: DataInputStream): Long? = if (BoundedWireReader(input).readCanonicalBoolean("optional long")) input.readLong() else null
}
