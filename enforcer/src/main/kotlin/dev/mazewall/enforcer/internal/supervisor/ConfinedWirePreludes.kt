package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.execution.HelperBinding
import dev.mazewall.platform.engine.WorkerOwner
import dev.mazewall.platform.lifecycle.Pid
import java.nio.ByteBuffer
import java.util.HexFormat

internal object ConfinedWirePreludes {
    const val CONTROL_MAGIC: Int = 0xe4
    const val LIVE_MAGIC: Int = 0xe5
    const val LIVE_VERSION: Int = 1
    const val LIVE_DIGEST_BYTES: Int = 32
    const val LIVE_PAYLOAD_BYTES: Int = 148
    const val LIVE_FRAME_BYTES: Int = 1 + LIVE_PAYLOAD_BYTES

    val CONTROL_MARKER: Byte = CONTROL_MAGIC.toByte()
    val LIVE_MARKER: Byte = LIVE_MAGIC.toByte()

    internal class DecodedLivePrelude(
        val binding: ConfinedBinding,
        val tid: Int,
        val installation: Long,
        val worker: Long,
        val serial: Long,
    )

    fun controlFrame(): ByteArray = byteArrayOf(CONTROL_MARKER)

    fun encodeLivePrelude(
        binding: ConfinedBinding,
        worker: WorkerOwner,
        admittedIndex: Int,
    ): ByteArray {
        val owner = binding.owner
        val hex = HexFormat.of()
        return ByteBuffer
            .allocate(LIVE_FRAME_BYTES)
            .put(LIVE_MARKER)
            .putInt(LIVE_VERSION)
            .putInt(owner.ownerPid.value)
            .putLong(owner.ownerStartTicks)
            .putLong(owner.domainGeneration)
            .put(hex.parseHex(owner.resourceGeneration))
            .put(hex.parseHex(owner.policyDigest))
            .put(hex.parseHex(binding.manifestDigest))
            .putInt(worker.tid.value)
            .putLong(worker.owner.installation.value)
            .putLong(worker.worker.value)
            .putLong((admittedIndex + 1).toLong())
            .array()
    }

    fun decodeLivePrelude(payload: ByteArray): DecodedLivePrelude {
        val input = ByteBuffer.wrap(payload)
        check(input.int == LIVE_VERSION) { "Unsupported Live prelude version" }
        val pid = Pid(input.int)
        val start = input.long
        val generation = input.long
        val hex = HexFormat.of()
        val resource = hex.formatHex(ByteArray(LIVE_DIGEST_BYTES).also(input::get))
        val policy = hex.formatHex(ByteArray(LIVE_DIGEST_BYTES).also(input::get))
        val manifest = hex.formatHex(ByteArray(LIVE_DIGEST_BYTES).also(input::get))
        val tid = input.int
        val installation = input.long
        val worker = input.long
        val serial = input.long
        check(tid > 0 && installation > 0 && worker > 0 && serial > 0 && !input.hasRemaining()) { "Malformed Live prelude" }
        val requested = ConfinedBinding(HelperBinding(pid, start, generation, resource, policy), manifest)
        return DecodedLivePrelude(requested, tid, installation, worker, serial)
    }
}
