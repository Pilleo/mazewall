package dev.mazewall.portal.internal
import dev.mazewall.portal.spi.AsciiRecordCodec
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.wire.PortalMethod
import java.util.UUID

/** Service-authenticated ownership receipt returned with exactly one worker channel. */
internal data class PortalIsolatedLaunchReceipt(
    val launchId: UUID,
    val brokerVisiblePid: Long,
    val workerPid: Long,
    val generation: PortalWorkerGeneration,
    val requestDigest: String,
) {
    init {
        require(brokerVisiblePid > 0) { "invalid broker-visible worker PID" }
        require(workerPid > 0) { "invalid worker-local PID" }
        require(requestDigest.matches(DIGEST)) { "invalid isolated launch request digest" }
        require(listOf(generation.inputs, generation.manifests, generation.runtime).all { it.matches(DIGEST) }) {
            "invalid isolated launch generation"
        }
    }

    val identity: PortalIsolatedLaunchIdentity
        get() = PortalIsolatedLaunchIdentity(launchId, brokerVisiblePid)

    fun encode(): ByteArray =
        AsciiRecordCodec.encode {
            AsciiRecordCodec.appendField(this, "format", 2)
            AsciiRecordCodec.appendField(this, "launchId", launchId)
            AsciiRecordCodec.appendField(this, "brokerVisiblePid", brokerVisiblePid)
            AsciiRecordCodec.appendField(this, "workerPid", workerPid)
            AsciiRecordCodec.appendField(this, "inputs", generation.inputs)
            AsciiRecordCodec.appendField(this, "manifests", generation.manifests)
            AsciiRecordCodec.appendField(this, "runtime", generation.runtime)
            AsciiRecordCodec.appendField(this, "request", requestDigest)
        }

    companion object {
        val METHOD: PortalMethod = PortalInternalMethods.ISOLATED_LAUNCH_RECEIPT

        private val DIGEST = Regex("[0-9a-f]{64}")
        private val KEYS = listOf("format", "launchId", "brokerVisiblePid", "workerPid", "inputs", "manifests", "runtime", "request")

        fun decode(
            bytes: ByteArray,
            expectedRequest: PortalIsolatedLaunchRequest,
        ): PortalIsolatedLaunchReceipt {
            require(bytes.size <= MAX_BYTES && bytes.isNotEmpty()) { "invalid isolated launch receipt size" }
            val fields = AsciiRecordCodec.decodeLines(bytes, "isolated launch receipt")
            val values = AsciiRecordCodec.decodeFieldValues(fields, KEYS, "isolated launch receipt")
            require(values[0] == "2") { "unsupported isolated launch receipt format" }
            val receipt =
                PortalIsolatedLaunchReceipt(
                    launchId = AsciiRecordCodec.decodeUuid(values[1], "isolated launch"),
                    brokerVisiblePid = AsciiRecordCodec.decodePositivePid(values[2], "isolated launch PID"),
                    workerPid = AsciiRecordCodec.decodePositivePid(values[3], "isolated launch PID"),
                    generation = PortalWorkerGeneration(values[4], values[5], values[6]),
                    requestDigest = values[7],
                )
            require(receipt.requestDigest == expectedRequest.digest()) { "isolated launch receipt does not match request" }
            require(receipt.generation.manifests == expectedRequest.generation.manifests) {
                "isolated launch receipt changed the requested manifest generation"
            }
            require(receipt.encode().contentEquals(bytes)) { "noncanonical isolated launch receipt" }
            return receipt
        }

        private const val MAX_BYTES = 512
    }
}
