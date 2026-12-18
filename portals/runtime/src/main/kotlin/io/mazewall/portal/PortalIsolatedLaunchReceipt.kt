package io.mazewall.portal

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
        buildString {
            append("format=2\n")
            append("launchId=$launchId\n")
            append("brokerVisiblePid=$brokerVisiblePid\n")
            append("workerPid=$workerPid\n")
            append("inputs=${generation.inputs}\n")
            append("manifests=${generation.manifests}\n")
            append("runtime=${generation.runtime}\n")
            append("request=$requestDigest\n")
        }.toByteArray(Charsets.US_ASCII)

    companion object {
        val METHOD: PortalMethod = PortalInternalMethods.ISOLATED_LAUNCH_RECEIPT

        private val DIGEST = Regex("[0-9a-f]{64}")
        private val KEYS = listOf("format", "launchId", "brokerVisiblePid", "workerPid", "inputs", "manifests", "runtime", "request")

        fun decode(
            bytes: ByteArray,
            expectedRequest: PortalIsolatedLaunchRequest,
        ): PortalIsolatedLaunchReceipt {
            require(bytes.size <= MAX_BYTES && bytes.isNotEmpty()) { "invalid isolated launch receipt size" }
            require(bytes.all { it == LF || it in PRINTABLE_ASCII }) { "isolated launch receipt must be ASCII with LF" }
            val text = bytes.toString(Charsets.US_ASCII)
            require(text.endsWith('\n')) { "isolated launch receipt must end with LF" }
            val fields = text.removeSuffix("\n").split('\n')
            require(fields.size == KEYS.size) { "invalid isolated launch receipt field count" }
            val values =
                fields.zip(KEYS) { field, key ->
                    require(field.startsWith("$key=")) { "invalid isolated launch receipt field $key" }
                    field.removePrefix("$key=")
                }
            require(values[0] == "2") { "unsupported isolated launch receipt format" }
            val brokerPid = canonicalPid(values[2])
            val workerPid = canonicalPid(values[3])
            val launchId =
                try {
                    UUID.fromString(values[1])
                } catch (invalid: IllegalArgumentException) {
                    throw IllegalArgumentException("invalid isolated launch UUID", invalid)
                }
            val receipt =
                PortalIsolatedLaunchReceipt(
                    launchId = launchId,
                    brokerVisiblePid = brokerPid,
                    workerPid = workerPid,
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

        private fun canonicalPid(raw: String): Long {
            val value = requireNotNull(raw.toLongOrNull()) { "invalid isolated launch PID" }
            require(value > 0 && value.toString() == raw) { "noncanonical isolated launch PID" }
            return value
        }

        private const val MAX_BYTES = 512
        private const val LF: Byte = 10
        private val PRINTABLE_ASCII = 32.toByte()..126.toByte()
    }
}
