package dev.mazewall.portal.internal
import dev.mazewall.portal.spi.AsciiRecordCodec
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.wire.PortalMethod
import java.security.MessageDigest

/** Bounded request to an operator-controlled launcher registry. */
internal data class PortalIsolatedLaunchRequest(
    val profile: String,
    val workerArtifact: String,
    val isolationGroup: String,
    val session: String,
    val startupTimeoutMs: Long,
    val launchContract: String,
    val resourceContract: String,
    val generation: PortalWorkerGeneration,
) {
    init {
        require(profile.matches(SELECTOR)) { "invalid isolated launch profile" }
        require(workerArtifact.matches(SELECTOR)) { "invalid isolated worker artifact" }
        require(isolationGroup.matches(SELECTOR)) { "invalid isolated launch group" }
        require(session.matches(SESSION)) { "invalid isolated launch session" }
        require(startupTimeoutMs in 1..MAX_STARTUP_TIMEOUT_MS) { "invalid isolated launch startup timeout" }
        require(launchContract.matches(DIGEST)) { "invalid isolated launch contract" }
        require(resourceContract.matches(DIGEST)) { "invalid isolated resource contract" }
        require(
            listOf(generation.inputs, generation.manifests, generation.runtime).all { it.matches(DIGEST) },
        ) { "invalid isolated worker generation" }
    }

    fun encode(): ByteArray =
        AsciiRecordCodec.encode {
            AsciiRecordCodec.appendField(this, "format", "3")
            AsciiRecordCodec.appendField(this, "profile", profile)
            AsciiRecordCodec.appendField(this, "workerArtifact", workerArtifact)
            AsciiRecordCodec.appendField(this, "isolationGroup", isolationGroup)
            AsciiRecordCodec.appendField(this, "session", session)
            AsciiRecordCodec.appendField(this, "startupTimeoutMs", startupTimeoutMs)
            AsciiRecordCodec.appendField(this, "launch", launchContract)
            AsciiRecordCodec.appendField(this, "resources", resourceContract)
            AsciiRecordCodec.appendField(this, "inputs", generation.inputs)
            AsciiRecordCodec.appendField(this, "manifests", generation.manifests)
            AsciiRecordCodec.appendField(this, "runtime", generation.runtime)
        }

    fun digest(): String =
        java.util.HexFormat
            .of()
            .formatHex(MessageDigest.getInstance("SHA-256").digest(encode()))

    companion object {
        val METHOD: PortalMethod = PortalInternalMethods.ISOLATED_LAUNCH_REQUEST

        private val SELECTOR = Regex("[a-z0-9][a-z0-9._-]{0,63}")
        private val SESSION = Regex("[0-9a-f]{32}")
        private val DIGEST = Regex("[0-9a-f]{64}")
        private val KEYS =
            listOf(
                "format",
                "profile",
                "workerArtifact",
                "isolationGroup",
                "session",
                "startupTimeoutMs",
                "launch",
                "resources",
                "inputs",
                "manifests",
                "runtime",
            )

        fun decode(bytes: ByteArray): PortalIsolatedLaunchRequest {
            require(bytes.size <= MAX_BYTES && bytes.isNotEmpty()) { "invalid isolated launch request size" }
            val fields = AsciiRecordCodec.decodeLines(bytes, "isolated launch request")
            val values = AsciiRecordCodec.decodeFieldValues(fields, KEYS, "isolated launch request")
            require(values[0] == "3") { "unsupported isolated launch request format" }
            val request =
                PortalIsolatedLaunchRequest(
                    profile = values[1],
                    workerArtifact = values[2],
                    isolationGroup = values[3],
                    session = values[4],
                    startupTimeoutMs = AsciiRecordCodec.decodeUnsignedLong(values[5], "isolated launch startup timeout", allowZero = false),
                    launchContract = values[6],
                    resourceContract = values[7],
                    generation = PortalWorkerGeneration(values[8], values[9], values[10]),
                )
            require(request.encode().contentEquals(bytes)) { "noncanonical isolated launch request" }
            return request
        }

        private const val MAX_BYTES = 672
        private const val MAX_STARTUP_TIMEOUT_MS = 600_000L
    }
}
