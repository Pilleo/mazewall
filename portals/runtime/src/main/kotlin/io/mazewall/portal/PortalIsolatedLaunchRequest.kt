package io.mazewall.portal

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
        buildString {
            append("format=3\n")
            append("profile=$profile\n")
            append("workerArtifact=$workerArtifact\n")
            append("isolationGroup=$isolationGroup\n")
            append("session=$session\n")
            append("startupTimeoutMs=$startupTimeoutMs\n")
            append("launch=$launchContract\n")
            append("resources=$resourceContract\n")
            append("inputs=${generation.inputs}\n")
            append("manifests=${generation.manifests}\n")
            append("runtime=${generation.runtime}\n")
        }.toByteArray(Charsets.US_ASCII)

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
            require(bytes.all { it == LF || it in PRINTABLE_ASCII }) { "isolated launch request must be ASCII with LF" }
            val text = bytes.toString(Charsets.US_ASCII)
            require(text.endsWith('\n')) { "isolated launch request must end with LF" }
            val fields = text.removeSuffix("\n").split('\n')
            require(fields.size == KEYS.size) { "invalid isolated launch request field count" }
            val values =
                fields.zip(KEYS) { field, key ->
                    require(field.startsWith("$key=")) { "invalid isolated launch request field $key" }
                    field.removePrefix("$key=")
                }
            require(values[0] == "3") { "unsupported isolated launch request format" }
            val request =
                PortalIsolatedLaunchRequest(
                    profile = values[1],
                    workerArtifact = values[2],
                    isolationGroup = values[3],
                    session = values[4],
                    startupTimeoutMs = canonicalTimeout(values[5]),
                    launchContract = values[6],
                    resourceContract = values[7],
                    generation = PortalWorkerGeneration(values[8], values[9], values[10]),
                )
            require(request.encode().contentEquals(bytes)) { "noncanonical isolated launch request" }
            return request
        }

        private fun canonicalTimeout(raw: String): Long {
            require(raw.matches(UNSIGNED)) { "invalid isolated launch startup timeout" }
            val timeout = raw.toLongOrNull() ?: throw IllegalArgumentException("invalid isolated launch startup timeout")
            require(timeout.toString() == raw) { "noncanonical isolated launch startup timeout" }
            return timeout
        }

        private const val MAX_BYTES = 672
        private const val MAX_STARTUP_TIMEOUT_MS = 600_000L
        private const val LF: Byte = 10
        private val UNSIGNED = Regex("0|[1-9][0-9]*")
        private val PRINTABLE_ASCII = 32.toByte()..126.toByte()
    }
}
