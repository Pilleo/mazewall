package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalLaunchProfile
import dev.mazewall.portal.wire.PortalMethod

/** Parent sends this only after required parent-side resource setup has succeeded. */
@MazewallInternal
public data class PortalParentAuthorization(
    public val session: String,
    public val childPid: Long,
    public val launch: String,
    public val resources: String = "none",
    public val isolatedLaunch: PortalIsolatedLaunchIdentity? = null,
    public val maxRequestBytes: Int = PortalFrame.MAX_PAYLOAD,
    public val maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
    public val maxCapabilities: Int = PortalFrame.MAX_FDS,
    public val maxCallbacksPerCall: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACKS_PER_CALL,
    public val maxCallbackRequestBytes: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACK_REQUEST_BYTES,
    public val maxCallbackResponseBytes: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACK_RESPONSE_BYTES,
) {
    public constructor(session: String, childPid: Long) : this(session, childPid, PortalLaunchProfile().contract().identity)

    private val hasCustomTransportBounds: Boolean
        get() =
            maxRequestBytes != PortalFrame.MAX_PAYLOAD ||
                maxResponseBytes != PortalFrame.MAX_PAYLOAD ||
                maxCapabilities != PortalFrame.MAX_FDS

    private val hasCustomCallbackBounds: Boolean
        get() =
            maxCallbacksPerCall != PortalCallbackLimits.DEFAULT_MAX_CALLBACKS_PER_CALL ||
                maxCallbackRequestBytes != PortalCallbackLimits.DEFAULT_MAX_CALLBACK_REQUEST_BYTES ||
                maxCallbackResponseBytes != PortalCallbackLimits.DEFAULT_MAX_CALLBACK_RESPONSE_BYTES

    init {
        require(session.matches(Regex("[0-9a-f]{32}"))) { "invalid parent startup session" }
        require(childPid > 0) { "invalid parent-authorized child PID" }
        require(launch.matches(Regex("[0-9a-f]{64}"))) { "invalid parent-authorized launch identity" }
        require(resources == "none" || resources.matches(Regex("[0-9a-f]{64}"))) { "invalid parent resource identity" }
        require(maxRequestBytes in 1..PortalFrame.MAX_PAYLOAD) { "invalid parent-authorized maxRequestBytes" }
        require(maxResponseBytes in 1..PortalFrame.MAX_PAYLOAD) { "invalid parent-authorized maxResponseBytes" }
        require(maxCapabilities in 0..PortalFrame.MAX_FDS) { "invalid parent-authorized maxCapabilities" }
        require(maxCallbacksPerCall in 0..PortalCallbackLimits.MAX_ALLOWED_CALLBACKS_PER_CALL) {
            "invalid parent-authorized maxCallbacksPerCall"
        }
        require(maxCallbackRequestBytes in 1..PortalFrame.MAX_PAYLOAD) { "invalid parent-authorized maxCallbackRequestBytes" }
        require(maxCallbackResponseBytes in 1..PortalFrame.MAX_PAYLOAD) { "invalid parent-authorized maxCallbackResponseBytes" }
    }

    public fun frame(): PortalFrame = PortalFrame(PortalKind.Request, 0, METHOD, record(), 0)

    private fun record(): ByteArray =
        AsciiRecordCodec.encode {
            AsciiRecordCodec.appendField(this, "format", if (isolatedLaunch == null) "2" else "3")
            AsciiRecordCodec.appendField(this, "session", session)
            AsciiRecordCodec.appendField(this, "childPid", childPid)
            isolatedLaunch?.let { append(it.recordFields()) }
            AsciiRecordCodec.appendField(this, "launch", launch)
            AsciiRecordCodec.appendField(this, "resources", resources)
            if (hasCustomTransportBounds) {
                AsciiRecordCodec.appendField(this, "maxRequestBytes", maxRequestBytes)
                AsciiRecordCodec.appendField(this, "maxResponseBytes", maxResponseBytes)
                AsciiRecordCodec.appendField(this, "maxCapabilities", maxCapabilities)
            }
            if (hasCustomCallbackBounds) {
                AsciiRecordCodec.appendField(this, "maxCallbacksPerCall", maxCallbacksPerCall)
                AsciiRecordCodec.appendField(this, "maxCallbackRequestBytes", maxCallbackRequestBytes)
                AsciiRecordCodec.appendField(this, "maxCallbackResponseBytes", maxCallbackResponseBytes)
            }
        }

    public fun acknowledgement(): PortalFrame = PortalFrame(PortalKind.Response, 0, METHOD, frame().payload, 0)

    @MazewallInternal
    public companion object {
        public val METHOD: PortalMethod.Generated = PortalInternalMethods.PARENT_AUTHORIZATION
        private const val BOUND_FIELD_COUNT: Int = 3
        private const val OPTIONAL_BOUND_FIELDS_MAX: Int = 6

        public fun accept(
            frame: PortalFrame,
            expectedSession: String,
            actualPid: Long,
            expectedLaunch: String = PortalLaunchProfile().contract().identity,
            expectedResources: String = "none",
            expectedIsolatedLaunch: PortalIsolatedLaunchIdentity? = null,
            expectedMaxRequestBytes: Int? = null,
            expectedMaxResponseBytes: Int? = null,
            expectedMaxCapabilities: Int? = null,
            expectedCallbackLimits: PortalCallbackLimits? = null,
        ): PortalParentAuthorization {
            val actual = decode(frame, PortalKind.Request)
            val boundsMatch =
                (expectedMaxRequestBytes == null || actual.maxRequestBytes == expectedMaxRequestBytes) &&
                    (expectedMaxResponseBytes == null || actual.maxResponseBytes == expectedMaxResponseBytes) &&
                    (expectedMaxCapabilities == null || actual.maxCapabilities == expectedMaxCapabilities) &&
                    (
                        expectedCallbackLimits == null ||
                            (
                                actual.maxCallbacksPerCall == expectedCallbackLimits.maxCallbacksPerCall &&
                                    actual.maxCallbackRequestBytes == expectedCallbackLimits.maxCallbackRequestBytes &&
                                    actual.maxCallbackResponseBytes == expectedCallbackLimits.maxCallbackResponseBytes
                            )
                    )
            require(
                PortalParentGate.evaluate(
                    PortalParentGatePhase.WAITING,
                    actual.session == expectedSession &&
                        actual.childPid == actualPid &&
                        actual.launch == expectedLaunch &&
                        actual.resources == expectedResources &&
                        actual.isolatedLaunch == expectedIsolatedLaunch &&
                        boundsMatch,
                ) == PortalParentGatePhase.AUTHORIZED,
            ) {
                "parent startup authorization does not match this session and child"
            }
            return actual
        }

        public fun acceptAcknowledgement(
            frame: PortalFrame,
            expectedSession: String,
            actualPid: Long,
            expectedLaunch: String = PortalLaunchProfile().contract().identity,
            expectedResources: String = "none",
            expectedIsolatedLaunch: PortalIsolatedLaunchIdentity? = null,
            expectedMaxRequestBytes: Int = PortalFrame.MAX_PAYLOAD,
            expectedMaxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
            expectedMaxCapabilities: Int = PortalFrame.MAX_FDS,
            expectedCallbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults(),
        ): PortalParentAuthorization =
            acceptExpected(
                frame,
                PortalParentAuthorization(
                    session = expectedSession,
                    childPid = actualPid,
                    launch = expectedLaunch,
                    resources = expectedResources,
                    isolatedLaunch = expectedIsolatedLaunch,
                    maxRequestBytes = expectedMaxRequestBytes,
                    maxResponseBytes = expectedMaxResponseBytes,
                    maxCapabilities = expectedMaxCapabilities,
                    maxCallbacksPerCall = expectedCallbackLimits.maxCallbacksPerCall,
                    maxCallbackRequestBytes = expectedCallbackLimits.maxCallbackRequestBytes,
                    maxCallbackResponseBytes = expectedCallbackLimits.maxCallbackResponseBytes,
                ),
                PortalKind.Response,
            )

        public fun acceptIsolated(
            frame: PortalFrame,
            expectedSession: String,
            actualPid: Long,
            expectedLaunch: String,
            expectedResources: String,
            expectedLaunchId: java.util.UUID,
        ): PortalParentAuthorization {
            val actual = decode(frame, PortalKind.Request)
            require(
                PortalParentGate.evaluate(
                    PortalParentGatePhase.WAITING,
                    actual.session == expectedSession &&
                        actual.childPid == actualPid &&
                        actual.launch == expectedLaunch &&
                        actual.resources == expectedResources &&
                        actual.isolatedLaunch?.launchId == expectedLaunchId,
                ) == PortalParentGatePhase.AUTHORIZED,
            ) {
                "parent startup authorization does not match isolated launch"
            }
            return actual
        }

        private fun acceptExpected(
            frame: PortalFrame,
            expected: PortalParentAuthorization,
            expectedKind: PortalKind,
        ): PortalParentAuthorization {
            val actual = decode(frame, expectedKind)
            require(
                PortalParentGate.evaluate(
                    PortalParentGatePhase.WAITING,
                    actual == expected,
                ) ==
                    PortalParentGatePhase.AUTHORIZED,
            ) {
                "parent startup authorization does not match this session and child"
            }
            return expected
        }

        private fun decode(
            frame: PortalFrame,
            expectedKind: PortalKind,
        ): PortalParentAuthorization {
            require(frame.kind == expectedKind && frame.requestId == 0 && frame.method == METHOD && frame.fdCount == 0) {
                "expected parent startup control frame"
            }
            require(frame.payload.size <= PortalChannel.MAX_CONTROL_BYTES) { "oversized parent startup authorization" }
            val bytes = frame.payload.copyToByteArray()
            val lines = AsciiRecordCodec.decodeLines(bytes, "parent startup authorization")
            val isolated = lines.firstOrNull() == "format=3"
            val baseKeys =
                if (isolated) {
                    listOf("format", "session", "childPid", "launchId", "brokerVisiblePid", "launch", "resources")
                } else {
                    listOf("format", "session", "childPid", "launch", "resources")
                }
            var cursor = baseKeys.size
            val expectedKeys = ArrayList<String>(baseKeys.size + OPTIONAL_BOUND_FIELDS_MAX)
            expectedKeys.addAll(baseKeys)
            val hasTransportBounds = cursor < lines.size && lines[cursor].startsWith("maxRequestBytes=")
            if (hasTransportBounds) {
                expectedKeys.addAll(listOf("maxRequestBytes", "maxResponseBytes", "maxCapabilities"))
                cursor += BOUND_FIELD_COUNT
            }
            val hasCallbackBounds = cursor < lines.size && lines[cursor].startsWith("maxCallbacksPerCall=")
            if (hasCallbackBounds) {
                expectedKeys.addAll(listOf("maxCallbacksPerCall", "maxCallbackRequestBytes", "maxCallbackResponseBytes"))
                cursor += BOUND_FIELD_COUNT
            }
            require(cursor == lines.size) { "unexpected trailing fields in parent startup authorization" }
            val values = AsciiRecordCodec.decodeFieldValues(lines, expectedKeys, "parent startup authorization")
            require(values[0] == if (isolated) "3" else "2") { "unsupported parent startup authorization format" }
            val childPid = AsciiRecordCodec.decodePositivePid(values[2], "parent-authorized PID")
            val isolatedIdentity =
                if (isolated) {
                    PortalIsolatedLaunchIdentity(
                        AsciiRecordCodec.decodeUuid(values[3], "isolated launch"),
                        AsciiRecordCodec.decodePositivePid(values[4], "parent-authorized PID"),
                    )
                } else {
                    null
                }
            val tail = if (isolated) 5 else 3
            var nextIndex = tail + 2
            val (maxRequestBytes, maxResponseBytes, maxCapabilities) = decodeTransportBounds(values, nextIndex, hasTransportBounds)
            if (hasTransportBounds) nextIndex += BOUND_FIELD_COUNT
            val (maxCallbacksPerCall, maxCallbackRequestBytes, maxCallbackResponseBytes) =
                decodeCallbackBounds(values, nextIndex, hasCallbackBounds)
            val permit =
                PortalParentAuthorization(
                    session = values[1],
                    childPid = childPid,
                    launch = values[tail],
                    resources = values[tail + 1],
                    isolatedLaunch = isolatedIdentity,
                    maxRequestBytes = maxRequestBytes,
                    maxResponseBytes = maxResponseBytes,
                    maxCapabilities = maxCapabilities,
                    maxCallbacksPerCall = maxCallbacksPerCall,
                    maxCallbackRequestBytes = maxCallbackRequestBytes,
                    maxCallbackResponseBytes = maxCallbackResponseBytes,
                )
            require(permit.record().contentEquals(bytes)) { "noncanonical parent startup authorization" }
            return permit
        }

        private fun decodeTransportBounds(
            values: List<String>,
            startIndex: Int,
            hasBounds: Boolean,
        ): Triple<Int, Int, Int> =
            if (hasBounds) {
                Triple(
                    decodeStrictInt(values[startIndex], "maxRequestBytes"),
                    decodeStrictInt(values[startIndex + 1], "maxResponseBytes"),
                    decodeStrictInt(values[startIndex + 2], "maxCapabilities"),
                )
            } else {
                Triple(PortalFrame.MAX_PAYLOAD, PortalFrame.MAX_PAYLOAD, PortalFrame.MAX_FDS)
            }

        private fun decodeCallbackBounds(
            values: List<String>,
            startIndex: Int,
            hasBounds: Boolean,
        ): Triple<Int, Int, Int> =
            if (hasBounds) {
                Triple(
                    decodeStrictInt(values[startIndex], "maxCallbacksPerCall"),
                    decodeStrictInt(values[startIndex + 1], "maxCallbackRequestBytes"),
                    decodeStrictInt(values[startIndex + 2], "maxCallbackResponseBytes"),
                )
            } else {
                Triple(
                    PortalCallbackLimits.DEFAULT_MAX_CALLBACKS_PER_CALL,
                    PortalCallbackLimits.DEFAULT_MAX_CALLBACK_REQUEST_BYTES,
                    PortalCallbackLimits.DEFAULT_MAX_CALLBACK_RESPONSE_BYTES,
                )
            }

        public fun inheritedFdBootFrame(
            session: String,
            childPid: Long,
        ): PortalFrame {
            require(session.matches(Regex("[0-9a-f]{32}"))) { "invalid parent startup session" }
            require(childPid > 0) { "invalid parent-authorized child PID" }
            val payload =
                AsciiRecordCodec.encode {
                    AsciiRecordCodec.appendField(this, "format", "1")
                    AsciiRecordCodec.appendField(this, "session", session)
                    AsciiRecordCodec.appendField(this, "childPid", childPid)
                }
            return PortalFrame(PortalKind.Response, 0, PortalInternalMethods.INHERITED_FD_BOOT_READY, payload, 0)
        }

        public fun acceptInheritedFdBoot(
            frame: PortalFrame,
            expectedSession: String,
            expectedPid: Long,
        ) {
            require(frame.kind == PortalKind.Response) { "unexpected inherited-fd boot frame kind: ${frame.kind}" }
            require(frame.requestId == 0) { "unexpected inherited-fd boot frame requestId: ${frame.requestId}" }
            require(frame.method == PortalInternalMethods.INHERITED_FD_BOOT_READY) {
                "unexpected inherited-fd boot frame method: ${frame.method}"
            }
            require(frame.fdCount == 0) { "unexpected descriptors on inherited-fd boot frame: ${frame.fdCount}" }
            require(frame.payload.size <= PortalChannel.MAX_CONTROL_BYTES) { "oversized inherited-fd boot frame" }
            val lines = AsciiRecordCodec.decodeLines(frame.payload.copyToByteArray(), "inherited-fd boot frame")
            val values = AsciiRecordCodec.decodeFieldValues(lines, listOf("format", "session", "childPid"), "inherited-fd boot frame")
            require(values[0] == "1") { "unsupported inherited-fd boot frame format" }
            require(values[1] == expectedSession) { "inherited-fd boot session mismatch" }
            require(AsciiRecordCodec.decodePositivePid(values[2], "inherited-fd boot PID") == expectedPid) {
                "inherited-fd boot child PID mismatch"
            }
        }

        private fun decodeStrictInt(
            raw: String,
            label: String,
        ): Int =
            raw.toIntOrNull()?.takeIf { it.toString() == raw }
                ?: throw IllegalArgumentException("invalid parent-authorized $label")
    }
}

internal enum class PortalParentGatePhase { WAITING, AUTHORIZED, REJECTED }

/** Required membership is observed in procfs on both sides after genuine parent setup. */
@MazewallInternal
public object PortalParentResources {
    public fun measure(
        pid: Long,
        required: Boolean,
        maxOpenFiles: Int? = null,
    ): String {
        val membership = if (required) membership(pid) else ""
        val files = maxOpenFiles?.let { PortalOpenFileLimit.verify(pid, it) }
        if (files == null) return if (required) launchDigest(membership) else "none"
        return launchDigest("${membership}nofile=${files.soft}:${files.hard}\n")
    }

    public fun measureBrokerPreExec(
        pid: Long,
        requireCgroup: Boolean,
        maxOpenFiles: Int? = null,
    ): String {
        if (requireCgroup) {
            val _ = membership(pid)
        }
        val files = maxOpenFiles?.let { PortalOpenFileLimit.verify(pid, it) }
        return preExecDigest(requireCgroup, files)
    }

    public fun measureWorkerPreExec(
        requireCgroup: Boolean,
        maxOpenFiles: Int? = null,
    ): String {
        val files = maxOpenFiles?.let { PortalOpenFileLimit.verifySelfWithoutProc(it) }
        return preExecDigest(requireCgroup, files)
    }

    internal fun preExecDigest(
        requireCgroup: Boolean,
        files: PortalOpenFileLimit?,
    ): String {
        if (!requireCgroup && files == null) return "none"
        val raw = buildString {
            if (requireCgroup) append("cgroup=broker-verified\n")
            if (files != null) append("nofile=${files.soft}:${files.hard}\n")
        }
        return launchDigest(raw)
    }

    private fun membership(pid: Long): String {
        val actual = java.nio.file.Files
            .readString(
                java.nio.file.Path
                .of("/proc/$pid/cgroup"),
            )
        require(actual.lineSequence().any { it.startsWith("0::/") && it != "0::/" }) { "required worker cgroup v2 membership is absent" }
        return actual
    }
}

internal object PortalParentGate {
    fun evaluate(
        phase: PortalParentGatePhase,
        matches: Boolean,
    ): PortalParentGatePhase =
        when (phase) {
        PortalParentGatePhase.WAITING -> if (matches) PortalParentGatePhase.AUTHORIZED else PortalParentGatePhase.REJECTED
        PortalParentGatePhase.AUTHORIZED -> error("parent startup authorization already consumed")
        PortalParentGatePhase.REJECTED -> PortalParentGatePhase.REJECTED
    }
}
