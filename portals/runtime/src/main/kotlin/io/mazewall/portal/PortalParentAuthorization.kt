package io.mazewall.portal

import io.mazewall.platform.lifecycle.MazewallInternal

/** Parent sends this only after required parent-side resource setup has succeeded. */
@MazewallInternal
public data class PortalParentAuthorization(
    public val session: String,
    public val childPid: Long,
    public val launch: String,
    public val resources: String = "none",
    public val isolatedLaunch: PortalIsolatedLaunchIdentity? = null,
) {
    public constructor(session: String, childPid: Long) : this(session, childPid, PortalLaunchProfile().contract().identity)

    init {
        require(session.matches(Regex("[0-9a-f]{32}"))) { "invalid parent startup session" }
        require(childPid > 0) { "invalid parent-authorized child PID" }
        require(launch.matches(Regex("[0-9a-f]{64}"))) { "invalid parent-authorized launch identity" }
        require(resources == "none" || resources.matches(Regex("[0-9a-f]{64}"))) { "invalid parent resource identity" }
    }

    public fun frame(): PortalFrame = PortalFrame(PortalKind.Request, 0, METHOD, record(), 0)

    private fun record(): ByteArray {
        val version = if (isolatedLaunch == null) 2 else 3
        val identity = isolatedLaunch?.recordFields().orEmpty()
        return "format=$version\nsession=$session\nchildPid=$childPid\n${identity}launch=$launch\nresources=$resources\n".toByteArray(Charsets.US_ASCII)
    }

    public fun acknowledgement(): PortalFrame = PortalFrame(PortalKind.Response, 0, METHOD, frame().payload, 0)

    @MazewallInternal
    public companion object {
        public val METHOD: PortalMethod.Generated = PortalInternalMethods.PARENT_AUTHORIZATION

        public fun accept(
            frame: PortalFrame,
            expectedSession: String,
            actualPid: Long,
            expectedLaunch: String = PortalLaunchProfile().contract().identity,
            expectedResources: String = "none",
            expectedIsolatedLaunch: PortalIsolatedLaunchIdentity? = null,
        ): PortalParentAuthorization =
            acceptExpected(
            frame,
            PortalParentAuthorization(expectedSession, actualPid, expectedLaunch, expectedResources, expectedIsolatedLaunch),
            PortalKind.Request,
        )

        public fun acceptAcknowledgement(
            frame: PortalFrame,
            expectedSession: String,
            actualPid: Long,
            expectedLaunch: String = PortalLaunchProfile().contract().identity,
            expectedResources: String = "none",
            expectedIsolatedLaunch: PortalIsolatedLaunchIdentity? = null,
        ): PortalParentAuthorization =
            acceptExpected(
            frame,
            PortalParentAuthorization(expectedSession, actualPid, expectedLaunch, expectedResources, expectedIsolatedLaunch),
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
            require(bytes.all { it == LF || it in PRINTABLE_ASCII }) { "parent startup authorization must be ASCII with LF" }
            val text = bytes.toString(Charsets.US_ASCII)
            require(text.endsWith('\n')) { "parent startup authorization must end with LF" }
            val lines = text.removeSuffix("\n").split('\n')
            val isolated = lines.firstOrNull() == "format=3"
            val expectedKeys =
                if (isolated) {
                    listOf("format", "session", "childPid", "launchId", "brokerVisiblePid", "launch", "resources")
                } else {
                    listOf("format", "session", "childPid", "launch", "resources")
                }
            require(lines.size == expectedKeys.size) { "invalid parent startup authorization field count" }
            val values =
                lines.zip(expectedKeys) { line, key ->
                    require(line.startsWith("$key=")) { "invalid parent startup authorization field $key" }
                    line.removePrefix("$key=")
                }
            require(values[0] == if (isolated) "3" else "2") { "unsupported parent startup authorization format" }
            val childPid = canonicalPid(values[2])
            val isolatedIdentity =
                if (isolated) {
                    val launchUuid =
                        try {
                            java.util.UUID.fromString(values[3])
                        } catch (invalid: IllegalArgumentException) {
                            throw IllegalArgumentException("invalid isolated launch UUID", invalid)
                        }
                    PortalIsolatedLaunchIdentity(
                        launchUuid,
                        canonicalPid(values[4]),
                    )
                } else {
                    null
                }
            val tail = if (isolated) 5 else 3
            val permit =
                PortalParentAuthorization(
                    session = values[1],
                    childPid = childPid,
                    launch = values[tail],
                    resources = values[tail + 1],
                    isolatedLaunch = isolatedIdentity,
                )
            require(permit.record().contentEquals(bytes)) { "noncanonical parent startup authorization" }
            return permit
        }

        private fun canonicalPid(raw: String): Long {
            val pid = requireNotNull(raw.toLongOrNull()) { "invalid parent-authorized PID" }
            require(pid > 0 && raw == pid.toString()) { "noncanonical parent-authorized PID" }
            return pid
        }

        private const val LF: Byte = 10
        private val PRINTABLE_ASCII = 32.toByte()..126.toByte()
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
        if (requireCgroup) membership(pid)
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
