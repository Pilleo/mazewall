package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalLaunchProfile
import dev.mazewall.portal.wire.PortalMethod

/** Socket control evidence, never a stdout sentinel or an echo of parent protection flags. */
@MazewallInternal
public data class PortalWorkerReady(
    public val session: String,
    public val childPid: Long,
    public val generation: PortalWorkerGeneration,
    public val launch: String = PortalLaunchProfile().contract().identity,
    public val resources: String = "none",
    public val isolatedLaunch: PortalIsolatedLaunchIdentity? = null,
    public val policyBaseline: String = BASELINE,
) {
    init {
        require(session.matches(Regex("[0-9a-f]{32}")) && childPid > 0) { "invalid ready session or child PID" }
        require(policyBaseline in ALLOWED_BASELINES) { "unsupported worker ready policy baseline: $policyBaseline" }
    }

    public fun frame(): PortalFrame = PortalFrame(PortalKind.Response, 0, METHOD, record().toByteArray(Charsets.US_ASCII), 0)

    private fun record(): String =
        buildString {
            AsciiRecordCodec.appendField(this, "format", if (isolatedLaunch == null) "2" else "3")
            AsciiRecordCodec.appendField(this, "session", session)
            AsciiRecordCodec.appendField(this, "childPid", childPid)
            isolatedLaunch?.let { append(it.recordFields()) }
            AsciiRecordCodec.appendField(this, "inputs", generation.inputs)
            AsciiRecordCodec.appendField(this, "manifests", generation.manifests)
            AsciiRecordCodec.appendField(this, "runtime", generation.runtime)
            AsciiRecordCodec.appendField(this, "launch", launch)
            AsciiRecordCodec.appendField(this, "resources", resources)
            AsciiRecordCodec.appendField(this, "policy", policyBaseline)
            val isDevUncontained = policyBaseline == BASELINE_DEV_UNCONTAINED
            val isSeccompOnly = policyBaseline == BASELINE_SECCOMP_ONLY
            AsciiRecordCodec.appendField(this, "processWide", if (isDevUncontained) 0 else 1)
            AsciiRecordCodec.appendField(this, "seccomp", if (isDevUncontained) 0 else 1)
            AsciiRecordCodec.appendField(this, "filesystem", if (isDevUncontained || isSeccompOnly) 0 else 1)
        }

    @MazewallInternal
    public companion object {
        public const val BASELINE: String = "hotspot-jit-filesystem-no-process-no-network-signal-scope-v3"
        public const val BASELINE_PRE_EXEC_ABI6: String = "hotspot-jit-pre-exec-landlock-signal-scope-v4"
        public const val BASELINE_PRE_EXEC_ABI1: String = "hotspot-jit-pre-exec-landlock-seccomp-signal-v4"
        public const val BASELINE_PRE_EXEC_SCRATCH_ABI6: String = "hotspot-jit-pre-exec-landlock-scratch-signal-scope-v4"
        public const val BASELINE_PRE_EXEC_SCRATCH_ABI1: String = "hotspot-jit-pre-exec-landlock-scratch-seccomp-signal-v4"
        public const val BASELINE_SECCOMP_ONLY: String = "hotspot-jit-seccomp-only-v4"
        public const val BASELINE_DEV_UNCONTAINED: String = "cross-platform-dev-uncontained-v4"
        private const val ABI_IPC_SCOPING = 6
        private val ALLOWED_BASELINES =
            setOf(
                BASELINE,
                BASELINE_PRE_EXEC_ABI6,
                BASELINE_PRE_EXEC_ABI1,
                BASELINE_PRE_EXEC_SCRATCH_ABI6,
                BASELINE_PRE_EXEC_SCRATCH_ABI1,
                BASELINE_SECCOMP_ONLY,
                BASELINE_DEV_UNCONTAINED,
            )
        public val METHOD: PortalMethod.Generated = PortalInternalMethods.WORKER_READY

        public fun preExecBaselineForAbi(abi: Int): String = preExecBaselineForAbi(abi, allowScratchFsWrites = false)

        public fun preExecBaselineForAbi(
            abi: Int,
            allowScratchFsWrites: Boolean,
        ): String =
            when {
                allowScratchFsWrites && abi >= ABI_IPC_SCOPING -> BASELINE_PRE_EXEC_SCRATCH_ABI6
                allowScratchFsWrites -> BASELINE_PRE_EXEC_SCRATCH_ABI1
                abi >= ABI_IPC_SCOPING -> BASELINE_PRE_EXEC_ABI6
                else -> BASELINE_PRE_EXEC_ABI1
            }

        private val HEX_DIGEST = Regex("[0-9a-f]{64}")

        public fun accept(
            frame: PortalFrame,
            expected: PortalWorkerReady,
        ): PortalWorkerReady {
            require(frame.kind == PortalKind.Response && frame.method == METHOD && frame.requestId == 0 && frame.fdCount == 0) { "expected worker ready control frame" }
            require(frame.payload.size <= PortalChannel.MAX_CONTROL_BYTES) { "oversized worker ready record" }
            val bytes = frame.payload.copyToByteArray()
            val text = AsciiRecordCodec.requireAsciiText(bytes, "worker ready record")
            require(
                listOf(expected.generation.inputs, expected.generation.manifests, expected.generation.runtime, expected.launch).all {
                it.matches(HEX_DIGEST)
            },
            ) { "invalid expected generation or launch identity" }
            require(text == expected.record()) { "worker ready record does not match required session, PID, protocol, generation or protection" }
            return expected
        }
    }
}

internal enum class PortalReadyPhase { WAITING, READY, REJECTED }

/** Pure publication decision: cancellation/deadline/identity never reopen a terminal handshake. */
internal object PortalReadyGate {
    fun evaluate(
        phase: PortalReadyPhase,
        matches: Boolean,
        active: Boolean,
        withinDeadline: Boolean,
    ): PortalReadyPhase =
        when (phase) {
            PortalReadyPhase.WAITING -> if (matches && active && withinDeadline) PortalReadyPhase.READY else PortalReadyPhase.REJECTED
            PortalReadyPhase.READY -> error("worker ready record already consumed")
            PortalReadyPhase.REJECTED -> PortalReadyPhase.REJECTED
        }
}
