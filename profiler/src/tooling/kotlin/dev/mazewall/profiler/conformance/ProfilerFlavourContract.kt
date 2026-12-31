package dev.mazewall.profiler.conformance

/** Policy-compilation eligibility promised by a profiler flavour. */
public enum class PolicyEligibility {
    KERNEL_COMPLETE,
    KERNEL_COMPLETE_PROCESS_SPEC_ONLY,
    OBSERVATIONAL_INCOMPLETE,
}

/** Stack-frame capture fidelity promised by a profiler flavour. */
public enum class StackFidelity {
    SKIPPED,
    JAVA_STACK_TRACE_ONLY,
    EXACT_JVMTI_DESCRIPTOR_AND_BCI,
}

/** Contract for raw FFM `open`/`openat` calls across profiler flavours. */
public enum class RawFfmContract {
    KERNEL_CAPTURED,
    KERNEL_CAPTURED_UNKNOWN_ZERO_STALE_STACK,
    BLIND_ABSENT,
    PROFILE_COMMAND_DROPPED_SESSION_AMBIENT,
}

/** Contract for legacy `java.io` file I/O visibility across profiler flavours. */
public enum class LegacyIoContract {
    ALL_KERNEL,
    FIS_FOS_RAF,
}

/** Contract for virtual-thread stack attribution across profiler flavours. */
public enum class VirtualThreadContract {
    NO_CARRIER_LEAK,
    TAGGED_UNSUPPORTED_ZERO_CARRIER_LEAK,
    CARRIER_FRAMES_VISIBLE_UNFILTERED,
}

/** Contract for class retransformation behavior across profiler flavours. */
public enum class RetransformContract {
    NO_AGENT_CACHE,
    GENERATION_INVALIDATED_TORN_POSITIVE,
    CACHE_INVALIDATED_RESYMBOLIZED,
}

/** Contract for overloaded methods compiled without debug info. */
public enum class OverloadNoDebugContract {
    NOT_APPLICABLE,
    FAIL_CLOSED_EXPORT,
    DISAMBIGUATED,
}

/**
 * Closed ADR-006 conformance contract describing what each profiler flavour guarantees
 * and where it is honestly incomplete or blind.
 */
public sealed interface ProfilerFlavourContract {
    public val flavourId: String
    public val policyEligibility: PolicyEligibility
    public val stackFidelity: StackFidelity
    public val rawFfmContract: RawFfmContract
    public val legacyIoContract: LegacyIoContract
    public val virtualThreadContract: VirtualThreadContract
    public val retransformContract: RetransformContract
    public val overloadNoDebug: OverloadNoDebugContract
    public val expectedProvenanceSource: String?

    public data object UserNotifInProcess : ProfilerFlavourContract {
        override val flavourId: String = "user_notif_in_process"
        override val policyEligibility: PolicyEligibility = PolicyEligibility.KERNEL_COMPLETE
        override val stackFidelity: StackFidelity = StackFidelity.JAVA_STACK_TRACE_ONLY
        override val rawFfmContract: RawFfmContract = RawFfmContract.KERNEL_CAPTURED
        override val legacyIoContract: LegacyIoContract = LegacyIoContract.ALL_KERNEL
        override val virtualThreadContract: VirtualThreadContract = VirtualThreadContract.NO_CARRIER_LEAK
        override val retransformContract: RetransformContract = RetransformContract.NO_AGENT_CACHE
        override val overloadNoDebug: OverloadNoDebugContract = OverloadNoDebugContract.FAIL_CLOSED_EXPORT
        override val expectedProvenanceSource: String = "profiler-usernotif-seed"
    }

    public data object SubprocessUserNotifPlain : ProfilerFlavourContract {
        override val flavourId: String = "subprocess_user_notif_plain"
        override val policyEligibility: PolicyEligibility = PolicyEligibility.KERNEL_COMPLETE_PROCESS_SPEC_ONLY
        override val stackFidelity: StackFidelity = StackFidelity.SKIPPED
        override val rawFfmContract: RawFfmContract = RawFfmContract.KERNEL_CAPTURED
        override val legacyIoContract: LegacyIoContract = LegacyIoContract.ALL_KERNEL
        override val virtualThreadContract: VirtualThreadContract = VirtualThreadContract.NO_CARRIER_LEAK
        override val retransformContract: RetransformContract = RetransformContract.NO_AGENT_CACHE
        override val overloadNoDebug: OverloadNoDebugContract = OverloadNoDebugContract.NOT_APPLICABLE
        override val expectedProvenanceSource: String? = null
    }

    public data object ArchBStackSlot : ProfilerFlavourContract {
        override val flavourId: String = "arch_b_stack_slot"
        override val policyEligibility: PolicyEligibility = PolicyEligibility.KERNEL_COMPLETE_PROCESS_SPEC_ONLY
        override val stackFidelity: StackFidelity = StackFidelity.EXACT_JVMTI_DESCRIPTOR_AND_BCI
        override val rawFfmContract: RawFfmContract = RawFfmContract.KERNEL_CAPTURED_UNKNOWN_ZERO_STALE_STACK
        override val legacyIoContract: LegacyIoContract = LegacyIoContract.FIS_FOS_RAF
        override val virtualThreadContract: VirtualThreadContract = VirtualThreadContract.TAGGED_UNSUPPORTED_ZERO_CARRIER_LEAK
        override val retransformContract: RetransformContract = RetransformContract.GENERATION_INVALIDATED_TORN_POSITIVE
        override val overloadNoDebug: OverloadNoDebugContract = OverloadNoDebugContract.DISAMBIGUATED
        override val expectedProvenanceSource: String = "profiler-subprocess_user_notif-seed"
    }

    public data object JvmtiOnly : ProfilerFlavourContract {
        override val flavourId: String = "jvmti_only"
        override val policyEligibility: PolicyEligibility = PolicyEligibility.OBSERVATIONAL_INCOMPLETE
        override val stackFidelity: StackFidelity = StackFidelity.EXACT_JVMTI_DESCRIPTOR_AND_BCI
        override val rawFfmContract: RawFfmContract = RawFfmContract.BLIND_ABSENT
        override val legacyIoContract: LegacyIoContract = LegacyIoContract.FIS_FOS_RAF
        override val virtualThreadContract: VirtualThreadContract = VirtualThreadContract.NO_CARRIER_LEAK
        override val retransformContract: RetransformContract = RetransformContract.CACHE_INVALIDATED_RESYMBOLIZED
        override val overloadNoDebug: OverloadNoDebugContract = OverloadNoDebugContract.DISAMBIGUATED
        override val expectedProvenanceSource: String = "jvmti-ebpf-seed"
    }

    public data object JvmtiEbpf : ProfilerFlavourContract {
        override val flavourId: String = "jvmti_ebpf"
        override val policyEligibility: PolicyEligibility = PolicyEligibility.OBSERVATIONAL_INCOMPLETE
        override val stackFidelity: StackFidelity = StackFidelity.EXACT_JVMTI_DESCRIPTOR_AND_BCI
        override val rawFfmContract: RawFfmContract = RawFfmContract.PROFILE_COMMAND_DROPPED_SESSION_AMBIENT
        override val legacyIoContract: LegacyIoContract = LegacyIoContract.FIS_FOS_RAF
        override val virtualThreadContract: VirtualThreadContract = VirtualThreadContract.NO_CARRIER_LEAK
        override val retransformContract: RetransformContract = RetransformContract.CACHE_INVALIDATED_RESYMBOLIZED
        override val overloadNoDebug: OverloadNoDebugContract = OverloadNoDebugContract.DISAMBIGUATED
        override val expectedProvenanceSource: String = "jvmti-ebpf-seed"
    }

    public data object GoJvmEnricher : ProfilerFlavourContract {
        override val flavourId: String = "go_jvm_enricher"
        override val policyEligibility: PolicyEligibility = PolicyEligibility.OBSERVATIONAL_INCOMPLETE
        override val stackFidelity: StackFidelity = StackFidelity.EXACT_JVMTI_DESCRIPTOR_AND_BCI
        override val rawFfmContract: RawFfmContract = RawFfmContract.KERNEL_CAPTURED
        override val legacyIoContract: LegacyIoContract = LegacyIoContract.ALL_KERNEL
        override val virtualThreadContract: VirtualThreadContract = VirtualThreadContract.CARRIER_FRAMES_VISIBLE_UNFILTERED
        override val retransformContract: RetransformContract = RetransformContract.NO_AGENT_CACHE
        override val overloadNoDebug: OverloadNoDebugContract = OverloadNoDebugContract.DISAMBIGUATED
        override val expectedProvenanceSource: String? = null
    }

    public companion object {
        public val ALL: List<ProfilerFlavourContract> =
            listOf(
                UserNotifInProcess,
                SubprocessUserNotifPlain,
                ArchBStackSlot,
                JvmtiOnly,
                JvmtiEbpf,
                GoJvmEnricher,
            )
    }
}
