package dev.mazewall.profiler.jvmtiebpf.engine

import dev.mazewall.profiler.jvmtiebpf.attribution.CoverageRecoveryMode
import dev.mazewall.profiler.jvmtiebpf.attribution.MarkerVersion
import dev.mazewall.profiler.jvmtiebpf.attribution.PidNamespaceIdentity
import dev.mazewall.profiler.jvmtiebpf.attribution.TierEEmissionMode
import dev.mazewall.profiler.jvmtiebpf.attribution.TierEKernelCoverageMode
import dev.mazewall.profiler.jvmtiebpf.attribution.TierEOptions
import dev.mazewall.profiler.jvmtiebpf.attribution.TierERingSubmissionMode
import dev.mazewall.profiler.jvmtiebpf.engine.TierEbpfEngine.Insn
import dev.mazewall.profiler.jvmtiebpf.ringbuf.SyscallInvocationEvent

/**
 * Pure eBPF bytecode builder for Tier E marker uprobe and sys_enter tracepoint programs.
 *
 * Extracted from [TierEbpfEngine] to allow unit testing and isolated verification of bytecode
 * generation without requiring root privileges or bpf(2) syscall execution.
 */
internal object TierEBpfProgramBuilder {
    // eBPF helper IDs (uapi/linux/bpf.h)
    private const val H_LOOKUP: Int = 1
    private const val H_UPDATE: Int = 2
    private const val H_KTIME: Int = 5
    private const val H_SMP_PROCESSOR_ID: Int = 8
    private const val H_PID_TGID: Int = 14
    private const val H_PROBE_READ_USER: Int = 112
    private const val H_PROBE_READ_KERNEL: Int = 113
    private const val H_PROBE_READ_USER_STR: Int = 114
    private const val H_NS_PID_TGID: Int = 120
    private const val H_RB_RESERVE: Int = 131
    private const val H_RB_SUBMIT: Int = 132
    private const val H_TASK_STORAGE_GET: Int = 156
    private const val H_CURRENT_TASK_BTF: Int = 158
    private const val LD_IMM64: Int = 0x18
    private const val BPF_PIDNS_INFO_SIZE: Int = 8
    private const val NS_PID_INFO_STACK_OFFSET: Int = -344
    private const val EXEC_NS_PID_INFO_STACK_OFFSET: Int = -16

    private const val COUNTER_MAP_INDEX: Int = 2
    private const val MARKER_FAILURE_COUNTER_INDEX: Int = 3
    private const val AMBIENT_INACTIVE_COUNTER_INDEX: Int = 4
    private const val EXACT_ADMISSION_COUNTER_INDEX: Int = 5
    private const val MARKER_DETACHED_COUNTER_INDEX: Int = 6
    private const val TASK_STORAGE_UNAVAILABLE_COUNTER_INDEX: Int = 7
    private const val STALE_MARKER_GENERATION_COUNTER_INDEX: Int = 8
    private const val RAW_AUDIT_ARGUMENT_READ_FAILURE_COUNTER_INDEX: Int = 9
    private const val EXACT_ADMISSION_AUDIT_ARGUMENT_READ_FAILURE_COUNTER_INDEX: Int =
        TierEbpfEngine.EXACT_ADMISSION_AUDIT_ARGUMENT_READ_FAILURE_COUNTER_INDEX
    private const val EXACT_ADMISSION_AUDIT_LOOKUP_FAILURE_COUNTER_INDEX: Int =
        TierEbpfEngine.EXACT_ADMISSION_AUDIT_LOOKUP_FAILURE_COUNTER_INDEX
    private const val RAW_AUDIT_OPENAT_OFFSET: Int = TierEbpfEngine.RawSysEnterAuditCount.OPENAT_OFFSET
    private const val RAW_AUDIT_OPENAT2_OFFSET: Int = TierEbpfEngine.RawSysEnterAuditCount.OPENAT2_OFFSET
    private const val RAW_AUDIT_PRE_SESSION_OFFSET: Int = TierEbpfEngine.RawSysEnterAuditCount.PRE_SESSION_OFFSET
    private const val RAW_AUDIT_NO_SESSION_OFFSET: Int = TierEbpfEngine.RawSysEnterAuditCount.NO_SESSION_OFFSET
    private const val RAW_AUDIT_WRONG_TARGET_OFFSET: Int = TierEbpfEngine.RawSysEnterAuditCount.WRONG_TARGET_OFFSET
    private const val IN_FLIGHT_MAP_INDEX: Int = 6
    private const val EXACT_ADMISSION_AUDIT_MAP_INDEX: Int = 7
    private const val RAW_PRE_DECODE_TARGET_MAP_INDEX: Int = 4
    private const val MAIN_PRE_DECODE_TARGET_MAP_INDEX: Int = 9
    private const val RAW_PRE_GATE_DESCRIPTOR_MAP_INDEX: Int = 5
    private const val MAIN_PRE_GATE_DESCRIPTOR_MAP_INDEX: Int = 10
    private const val RAW_INVOCATION_STORAGE_MAP_INDEX: Int = 6
    private const val RAW_INVOCATION_WITNESS_MAP_INDEX: Int = 7
    private const val MAIN_INVOCATION_WITNESS_MAP_INDEX: Int = 11
    private const val MAIN_SESSION_MAP_INDEX: Int = 3
    private const val EARLY_TARGET_ARM_KEY: Int = 2
    private const val PID_TGID_HIGH_HALF_SHIFT: Int = 32
    private const val TARGET_OPENAT_SYSCALL_NUMBER: Int = 257
    private const val V4_RAW_READ_FAILURE_KEY: Int = 3
    private const val V4_MAIN_READ_FAILURE_KEY: Int = 4
    private const val V4_RAW_LOOKUP_FAILURE_KEY: Int = 5
    private const val V4_MAIN_LOOKUP_FAILURE_KEY: Int = 6
    private const val V4_RAW_POST_LOOKUP_FAILURE_KEY: Int = 7
    private const val V4_MAIN_POST_LOOKUP_FAILURE_KEY: Int = 8
    private const val V4_ELIGIBILITY_STACK_OFFSET: Int = -128
    private const val V4_VALIDATED_FD_STACK_OFFSET: Int = -132
    private const val RECOVERY_MAP_INDEX: Int = 8
    private const val BPF_NOEXIST: Int = 1
    private const val BOUNDARY_ROW_STACK = -320
    private const val BOUNDARY_CONTROL_STACK = -328
    private const val BOUNDARY_KEY_STACK = -332
    private const val BOUNDARY_MAIN_RECORDS_MAP = 12
    private const val BOUNDARY_MAIN_CONTROL_MAP = 13
    private const val BOUNDARY_MARKER_RECORDS_MAP = 3
    private const val BOUNDARY_MARKER_CONTROL_MAP = 4
    private const val BOUNDARY_RESERVATION_RETRIES = 256
    private const val R_CONTROL = 4
    private const val R_VALID_MASK = 3
    private const val R_SCRATCH = 5
    private const val R_MARKER_PID = 6
    private const val R_INVOCATION = 7
    private const val R_MAIN_PID_OR_FLAGS = 8
    private const val PT_REGS_RDI_OFFSET = 112
    private const val RAW_SYSCALL_ID_OFFSET = 8
    private const val MOV32_REG = 0xbc
    private const val JGE_REG = 0x3d
    private const val JEQ_REG = 0x1d
    private const val ATOMIC_CMPXCHG = 0xf1
    private const val ATOMIC_OR = 0x40
    internal const val RECOVERY_INSERTION_FAILURE_COUNTER_INDEX: Int = 12
    private const val EXACT_ADMISSION_AUDIT_HANDLER_ENTERED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.HANDLER_ENTERED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_LOW32_HANDLER_ENTERED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.LOW32_HANDLER_ENTERED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_SESSION_MATCHED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.SESSION_MATCHED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_IN_FLIGHT_ADMITTED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.IN_FLIGHT_ADMITTED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_MARKER_ATTACHED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.MARKER_ATTACHED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_TASK_STORAGE_AVAILABLE_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.TASK_STORAGE_AVAILABLE_OFFSET
    private const val EXACT_ADMISSION_AUDIT_ACTIVE_INVOCATION_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.ACTIVE_INVOCATION_OFFSET
    private const val EXACT_ADMISSION_AUDIT_GENERATION_VALIDATED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.GENERATION_VALIDATED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_RING_RESERVED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.RING_RESERVED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_SUBMITTED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.SUBMITTED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_SESSION_UNAVAILABLE_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.SESSION_UNAVAILABLE_OFFSET
    private const val EXACT_ADMISSION_AUDIT_WRONG_TARGET_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.WRONG_TARGET_OFFSET
    private const val EXACT_ADMISSION_AUDIT_IN_FLIGHT_UNAVAILABLE_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.IN_FLIGHT_UNAVAILABLE_OFFSET
    private const val EXACT_ADMISSION_AUDIT_MARKER_DETACHED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.MARKER_DETACHED_OFFSET
    private const val EXACT_ADMISSION_AUDIT_MARKER_STATE_UNAVAILABLE_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.MARKER_STATE_UNAVAILABLE_OFFSET
    private const val EXACT_ADMISSION_AUDIT_TASK_STORAGE_UNAVAILABLE_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.TASK_STORAGE_UNAVAILABLE_OFFSET
    private const val EXACT_ADMISSION_AUDIT_INACTIVE_INVOCATION_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.INACTIVE_INVOCATION_OFFSET
    private const val EXACT_ADMISSION_AUDIT_STALE_GENERATION_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.STALE_MARKER_GENERATION_OFFSET
    private const val EXACT_ADMISSION_AUDIT_RING_RESERVATION_FAILED_OFFSET: Int = TierEbpfEngine.ExactAdmissionAuditCount.RING_RESERVATION_FAILED_OFFSET

    // eBPF opcodes (64-bit class)
    private const val ADD_IMM: Int = 0x07
    private const val LDX_W: Int = 0x61
    private const val LDX_DW: Int = 0x79
    private const val STX_W: Int = 0x63
    private const val STX_DW: Int = 0x7b
    private const val JEQ_IMM: Int = 0x15
    private const val JA: Int = 0x05
    private const val JNE_IMM: Int = 0x55
    private const val JNE_REG: Int = 0x5d
    private const val JGE_IMM: Int = 0x35
    private const val JLT_IMM: Int = 0xa5
    private const val JLE_IMM: Int = 0xb5
    private const val JSLE_IMM: Int = 0xd5
    private const val LSH_IMM: Int = 0x67
    private const val OR_IMM: Int = 0x47
    private const val OR_REG: Int = 0x4f
    private const val RSH_IMM: Int = 0x77
    private const val LD_MAP_FD: Int = 0x18
    private const val MOV_IMM: Int = 0xb7
    private const val MOV_REG: Int = 0xbf
    private const val CALL: Int = 0x85
    private const val EXIT: Int = 0x95

    // Linux x86_64 operand-capture syscall buckets (verified against asm/unistd_64.h).
    private val ARG0_PATH_SYSCALLS: IntArray = intArrayOf(2, 4, 6, 21, 59, 83, 84, 85, 87, 89, 90)
    private val ARG1_PATH_SYSCALLS: IntArray = intArrayOf(257, 258, 262, 263, 267, 268, 269, 322, 332, 439, 452)
    private val TWO_PATH_0_1_SYSCALLS: IntArray = intArrayOf(82)
    private val TWO_PATH_1_3_SYSCALLS: IntArray = intArrayOf(264, 316)
    private const val OPENAT2_SYSCALL_NR: Int = 437
    private val SOCKADDR_1_2_SYSCALLS: IntArray = intArrayOf(42, 49)
    private val SOCKADDR_4_5_SYSCALLS: IntArray = intArrayOf(44)
    private const val OPERAND_FLAGS_SHIFT: Int = 8
    private const val OPERAND_LEN_SHIFT: Int = 16
    private const val SCRATCH_LEN_STACK_OFF: Short = -96

    /** Atomic add-and-store opcode: lock *(u64*)(dst+off) += src. */
    private const val ATOMIC_ADD_DW: Int = 0xdb

    private const val PSEUDO_FD: Int = 1
    private const val FP: Int = 10

    // struct pt_regs offsets on the supported x86_64 raw-tracepoint ABI.
    private const val X86_64_PT_REGS_DI_OFFSET: Int = 112
    private val X86_64_SYSCALL_ARGUMENT_OFFSETS: IntArray = intArrayOf(112, 104, 96, 56, 72, 64)

    /**
     * Builds a benchmark-only raw-syscalls audit program. Map 0 contains declared directory
     * descriptors as keys with separate observed `openat` and `openat2` counts as values; map 1 is the normal
     * session configuration. The program never reserves or submits a ring record.
     */
    public fun buildRawSysEnterAuditProgram(): List<Insn> = buildRawSysEnterAuditProgram(earlyTargetCount = false)

    public fun buildRawSysEnterAuditProgram(earlyTargetCount: Boolean): List<Insn> = buildSysEnterAuditProgram(rawTracepoint = false, descriptorCounts = true, earlyTargetCount = earlyTargetCount)

    /** x86_64 raw-tracepoint audit with `pt_regs *` argument extraction. */
    public fun buildRawTracepointSysEnterAuditProgram(): List<Insn> = buildRawTracepointSysEnterAuditProgram(earlyTargetCount = false)

    public fun buildRawTracepointSysEnterAuditProgram(earlyTargetCount: Boolean): List<Insn> =
        buildSysEnterAuditProgram(rawTracepoint = true, descriptorCounts = true, earlyTargetCount = earlyTargetCount)

    public fun buildRawTracepointSysEnterAuditProgram(
        earlyTargetCount: Boolean,
        benchmarkTargetTgid: Int,
        invocationWitness: Boolean = false,
    ): List<Insn> =
        buildSysEnterAuditProgram(
            rawTracepoint = true,
            descriptorCounts = true,
            earlyTargetCount = earlyTargetCount,
            benchmarkTargetTgid = benchmarkTargetTgid,
            invocationWitness = invocationWitness,
        )

    /** Per-invocation checkpoint precedes arm and descriptor reads in both audit programs. */
    private fun emitInvocationWitness(
        program: MutableList<Insn>,
        targetTgid: Int,
        storageMapIndex: Int,
        witnessMapIndex: Int,
        failureMapIndex: Int,
        raw: Boolean,
        enabled: Boolean,
        emit: (Insn) -> Int,
        ldMap: (Int, Int) -> Unit,
    ) {
        if (!enabled) return
        emit(Insn(LDX_W, dst = 5, src = 9, off = 8))
        val otherSyscall = emit(Insn(JNE_IMM, dst = 5, imm = TARGET_OPENAT_SYSCALL_NUMBER))
        emit(Insn(MOV_REG, dst = 5, src = 8))
        emit(Insn(RSH_IMM, dst = 5, imm = PID_TGID_HIGH_HALF_SHIFT))
        val otherTarget = emit(Insn(JNE_IMM, dst = 5, imm = targetTgid))
        emit(Insn(CALL, imm = H_CURRENT_TASK_BTF))
        val noTask = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_REG, dst = 2, src = 0))
        ldMap(1, storageMapIndex)
        emit(Insn(MOV_IMM, dst = 3, imm = 0))
        emit(Insn(MOV_IMM, dst = 4, imm = 0))
        emit(Insn(CALL, imm = H_TASK_STORAGE_GET))
        val noStorage = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_DW, dst = 5, src = 0))
        val noInvocation = emit(Insn(JEQ_IMM, dst = 5))
        emit(Insn(STX_DW, dst = FP, src = 5, off = -192))
        ldMap(1, witnessMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -192))
        emit(Insn(CALL, imm = H_LOOKUP))
        val newInvocation = emit(Insn(JEQ_IMM, dst = 0))
        val addCounter = program.size
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5, off = (if (raw) 0 else 8).toShort()))
        val counted = emit(Insn(JA))

        val insert = program.size
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_DW, dst = FP, src = 5, off = -208))
        emit(Insn(STX_DW, dst = FP, src = 5, off = -200))
        ldMap(1, witnessMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -192))
        emit(Insn(MOV_REG, dst = 3, src = FP))
        emit(Insn(ADD_IMM, dst = 3, imm = -208))
        emit(Insn(MOV_IMM, dst = 4, imm = BPF_NOEXIST))
        emit(Insn(CALL, imm = H_UPDATE))
        val insertFailed = emit(Insn(JNE_IMM, dst = 0))
        ldMap(1, witnessMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -192))
        emit(Insn(CALL, imm = H_LOOKUP))
        val lookupFailed = emit(Insn(JEQ_IMM, dst = 0))
        val returnToCounter = emit(Insn(JA))

        val failureExits = mutableListOf<Int>()

        fun emitFailure(key: Int): Int {
            val start = program.size
            // Ambient JVM openat calls before the shared arm do not invalidate a measured fork.
            emit(Insn(MOV_IMM, dst = 5, imm = EARLY_TARGET_ARM_KEY))
            emit(Insn(STX_W, dst = FP, src = 5, off = -120))
            ldMap(1, failureMapIndex)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -120))
            emit(Insn(CALL, imm = H_LOOKUP))
            val noArm = emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(LDX_DW, dst = 5, src = 0))
            val unarmed = emit(Insn(JNE_IMM, dst = 5, imm = 1))
            emitPreGateFailureCounter(program, failureMapIndex, key, emit, ldMap)
            val exit = emit(Insn(JA))
            failureExits += exit
            listOf(noArm, unarmed).forEach { index -> program[index] = program[index].copy(off = (exit - index - 1).toShort()) }
            return start
        }
        val noStorageHandler = emitFailure(if (raw) 9 else 10)
        val noInvocationHandler = emitFailure(if (raw) 11 else 12)
        val mapFailureHandler = emitFailure(if (raw) 13 else 14)
        val complete = program.size
        (listOf(otherSyscall, otherTarget, counted) + failureExits).forEach { index ->
            program[index] = program[index].copy(off = (complete - index - 1).toShort())
        }
        listOf(noTask, noStorage).forEach { index ->
            program[index] = program[index].copy(off = (noStorageHandler - index - 1).toShort())
        }
        program[noInvocation] = program[noInvocation].copy(off = (noInvocationHandler - noInvocation - 1).toShort())
        listOf(insertFailed, lookupFailed).forEach { index ->
            program[index] = program[index].copy(off = (mapFailureHandler - index - 1).toShort())
        }
        program[newInvocation] = program[newInvocation].copy(off = (insert - newInvocation - 1).toShort())
        program[returnToCounter] = program[returnToCounter].copy(off = (addCounter - returnToCounter - 1).toShort())
    }

    /**
     * Minimal benchmark-only denominator: validates a declared directory descriptor and
     * target TGID, then increments only the bounded CPU counter. It intentionally performs
     * no per-descriptor map mutation.
     */
    public fun buildMinimalSysEnterAuditProgram(): List<Insn> = buildSysEnterAuditProgram(rawTracepoint = false, descriptorCounts = false, earlyTargetCount = false)

    /** x86_64 raw-tracepoint form of the minimal benchmark-only audit. */
    public fun buildMinimalRawTracepointSysEnterAuditProgram(): List<Insn> = buildSysEnterAuditProgram(rawTracepoint = true, descriptorCounts = false, earlyTargetCount = false)

    /** No descriptor map or argument read: compare target openat deliveries between two attachments. */
    private fun emitPreDecodeTargetCounter(
        program: MutableList<Insn>,
        sessionMapIndex: Int,
        countMapIndex: Int,
        countKey: Int,
        emit: (Insn) -> Int,
        ldMap: (Int, Int) -> Unit,
    ) {
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 5, off = -120))
        ldMap(1, sessionMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -120))
        emit(Insn(CALL, imm = H_LOOKUP))
        val noSession = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_W, dst = 4, src = 0, off = 4))
        emit(Insn(MOV_REG, dst = 5, src = 8))
        emit(Insn(RSH_IMM, dst = 5, imm = PID_TGID_HIGH_HALF_SHIFT))
        val otherTarget = emit(Insn(JNE_REG, dst = 5, src = 4))
        emit(Insn(MOV_IMM, dst = 5, imm = EARLY_TARGET_ARM_KEY))
        emit(Insn(STX_W, dst = FP, src = 5, off = -120))
        ldMap(1, countMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -120))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingArm = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_DW, dst = 5, src = 0))
        val notArmed = emit(Insn(JNE_IMM, dst = 5, imm = 1))
        emit(Insn(MOV_IMM, dst = 5, imm = countKey))
        emit(Insn(STX_W, dst = FP, src = 5, off = -120))
        ldMap(1, countMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -120))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingCounter = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        val afterCounter = program.size
        listOf(noSession, otherTarget, missingArm, notArmed, missingCounter).forEach { index ->
            program[index] = program[index].copy(off = (afterCounter - index - 1).toShort())
        }
    }

    /** A bounded per-ID checkpoint before consulting the mutable session map. */
    private fun emitPreGateDescriptorCounter(
        program: MutableList<Insn>,
        targetTgid: Int,
        rawTracepoint: Boolean,
        mainProgram: Boolean,
        armMapIndex: Int,
        descriptorMapIndex: Int,
        beforeOffset: Int,
        emit: (Insn) -> Int,
        ldMap: (Int, Int) -> Unit,
    ) {
        require(targetTgid > 0)
        emit(Insn(LDX_W, dst = 5, src = 9, off = 8))
        val otherSyscall = emit(Insn(JNE_IMM, dst = 5, imm = TARGET_OPENAT_SYSCALL_NUMBER))
        emit(Insn(MOV_REG, dst = 5, src = 8))
        emit(Insn(RSH_IMM, dst = 5, imm = PID_TGID_HIGH_HALF_SHIFT))
        val otherTarget = emit(Insn(JNE_IMM, dst = 5, imm = targetTgid))
        emit(Insn(MOV_IMM, dst = 5, imm = EARLY_TARGET_ARM_KEY))
        emit(Insn(STX_W, dst = FP, src = 5, off = -120))
        ldMap(1, armMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -120))
        emit(Insn(CALL, imm = H_LOOKUP))
        val noArm = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_DW, dst = 5, src = 0))
        val notArmed = emit(Insn(JNE_IMM, dst = 5, imm = 1))
        val readFailure: Int?
        if (rawTracepoint) {
            emit(Insn(LDX_DW, dst = 3, src = 9, off = 0))
            emit(Insn(ADD_IMM, dst = 3, imm = X86_64_PT_REGS_DI_OFFSET))
            emit(Insn(MOV_REG, dst = 1, src = FP))
            emit(Insn(ADD_IMM, dst = 1, imm = -88))
            emit(Insn(MOV_IMM, dst = 2, imm = 8))
            emit(Insn(CALL, imm = H_PROBE_READ_KERNEL))
            readFailure = emit(Insn(JNE_IMM, dst = 0))
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -88))
        } else {
            readFailure = null
            emit(Insn(LDX_DW, dst = 5, src = 9, off = 16))
        }
        emit(Insn(STX_W, dst = FP, src = 5, off = -88))
        emit(Insn(LDX_W, dst = 5, src = FP, off = -88))
        val ambientOutOfRange = emit(Insn(JGE_IMM, dst = 5, imm = TierEbpfEngine.BENCHMARK_AUDIT_MAX_DESCRIPTORS))
        ldMap(1, descriptorMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -88))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingMapEntry = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_DW, dst = 5, src = 0, off = TierEPreGateAuditCount.DECLARED_OFFSET.toShort()))
        val unrelatedDescriptor = emit(Insn(JNE_IMM, dst = 5, imm = 1))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5, off = beforeOffset.toShort()))
        emit(Insn(STX_W, dst = FP, src = 5, off = V4_ELIGIBILITY_STACK_OFFSET.toShort()))
        emit(Insn(LDX_W, dst = 5, src = FP, off = -88))
        emit(Insn(STX_W, dst = FP, src = 5, off = V4_VALIDATED_FD_STACK_OFFSET.toShort()))
        val counted = emit(Insn(JA))
        val lookupFailureHandler = program.size
        emitPreGateFailureCounter(program, armMapIndex, if (mainProgram) V4_MAIN_LOOKUP_FAILURE_KEY else V4_RAW_LOOKUP_FAILURE_KEY, emit, ldMap)
        val countedLookupFailure = emit(Insn(JA))
        val readFailureHandler = program.size
        if (rawTracepoint) {
            emitPreGateFailureCounter(program, armMapIndex, if (mainProgram) V4_MAIN_READ_FAILURE_KEY else V4_RAW_READ_FAILURE_KEY, emit, ldMap)
        }
        val complete = program.size
        listOf(otherSyscall, otherTarget, noArm, notArmed, ambientOutOfRange, unrelatedDescriptor, counted, countedLookupFailure).forEach { index ->
            program[index] = program[index].copy(off = (complete - index - 1).toShort())
        }
        program[missingMapEntry] = program[missingMapEntry].copy(off = (lookupFailureHandler - missingMapEntry - 1).toShort())
        readFailure?.let { index -> program[index] = program[index].copy(off = (readFailureHandler - index - 1).toShort()) }
    }

    private fun emitPreGateFailureCounter(
        program: MutableList<Insn>,
        armMapIndex: Int,
        key: Int,
        emit: (Insn) -> Int,
        ldMap: (Int, Int) -> Unit,
    ) {
        emit(Insn(MOV_IMM, dst = 5, imm = key))
        emit(Insn(STX_W, dst = FP, src = 5, off = -120))
        ldMap(1, armMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -120))
        emit(Insn(CALL, imm = H_LOOKUP))
        val noCounter = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        program[noCounter] = program[noCounter].copy(off = (program.size - noCounter - 1).toShort())
    }

    private fun emitPostSessionDescriptorCounter(
        program: MutableList<Insn>,
        descriptorMapIndex: Int,
        armMapIndex: Int,
        failureKey: Int,
        afterOffset: Int,
        emit: (Insn) -> Int,
        ldMap: (Int, Int) -> Unit,
    ) {
        emit(Insn(LDX_W, dst = 5, src = FP, off = V4_ELIGIBILITY_STACK_OFFSET.toShort()))
        val notEligible = emit(Insn(JEQ_IMM, dst = 5))
        emit(Insn(LDX_W, dst = 5, src = FP, off = V4_VALIDATED_FD_STACK_OFFSET.toShort()))
        val ambientOutOfRange = emit(Insn(JGE_IMM, dst = 5, imm = TierEbpfEngine.BENCHMARK_AUDIT_MAX_DESCRIPTORS))
        ldMap(1, descriptorMapIndex)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = V4_VALIDATED_FD_STACK_OFFSET))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingEntry = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_DW, dst = 5, src = 0, off = TierEPreGateAuditCount.DECLARED_OFFSET.toShort()))
        val unrelatedDescriptor = emit(Insn(JNE_IMM, dst = 5, imm = 1))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5, off = afterOffset.toShort()))
        val counted = emit(Insn(JA))
        val failedLookup = program.size
        emitPreGateFailureCounter(program, armMapIndex, failureKey, emit, ldMap)
        val complete = program.size
        listOf(notEligible, ambientOutOfRange, unrelatedDescriptor, counted).forEach { index ->
            program[index] = program[index].copy(off = (complete - index - 1).toShort())
        }
        program[missingEntry] = program[missingEntry].copy(off = (failedLookup - missingEntry - 1).toShort())
    }

    private fun buildSysEnterAuditProgram(
        rawTracepoint: Boolean,
        descriptorCounts: Boolean,
        earlyTargetCount: Boolean,
        benchmarkTargetTgid: Int? = null,
        invocationWitness: Boolean = false,
    ): List<Insn> {
        val program = mutableListOf<Insn>()

        fun emit(instruction: Insn): Int {
            program += instruction
            return program.lastIndex
        }

        fun loadMap(
            destination: Int,
            index: Int,
        ) {
            emit(Insn(LD_MAP_FD, dst = destination, src = PSEUDO_FD, imm = index))
            emit(Insn(code = 0x00))
        }

        emit(Insn(MOV_REG, dst = 9, src = 1))
        emit(Insn(CALL, imm = H_PID_TGID))
        emit(Insn(MOV_REG, dst = 8, src = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 5, off = -4))
        if (benchmarkTargetTgid != null) {
            emit(Insn(STX_W, dst = FP, src = 5, off = V4_ELIGIBILITY_STACK_OFFSET.toShort()))
            emit(Insn(STX_W, dst = FP, src = 5, off = V4_VALIDATED_FD_STACK_OFFSET.toShort()))
        }

        // raw_syscalls/sys_enter: syscall id is u64@8 and args[0] is u64@16.
        emit(Insn(LDX_W, dst = 5, src = 9, off = 8))
        val openat = emit(Insn(JEQ_IMM, dst = 5, imm = 257))
        val nonOpenatFamily = emit(Insn(JNE_IMM, dst = 5, imm = 437))
        emit(Insn(MOV_IMM, dst = 6, imm = 8))
        val openatFamily = emit(Insn(JA))
        val openatCounter = program.size
        emit(Insn(MOV_IMM, dst = 6, imm = 0))
        val descriptorLookup = program.size
        if (benchmarkTargetTgid != null) {
            emitInvocationWitness(
                program,
                benchmarkTargetTgid,
                RAW_INVOCATION_STORAGE_MAP_INDEX,
                RAW_INVOCATION_WITNESS_MAP_INDEX,
                RAW_PRE_DECODE_TARGET_MAP_INDEX,
                true,
                invocationWitness,
                ::emit,
                ::loadMap,
            )
            val notOpenat = emit(Insn(JNE_IMM, dst = 6))
            emitPreGateDescriptorCounter(
                program,
                benchmarkTargetTgid,
                rawTracepoint,
                false,
                RAW_PRE_DECODE_TARGET_MAP_INDEX,
                RAW_PRE_GATE_DESCRIPTOR_MAP_INDEX,
                TierEPreGateAuditCount.RAW_BEFORE_OFFSET,
                ::emit,
                ::loadMap,
            )
            program[notOpenat] = program[notOpenat].copy(off = (program.size - notOpenat - 1).toShort())
        }
        if (earlyTargetCount) {
            val notOpenat = emit(Insn(JNE_IMM, dst = 6))
            emitPreDecodeTargetCounter(program, 1, RAW_PRE_DECODE_TARGET_MAP_INDEX, 1, ::emit, ::loadMap)
            program[notOpenat] = program[notOpenat].copy(off = (program.size - notOpenat - 1).toShort())
        }
        program[openat] = program[openat].copy(off = (openatCounter - openat - 1).toShort())
        program[openatFamily] = program[openatFamily].copy(off = (descriptorLookup - openatFamily - 1).toShort())
        val rawArgumentReadFailure: Int?
        if (rawTracepoint) {
            emit(Insn(LDX_DW, dst = 3, src = 9, off = 0)) // raw args[0] = pt_regs *
            emit(Insn(ADD_IMM, dst = 3, imm = X86_64_PT_REGS_DI_OFFSET))
            emit(Insn(MOV_REG, dst = 1, src = FP))
            emit(Insn(ADD_IMM, dst = 1, imm = -8))
            emit(Insn(MOV_IMM, dst = 2, imm = 8))
            emit(Insn(CALL, imm = H_PROBE_READ_KERNEL))
            rawArgumentReadFailure = emit(Insn(JNE_IMM, dst = 0))
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -8))
        } else {
            rawArgumentReadFailure = null
            emit(Insn(LDX_DW, dst = 5, src = 9, off = 16))
        }
        emit(Insn(STX_W, dst = FP, src = 5, off = -4))
        loadMap(1, 0)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -4))
        emit(Insn(CALL, imm = H_LOOKUP))
        val undeclaredDescriptor = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_REG, dst = 7, src = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 7, src = 5, off = RAW_AUDIT_PRE_SESSION_OFFSET.toShort()))

        // Audit the session gate only after finding a declared descriptor. The benchmark
        // can now distinguish a syscall the raw tracepoint never matched from one rejected
        // by the global attachment's session filter.
        loadMap(1, 1)
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 5, off = -12))
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -12))
        emit(Insn(CALL, imm = H_LOOKUP))
        val noSession = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_W, dst = 4, src = 0, off = 4))
        emit(Insn(MOV_REG, dst = 5, src = 8))
        emit(Insn(RSH_IMM, dst = 5, imm = 32))
        val wrongTarget = emit(Insn(JNE_REG, dst = 5, src = 4))
        if (benchmarkTargetTgid != null) {
            val notOpenat = emit(Insn(JNE_IMM, dst = 6))
            emitPostSessionDescriptorCounter(
                program,
                RAW_PRE_GATE_DESCRIPTOR_MAP_INDEX,
                RAW_PRE_DECODE_TARGET_MAP_INDEX,
                V4_RAW_POST_LOOKUP_FAILURE_KEY,
                TierEPreGateAuditCount.RAW_AFTER_OFFSET,
                ::emit,
                ::loadMap,
            )
            program[notOpenat] = program[notOpenat].copy(off = (program.size - notOpenat - 1).toShort())
        }

        // The bounded per-CPU array is diagnostic-only and counts only target
        // workload syscalls that have passed the session gate.
        emit(Insn(STX_DW, dst = FP, src = 7, off = -24))
        emit(Insn(CALL, imm = H_SMP_PROCESSOR_ID))
        emit(Insn(STX_W, dst = FP, src = 0, off = -16))
        loadMap(1, 3)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -16))
        emit(Insn(CALL, imm = H_LOOKUP))
        val noCpuCounter = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        val restoreDescriptorCounter = program.size
        emit(Insn(LDX_DW, dst = 7, src = FP, off = -24))
        program[noCpuCounter] = program[noCpuCounter].copy(off = (restoreDescriptorCounter - noCpuCounter - 1).toShort())

        val incrementedOpenat2: Int?
        val isOpenat: Int?
        val incrementOpenat: Int?
        if (descriptorCounts) {
            emit(Insn(MOV_IMM, dst = 5, imm = 1))
            isOpenat = emit(Insn(JEQ_IMM, dst = 6))
            emit(Insn(ATOMIC_ADD_DW, dst = 7, src = 5, off = RAW_AUDIT_OPENAT2_OFFSET.toShort()))
            incrementedOpenat2 = emit(Insn(JA))
            incrementOpenat = program.size
            emit(Insn(ATOMIC_ADD_DW, dst = 7, src = 5, off = RAW_AUDIT_OPENAT_OFFSET.toShort()))
        } else {
            incrementedOpenat2 = null
            isOpenat = null
            incrementOpenat = null
        }
        val complete = emit(Insn(JA))
        val noSessionHandler = program.size
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 7, src = 5, off = RAW_AUDIT_NO_SESSION_OFFSET.toShort()))
        val completedNoSession = emit(Insn(JA))
        val wrongTargetHandler = program.size
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 7, src = 5, off = RAW_AUDIT_WRONG_TARGET_OFFSET.toShort()))
        val completedWrongTarget = emit(Insn(JA))

        val exit = program.size
        emit(Insn(MOV_IMM, dst = 0, imm = 0))
        emit(Insn(EXIT))
        val rawArgumentReadFailureHandler = if (rawTracepoint) {
            program.size.also {
                loadMap(1, 2)
                emit(Insn(MOV_IMM, dst = 5, imm = RAW_AUDIT_ARGUMENT_READ_FAILURE_COUNTER_INDEX))
                emit(Insn(STX_W, dst = FP, src = 5, off = -4))
                emit(Insn(MOV_REG, dst = 2, src = FP))
                emit(Insn(ADD_IMM, dst = 2, imm = -4))
                emit(Insn(CALL, imm = H_LOOKUP))
                val missingCounter = emit(Insn(JEQ_IMM, dst = 0))
                emit(Insn(MOV_IMM, dst = 5, imm = 1))
                emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
                val counted = emit(Insn(JA))
                program[missingCounter] = program[missingCounter].copy(off = (exit - missingCounter - 1).toShort())
                program[counted] = program[counted].copy(off = (exit - counted - 1).toShort())
            }
        } else {
            null
        }
        listOfNotNull(nonOpenatFamily, undeclaredDescriptor, incrementedOpenat2, complete, completedNoSession, completedWrongTarget).forEach { index ->
            program[index] = program[index].copy(off = (exit - index - 1).toShort())
        }
        program[noSession] = program[noSession].copy(off = (noSessionHandler - noSession - 1).toShort())
        program[wrongTarget] = program[wrongTarget].copy(off = (wrongTargetHandler - wrongTarget - 1).toShort())
        if (isOpenat != null && incrementOpenat != null) {
            program[isOpenat] = program[isOpenat].copy(off = (incrementOpenat - isOpenat - 1).toShort())
        }
        rawArgumentReadFailure?.let { index ->
            program[index] = program[index].copy(off = (requireNotNull(rawArgumentReadFailureHandler) - index - 1).toShort())
        }
        return program.toList()
    }

    /**
     * Builds the tracepoint/raw_syscalls/sys_enter eBPF program for capturing syscall events with active invocation state.
     */
    public fun buildSysEnterProgram(options: TierEOptions = TierEOptions()): List<Insn> = buildSysEnterProgram(options, rawTracepoint = false)

    private fun emitAuditFailureInstructions(
        program: MutableList<Insn>,
        counterIndex: Int,
        emit: (Insn) -> Int,
        ldMap: (Int, Int) -> Unit,
    ) {
        emit(Insn(MOV_IMM, dst = 5, imm = counterIndex))
        emit(Insn(STX_W, dst = FP, src = 5, off = -120))
        ldMap(1, COUNTER_MAP_INDEX)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -120))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingCounter = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        val complete = program.size
        program[missingCounter] = program[missingCounter].copy(off = (complete - missingCounter - 1).toShort())
    }

    /** Benchmark-only main-program ingress, before the retained full-width syscall audit gate. */
    private fun emitExactAdmissionAuditSetup(
        program: MutableList<Insn>,
        rawTracepoint: Boolean,
        earlyTargetCount: Boolean,
        emit: (Insn) -> Int,
        ldMap: (Int, Int) -> Unit,
        loadSyscallNumber: () -> Unit,
        emitCounter: (Int) -> Unit,
        emitFailureCounter: (Int) -> Unit,
    ) {
        emit(Insn(STX_W, dst = FP, src = 5, off = -100))
        emit(Insn(LDX_W, dst = 5, src = 9, off = 8))
        val notOpenatLow32 = emit(Insn(JNE_IMM, dst = 5, imm = 257))
        if (earlyTargetCount) {
            emitPreDecodeTargetCounter(program, MAIN_SESSION_MAP_INDEX, MAIN_PRE_DECODE_TARGET_MAP_INDEX, 0, emit, ldMap)
        }
        val argumentReadFailure: Int?
        if (rawTracepoint) {
            emit(Insn(LDX_DW, dst = 3, src = 9, off = 0))
            emit(Insn(ADD_IMM, dst = 3, imm = X86_64_SYSCALL_ARGUMENT_OFFSETS[0]))
            emit(Insn(MOV_REG, dst = 1, src = FP))
            emit(Insn(ADD_IMM, dst = 1, imm = -96))
            emit(Insn(MOV_IMM, dst = 2, imm = 8))
            emit(Insn(CALL, imm = H_PROBE_READ_KERNEL))
            argumentReadFailure = emit(Insn(JNE_IMM, dst = 0))
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -96))
        } else {
            argumentReadFailure = null
            emit(Insn(LDX_DW, dst = 5, src = 9, off = 16))
        }
        emit(Insn(STX_W, dst = FP, src = 5, off = -88))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(STX_W, dst = FP, src = 5, off = -100))
        emitCounter(EXACT_ADMISSION_AUDIT_LOW32_HANDLER_ENTERED_OFFSET)
        loadSyscallNumber()
        val notOpenat = emit(Insn(JNE_IMM, dst = 5, imm = 257))
        emitCounter(EXACT_ADMISSION_AUDIT_HANDLER_ENTERED_OFFSET)
        val auditSetupComplete = if (rawTracepoint) emit(Insn(JA)) else null
        val readFailureHandler = if (rawTracepoint) {
            program.size.also { emitFailureCounter(EXACT_ADMISSION_AUDIT_ARGUMENT_READ_FAILURE_COUNTER_INDEX) }
        } else {
            null
        }
        val afterAuditSetup = program.size
        program[notOpenatLow32] = program[notOpenatLow32].copy(off = (afterAuditSetup - notOpenatLow32 - 1).toShort())
        program[notOpenat] = program[notOpenat].copy(off = (afterAuditSetup - notOpenat - 1).toShort())
        auditSetupComplete?.let { complete ->
            program[complete] = program[complete].copy(off = (afterAuditSetup - complete - 1).toShort())
        }
        argumentReadFailure?.let { failure ->
            program[failure] = program[failure].copy(off = (requireNotNull(readFailureHandler) - failure - 1).toShort())
        }
    }

    /** x86_64 raw-tracepoint program with the same 88-byte ring record. */
    public fun buildRawTracepointSysEnterProgram(options: TierEOptions = TierEOptions()): List<Insn> = buildSysEnterProgram(options, rawTracepoint = true)

    internal fun buildBoundaryDiagnosticSysEnterProgram(
        options: TierEOptions,
        targetTgid: Int,
    ): List<Insn> = buildSysEnterProgram(options, rawTracepoint = true, boundaryTarget = targetTgid)

    internal fun buildBoundaryDiagnosticMarkerProgram(
        options: TierEOptions,
        targetTgid: Int,
    ): List<Insn> = buildMarkerProgram(options, targetTgid)

    public fun buildRawTracepointSysEnterProgram(
        options: TierEOptions,
        benchmarkTargetTgid: Int,
    ): List<Insn> = buildSysEnterProgram(options, rawTracepoint = true, benchmarkTargetTgid = benchmarkTargetTgid)

    private fun buildSysEnterProgram(
        options: TierEOptions,
        rawTracepoint: Boolean,
        benchmarkTargetTgid: Int? = null,
        boundaryTarget: Int? = null,
    ): List<Insn> {
        if (options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED) {
            require(options.markerVersion == MarkerVersion.V2) {
                "coverage recovery requires marker v2"
            }
        }
        val p = mutableListOf<Insn>()
        val boundary = boundaryTarget?.let { BoundaryEmitter(p, it, marker = false) }
        val kernelCoverageMode =
            if (options.emissionMode == TierEEmissionMode.UNIQUE_STACK_SYSCALL) options.kernelCoverageMode else TierEKernelCoverageMode.NONE

        fun emit(i: Insn): Int {
            p += i
            return p.size - 1
        }

        fun ldMap(
            dst: Int,
            idx: Int,
        ) {
            emit(Insn(LD_MAP_FD, dst = dst, src = PSEUDO_FD, imm = idx))
            emit(Insn(code = 0x00))
        }

        val exits = mutableListOf<Int>()

        fun exitIfZero(reg: Int) {
            exits.add(emit(Insn(JEQ_IMM, dst = reg)))
        }

        fun loadSyscallNumber(destination: Int = 5) {
            // Both raw tracepoint and typed tracepoint contexts have id at +8.
            emit(Insn(LDX_DW, dst = destination, src = 9, off = 8))
        }

        fun loadArgument(index: Int) {
            if (!rawTracepoint) {
                emit(Insn(LDX_DW, dst = 5, src = 9, off = (16 + index * 8).toShort()))
                return
            }
            emit(Insn(LDX_DW, dst = 3, src = 9, off = 0)) // raw args[0] = pt_regs *
            emit(Insn(ADD_IMM, dst = 3, imm = X86_64_SYSCALL_ARGUMENT_OFFSETS[index]))
            emit(Insn(MOV_REG, dst = 1, src = FP))
            emit(Insn(ADD_IMM, dst = 1, imm = -96))
            emit(Insn(MOV_IMM, dst = 2, imm = 8))
            emit(Insn(CALL, imm = H_PROBE_READ_KERNEL))
            if (options.allTargetCapture) {
                val readSucceeded = emit(Insn(JEQ_IMM, dst = 0))
                emit(Insn(MOV_IMM, dst = 5, imm = 0))
                emit(Insn(LDX_W, dst = 4, src = FP, off = -8))
                emit(Insn(OR_IMM, dst = 4, imm = SyscallInvocationEvent.FLAG_ARGUMENT_READ_FAILED))
                emit(Insn(STX_W, dst = FP, src = 4, off = -8))
                val done = emit(Insn(JA))
                val goodRead = p.size
                emit(Insn(LDX_DW, dst = 5, src = FP, off = -96))
                val complete = p.size
                p[readSucceeded] = p[readSucceeded].copy(off = (goodRead - readSucceeded - 1).toShort())
                p[done] = p[done].copy(off = (complete - done - 1).toShort())
            } else {
                emit(Insn(LDX_DW, dst = 5, src = FP, off = -96))
            }
        }

        fun emitRecoveryEdgeInsert() {
            // Key (24B at FP-280): session epoch u64 @-280, stack u64 @-272,
            // syscall s32 @-264, flags u32 @-260. The current session epoch
            // is the zero-extended session tag configured before admission.
            // Value (96B at FP-256) mirrors the 88-byte ring record plus
            // attachment generation and reserved zero at offsets 88/92.
            // Zero-invocation diagnostic records (benchmark-only marker-loss
            // probes) never become retained edges; they fall through to the
            // unchanged ring path below.
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -24))
            val noRecoveryContext = emit(Insn(JEQ_IMM, dst = 5))
            loadSyscallNumber()
            emit(Insn(STX_W, dst = FP, src = 5, off = -264))
            emit(Insn(LDX_W, dst = 5, src = 7, off = 0))
            emit(Insn(STX_DW, dst = FP, src = 5, off = -280))
            emit(Insn(LDX_DW, dst = 5, src = 6, off = 24))
            emit(Insn(STX_DW, dst = FP, src = 5, off = -272))
            emit(Insn(LDX_W, dst = 5, src = FP, off = -8))
            emit(Insn(STX_W, dst = FP, src = 5, off = -260))
            emit(Insn(CALL, imm = H_KTIME))
            emit(Insn(STX_DW, dst = FP, src = 0, off = -256))
            emit(Insn(MOV_REG, dst = 5, src = 8))
            emit(Insn(RSH_IMM, dst = 5, imm = 32))
            emit(Insn(STX_W, dst = FP, src = 5, off = -248))
            emit(Insn(STX_W, dst = FP, src = 8, off = -244))
            emit(Insn(LDX_W, dst = 5, src = FP, off = -264))
            emit(Insn(STX_W, dst = FP, src = 5, off = -240))
            emit(Insn(LDX_W, dst = 5, src = FP, off = -260))
            emit(Insn(STX_W, dst = FP, src = 5, off = -236))
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -24))
            emit(Insn(STX_DW, dst = FP, src = 5, off = -232))
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -16))
            emit(Insn(STX_DW, dst = FP, src = 5, off = -224))
            repeat(SyscallInvocationEvent.ARGUMENT_COUNT) { index ->
                loadArgument(index)
                emit(Insn(STX_DW, dst = FP, src = 5, off = (-216 + index * 8).toShort()))
            }
            emit(Insn(LDX_W, dst = 5, src = FP, off = -36))
            emit(Insn(STX_W, dst = FP, src = 5, off = -168))
            emit(Insn(MOV_IMM, dst = 5, imm = 0))
            emit(Insn(STX_W, dst = FP, src = 5, off = -164))
            ldMap(1, RECOVERY_MAP_INDEX)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -280))
            emit(Insn(MOV_REG, dst = 3, src = FP))
            emit(Insn(ADD_IMM, dst = 3, imm = -256))
            emit(Insn(MOV_IMM, dst = 4, imm = BPF_NOEXIST))
            emit(Insn(CALL, imm = H_UPDATE))
            val inserted = emit(Insn(JEQ_IMM, dst = 0))
            // BPF_NOEXIST returns -EEXIST (17) when the edge was already
            // retained. That is normal repetition, not a failure.
            emit(Insn(MOV_REG, dst = 5, src = 0))
            emit(Insn(ADD_IMM, dst = 5, imm = 17))
            val alreadyRetained = emit(Insn(JEQ_IMM, dst = 5))
            // Other failures are explicit: count them and continue to the
            // ring attempt exactly as today. Ring delivery is unchanged.
            emit(Insn(MOV_IMM, dst = 5, imm = RECOVERY_INSERTION_FAILURE_COUNTER_INDEX))
            emit(Insn(STX_W, dst = FP, src = 5, off = -4))
            ldMap(1, COUNTER_MAP_INDEX)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -4))
            emit(Insn(CALL, imm = H_LOOKUP))
            val missingFailureCounter = emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_IMM, dst = 5, imm = 1))
            emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
            val recoveryDone = p.size
            p[inserted] = p[inserted].copy(off = (recoveryDone - inserted - 1).toShort())
            p[alreadyRetained] = p[alreadyRetained].copy(off = (recoveryDone - alreadyRetained - 1).toShort())
            p[missingFailureCounter] = p[missingFailureCounter].copy(off = (recoveryDone - missingFailureCounter - 1).toShort())
            p[noRecoveryContext] = p[noRecoveryContext].copy(off = (recoveryDone - noRecoveryContext - 1).toShort())
        }

        fun emitAuditFailureCounter(counterIndex: Int) = emitAuditFailureInstructions(p, counterIndex, ::emit, ::ldMap)

        fun emitExactAdmissionAuditCounter(offset: Int) {
            if (!options.benchmarkExactAdmissionAudit) return
            emit(Insn(LDX_W, dst = 5, src = FP, off = -100))
            val notEligible = emit(Insn(JEQ_IMM, dst = 5))
            ldMap(1, EXACT_ADMISSION_AUDIT_MAP_INDEX)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -88))
            emit(Insn(CALL, imm = H_LOOKUP))
            val missingEntry = emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_IMM, dst = 5, imm = 1))
            emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5, off = offset.toShort()))
            val counted = emit(Insn(JA))
            val missingEntryHandler = p.size
            emitAuditFailureCounter(EXACT_ADMISSION_AUDIT_LOOKUP_FAILURE_COUNTER_INDEX)
            val complete = p.size
            p[notEligible] = p[notEligible].copy(off = (complete - notEligible - 1).toShort())
            p[missingEntry] = p[missingEntry].copy(off = (missingEntryHandler - missingEntry - 1).toShort())
            p[counted] = p[counted].copy(off = (complete - counted - 1).toShort())
        }

        emit(Insn(MOV_REG, dst = 9, src = 1))
        val notInPidNamespace = emitReadPidTgid(options.pidNamespace, NS_PID_INFO_STACK_OFFSET, ::emit)
        emit(Insn(MOV_REG, dst = 8, src = 0))
        boundary?.entry()
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 5, off = -4))

        if (benchmarkTargetTgid != null) {
            require(options.benchmarkRawSysEnterAudit && options.benchmarkExactAdmissionAudit && rawTracepoint)
            emit(Insn(STX_W, dst = FP, src = 5, off = V4_ELIGIBILITY_STACK_OFFSET.toShort()))
            emit(Insn(STX_W, dst = FP, src = 5, off = V4_VALIDATED_FD_STACK_OFFSET.toShort()))
            emitInvocationWitness(
                p,
                benchmarkTargetTgid,
                0,
                MAIN_INVOCATION_WITNESS_MAP_INDEX,
                MAIN_PRE_DECODE_TARGET_MAP_INDEX,
                false,
                options.benchmarkInvocationIdWitness,
                ::emit,
                ::ldMap,
            )
            emitPreGateDescriptorCounter(
                p,
                benchmarkTargetTgid,
                true,
                true,
                MAIN_PRE_DECODE_TARGET_MAP_INDEX,
                MAIN_PRE_GATE_DESCRIPTOR_MAP_INDEX,
                TierEPreGateAuditCount.MAIN_BEFORE_OFFSET,
                ::emit,
                ::ldMap,
            )
            // The v4 probe may leave r5 holding a successful count or a syscall ID.
            // The existing audit setup stores r5 as its initial eligibility flag.
            emit(Insn(MOV_IMM, dst = 5, imm = 0))
        }
        if (options.benchmarkExactAdmissionAudit) {
            emitExactAdmissionAuditSetup(
                p,
                rawTracepoint,
                options.benchmarkRawSysEnterAudit,
                ::emit,
                ::ldMap,
                { loadSyscallNumber() },
                ::emitExactAdmissionAuditCounter,
                ::emitAuditFailureCounter,
            )
        }

        // Reject every process except the configured target before consulting
        // task storage. This is required because both the raw tracepoint and
        // dynamic uprobe attachment are system-wide.
        ldMap(1, 3)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -4))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingSession = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_W, dst = 4, src = 0, off = 4))
        boundary?.field(BoundaryLayout.RECORD_WORDS, R_CONTROL, 0)
        emit(Insn(MOV_REG, dst = 5, src = 8))
        emit(Insn(RSH_IMM, dst = 5, imm = 32))
        val wrongTarget = emit(Insn(JNE_REG, dst = 5, src = 4))
        emit(Insn(MOV_REG, dst = 7, src = 0))
        if (benchmarkTargetTgid != null) {
            emit(Insn(LDX_W, dst = 5, src = 9, off = 8))
            val notOpenat = emit(Insn(JNE_IMM, dst = 5, imm = TARGET_OPENAT_SYSCALL_NUMBER))
            emitPostSessionDescriptorCounter(
                p,
                MAIN_PRE_GATE_DESCRIPTOR_MAP_INDEX,
                MAIN_PRE_DECODE_TARGET_MAP_INDEX,
                V4_MAIN_POST_LOOKUP_FAILURE_KEY,
                TierEPreGateAuditCount.MAIN_AFTER_OFFSET,
                ::emit,
                ::ldMap,
            )
            p[notOpenat] = p[notOpenat].copy(off = (p.size - notOpenat - 1).toShort())
        }
        emitExactAdmissionAuditCounter(EXACT_ADMISSION_AUDIT_SESSION_MATCHED_OFFSET)

        // Count before reading marker attachment. Otherwise a handler could
        // read the old attached state, be preempted during detach, and start
        // producing only after userspace observed an empty counter.
        // bpf_map_lookup_elem returns through r0, so retain the session-map
        // value in callee-saved r7 until marker state has been read.
        emit(Insn(STX_DW, dst = FP, src = 7, off = -112))
        ldMap(1, IN_FLIGHT_MAP_INDEX)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -4))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingInFlightCounter = emit(Insn(JEQ_IMM, dst = 0))
        boundary?.constant(BoundaryLayout.WORD_4, 1, BoundaryLayout.WORD_4_BIT)
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        emitExactAdmissionAuditCounter(EXACT_ADMISSION_AUDIT_IN_FLIGHT_ADMITTED_OFFSET)
        emit(Insn(LDX_DW, dst = 7, src = FP, off = -112))
        // Count a target handler before reading this independent gate. A
        // handler preempted after an enabled read must remain visible to the
        // final quiescence wait even after userspace disables new capture.
        val captureDisabled = if (options.allTargetCapture) {
            emit(Insn(LDX_W, dst = 5, src = 7, off = 16))
            boundary?.field(BoundaryLayout.WORD_1, R_SCRATCH, 1)
            emit(Insn(JEQ_IMM, dst = 5))
        } else {
            null
        }
        val missingCaptureAdmissionCounter = if (options.allTargetCapture) {
            emit(Insn(MOV_IMM, dst = 5, imm = 13))
            emit(Insn(STX_W, dst = FP, src = 5, off = -4))
            ldMap(1, COUNTER_MAP_INDEX)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -4))
            emit(Insn(CALL, imm = H_LOOKUP))
            val missing = emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_IMM, dst = 5, imm = 1))
            emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
            missing
        } else {
            null
        }
        emit(Insn(LDX_W, dst = 5, src = 7, off = 8))
        boundary?.field(BoundaryLayout.WORD_2, R_SCRATCH, 2)
        val markerDetached = emit(Insn(JEQ_IMM, dst = 5))
        val markerAttached = emit(Insn(JA))

        // Active marker admission is the Tier E observation boundary. A
        // detached marker never reads task storage, so an old state cannot
        // leak into a later session.
        val activeMarkerObservation = p.size
        emitExactAdmissionAuditCounter(EXACT_ADMISSION_AUDIT_MARKER_ATTACHED_OFFSET)
        emit(Insn(LDX_DW, dst = 7, src = FP, off = -112))
        emit(Insn(LDX_W, dst = 5, src = 7, off = 12))
        boundary?.field(BoundaryLayout.WORD_3, R_SCRATCH, BoundaryLayout.WORD_3_BIT)
        emit(Insn(STX_W, dst = FP, src = 5, off = -36))
        ldMap(6, 0)
        emit(Insn(CALL, imm = H_CURRENT_TASK_BTF))
        val noTask = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_REG, dst = 1, src = 6))
        emit(Insn(MOV_REG, dst = 2, src = 0))
        emit(Insn(MOV_IMM, dst = 3, imm = 0))
        emit(Insn(MOV_IMM, dst = 4, imm = 0))
        emit(Insn(CALL, imm = H_TASK_STORAGE_GET))
        val noStorage = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_REG, dst = 6, src = 0))
        emitExactAdmissionAuditCounter(EXACT_ADMISSION_AUDIT_TASK_STORAGE_AVAILABLE_OFFSET)
        emit(Insn(LDX_DW, dst = 5, src = 6, off = 0))
        boundary?.field(BoundaryLayout.RECORD_INVOCATION, R_SCRATCH, BoundaryLayout.INVOCATION_BIT)
        emit(Insn(STX_DW, dst = FP, src = 5, off = -24))
        val inactiveInvocation = emit(Insn(JEQ_IMM, dst = 5))
        emitExactAdmissionAuditCounter(EXACT_ADMISSION_AUDIT_ACTIVE_INVOCATION_OFFSET)
        emit(Insn(LDX_DW, dst = 5, src = 6, off = 8))
        boundary?.field(BoundaryLayout.RECORD_SEQUENCE, R_SCRATCH, BoundaryLayout.SEQUENCE_BIT)
        emit(Insn(STX_DW, dst = FP, src = 5, off = -16))
        emit(Insn(LDX_W, dst = 5, src = 6, off = 16))
        boundary?.field(BoundaryLayout.RECORD_AUX, R_SCRATCH, BoundaryLayout.AUX_BIT, wide = false)
        emit(Insn(STX_W, dst = FP, src = 5, off = -8))
        emit(Insn(LDX_W, dst = 5, src = 6, off = 20))
        boundary?.field(BoundaryLayout.RECORD_GENERATION, R_SCRATCH, BoundaryLayout.GENERATION_BIT, wide = false)
        emit(Insn(LDX_W, dst = 4, src = FP, off = -36))
        val staleAttachmentGeneration = emit(Insn(JNE_REG, dst = 5, src = 4))
        emitExactAdmissionAuditCounter(EXACT_ADMISSION_AUDIT_GENERATION_VALIDATED_OFFSET)
        if (options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED) {
            // Preserve canonical stack identity for the retained-edge key.
            // Task storage holds the v2 32-byte layout; offset 24 is valid
            // only after the v2 marker program installed the wider value.
            emit(Insn(LDX_W, dst = 5, src = 6, off = 24))
            emit(Insn(STX_W, dst = FP, src = 5, off = -32))
        }

        // Diagnostic counts are keyed by active invocation, bounded by the
        // map's LRU capacity, and never participate in attribution.
        boundary?.terminal(BoundaryStage.MAIN_ACTIVE_COUNTER_REACHED)
        emit(Insn(LDX_DW, dst = 5, src = FP, off = -24))
        val noMetricContext = emit(Insn(JEQ_IMM, dst = 5))
        emit(Insn(STX_DW, dst = FP, src = 5, off = -72))
        ldMap(1, 5)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -72))
        emit(Insn(CALL, imm = H_LOOKUP))
        val newMetricContext = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        val metricCounted = emit(Insn(JA))
        val metricInsert = p.size
        ldMap(1, 5)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -72))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(STX_DW, dst = FP, src = 5, off = -80))
        emit(Insn(MOV_REG, dst = 3, src = FP))
        emit(Insn(ADD_IMM, dst = 3, imm = -80))
        emit(Insn(MOV_IMM, dst = 4, imm = 0))
        emit(Insn(CALL, imm = H_UPDATE))
        val metricDone = p.size

        // Unique-edge mode keeps a bounded kernel observation map, but never
        // suppresses ring-buffer observations. The collector owns suppression
        // because only it can commit an edge after downstream acknowledgement.
        if (kernelCoverageMode != TierEKernelCoverageMode.NONE) {
            loadSyscallNumber()
            emit(Insn(STX_W, dst = FP, src = 5, off = -40))
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -24))
            emit(Insn(STX_DW, dst = FP, src = 5, off = -56))
            emit(Insn(MOV_IMM, dst = 5, imm = 0))
            emit(Insn(STX_DW, dst = FP, src = 5, off = -48))
            emit(Insn(LDX_W, dst = 5, src = FP, off = -40))
            emit(Insn(STX_W, dst = FP, src = 5, off = -48))
        }

        emit(Insn(MOV_IMM, dst = 5, imm = EXACT_ADMISSION_COUNTER_INDEX))
        emit(Insn(STX_W, dst = FP, src = 5, off = -4))
        ldMap(1, COUNTER_MAP_INDEX)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -4))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingExactAdmissionCounter = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        val emitTaskStorageUnavailableDiagnostic =
            (options.allTargetCapture || options.benchmarkEmitTaskStorageUnavailableEvents || options.benchmarkEmitMarkerLossEvents) &&
                options.ringSubmissionMode == TierERingSubmissionMode.ENABLED
        val emitMarkerLossDiagnostics =
            (options.allTargetCapture || options.benchmarkEmitMarkerLossEvents) && options.ringSubmissionMode == TierERingSubmissionMode.ENABLED
        val skipMarkerLossDiagnostics = if (emitTaskStorageUnavailableDiagnostic || emitMarkerLossDiagnostics) {
            emit(Insn(JA))
        } else {
            null
        }

        fun emitMarkerLossDiagnostic(
            counterIndex: Int,
            flag: Int,
        ): MarkerLossDiagnostic {
            // The unchanged 88-byte record carries the raw syscall arguments while zeroing
            // attribution. This is diagnostic-only and lets an operation oracle distinguish
            // marker-state loss from ring reservation or collector loss.
            val start = p.size
            ldMap(1, COUNTER_MAP_INDEX)
            emit(Insn(MOV_IMM, dst = 5, imm = counterIndex))
            emit(Insn(STX_W, dst = FP, src = 5, off = -4))
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -4))
            emit(Insn(CALL, imm = H_LOOKUP))
            val missingCounter = emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_IMM, dst = 5, imm = 1))
            emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
            emit(Insn(MOV_IMM, dst = 5, imm = 0))
            emit(Insn(STX_DW, dst = FP, src = 5, off = -24))
            emit(Insn(STX_DW, dst = FP, src = 5, off = -16))
            emit(Insn(MOV_IMM, dst = 5, imm = flag))
            emit(Insn(STX_W, dst = FP, src = 5, off = -8))
            return MarkerLossDiagnostic(start, missingCounter, emit(Insn(JA)))
        }

        val taskStorageUnavailableDiagnostic = if (emitTaskStorageUnavailableDiagnostic) {
            emitMarkerLossDiagnostic(
                TASK_STORAGE_UNAVAILABLE_COUNTER_INDEX,
                SyscallInvocationEvent.FLAG_TASK_STORAGE_UNAVAILABLE,
            )
        } else {
            null
        }
        val markerDetachedDiagnostic = if (emitMarkerLossDiagnostics) {
            emitMarkerLossDiagnostic(
                MARKER_DETACHED_COUNTER_INDEX,
                SyscallInvocationEvent.FLAG_MARKER_DETACHED,
            )
        } else {
            null
        }
        val staleMarkerGenerationDiagnostic = if (emitMarkerLossDiagnostics) {
            emitMarkerLossDiagnostic(
                STALE_MARKER_GENERATION_COUNTER_INDEX,
                SyscallInvocationEvent.FLAG_STALE_MARKER_GENERATION,
            )
        } else {
            null
        }
        val inactiveInvocationDiagnostic = if (emitMarkerLossDiagnostics) {
            emitMarkerLossDiagnostic(
                AMBIENT_INACTIVE_COUNTER_INDEX,
                SyscallInvocationEvent.FLAG_INACTIVE_INVOCATION,
            )
        } else {
            null
        }
        val markerStateUnavailableDiagnostic = if (emitMarkerLossDiagnostics) {
            emitMarkerLossDiagnostic(
                MARKER_FAILURE_COUNTER_INDEX,
                SyscallInvocationEvent.FLAG_MARKER_STATE_UNAVAILABLE,
            )
        } else {
            null
        }
        val reserveStart = p.size
        skipMarkerLossDiagnostics?.let { index ->
            p[index] = p[index].copy(off = (reserveStart - index - 1).toShort())
        }
        listOfNotNull(
            taskStorageUnavailableDiagnostic,
            markerDetachedDiagnostic,
            staleMarkerGenerationDiagnostic,
            inactiveInvocationDiagnostic,
            markerStateUnavailableDiagnostic,
        ).forEach { diagnostic ->
            p[diagnostic.skipToReserve] = p[diagnostic.skipToReserve].copy(
                off = (reserveStart - diagnostic.skipToReserve - 1).toShort(),
            )
        }
        p[noMetricContext] = p[noMetricContext].copy(off = (reserveStart - noMetricContext - 1).toShort())
        p[missingExactAdmissionCounter] = p[missingExactAdmissionCounter].copy(off = (reserveStart - missingExactAdmissionCounter - 1).toShort())
        p[newMetricContext] = p[newMetricContext].copy(off = (metricInsert - newMetricContext - 1).toShort())
        p[metricCounted] = p[metricCounted].copy(off = (metricDone - metricCounted - 1).toShort())
        if (options.coverageRecoveryMode != CoverageRecoveryMode.DISABLED) {
            emitRecoveryEdgeInsert()
        }
        val intentionalRingDrop = options.benchmarkDropRingSyscallNumber?.let { syscall ->
            loadSyscallNumber()
            emit(Insn(JEQ_IMM, dst = 5, imm = syscall))
        }
        val reservationFailures = mutableListOf<Int>()
        var submitted: Int? = null
        var missingCaptureSubmittedCounter: Int? = null

        fun emitRingRecordHeader() {
            emitExactAdmissionAuditCounter(EXACT_ADMISSION_AUDIT_RING_RESERVED_OFFSET)
            emit(Insn(CALL, imm = H_KTIME))
            emit(Insn(STX_DW, dst = 7, src = 0, off = 0))
            emit(Insn(MOV_REG, dst = 5, src = 8))
            emit(Insn(RSH_IMM, dst = 5, imm = 32))
            emit(Insn(STX_W, dst = 7, src = 5, off = 8))
            emit(Insn(STX_W, dst = 7, src = 8, off = 12))
            loadSyscallNumber()
            emit(Insn(STX_W, dst = 7, src = 5, off = 16))
            if (!options.allTargetCapture) {
                emit(Insn(LDX_W, dst = 5, src = FP, off = -8))
                emit(Insn(STX_W, dst = 7, src = 5, off = 20))
            }
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -24))
            emit(Insn(STX_DW, dst = 7, src = 5, off = 24))
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -16))
            emit(Insn(STX_DW, dst = 7, src = 5, off = 32))
            repeat(SyscallInvocationEvent.ARGUMENT_COUNT) { index ->
                loadArgument(index)
                emit(Insn(STX_DW, dst = 7, src = 5, off = (40 + index * 8).toShort()))
            }
            if (options.allTargetCapture) {
                emit(Insn(LDX_W, dst = 5, src = FP, off = -8))
                emit(Insn(STX_W, dst = 7, src = 5, off = 20))
            }
        }

        fun emitUserStrRead(
            dstOffset: Int,
            maxBytes: Int,
            argIndex: Int,
            readFailedFlag: Int,
            truncatedFlag: Int,
            storeLenInAux: Boolean = false,
        ) {
            emit(Insn(MOV_REG, dst = 1, src = 7))
            emit(Insn(ADD_IMM, dst = 1, imm = dstOffset))
            emit(Insn(MOV_IMM, dst = 2, imm = maxBytes))
            emit(Insn(LDX_DW, dst = 3, src = 7, off = (40 + argIndex * 8).toShort()))
            emit(Insn(CALL, imm = H_PROBE_READ_USER_STR))
            val nonPositive = emit(Insn(JSLE_IMM, dst = 0, imm = 0))
            val notTruncated = emit(Insn(JNE_IMM, dst = 0, imm = maxBytes))
            emit(Insn(OR_IMM, dst = 6, imm = truncatedFlag shl OPERAND_FLAGS_SHIFT))
            val recordLen = p.size
            if (storeLenInAux) {
                emit(Insn(STX_W, dst = 7, src = 0, off = SyscallInvocationEvent.OFF_OPERAND_AUX.toShort()))
            } else {
                emit(Insn(MOV_REG, dst = 5, src = 0))
                emit(Insn(LSH_IMM, dst = 5, imm = OPERAND_LEN_SHIFT))
                emit(Insn(OR_REG, dst = 6, src = 5))
            }
            val doneJump = emit(Insn(JA))
            val failStart = p.size
            emit(Insn(OR_IMM, dst = 6, imm = readFailedFlag shl OPERAND_FLAGS_SHIFT))
            val done = p.size
            p[nonPositive] = p[nonPositive].copy(off = (failStart - nonPositive - 1).toShort())
            p[notTruncated] = p[notTruncated].copy(off = (recordLen - notTruncated - 1).toShort())
            p[doneJump] = p[doneJump].copy(off = (done - doneJump - 1).toShort())
        }

        fun emitSockAddrRead(
            addrArgIndex: Int,
            lenArgIndex: Int,
        ) {
            emit(Insn(MOV_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_KIND_SOCKADDR))
            // Save original 32-bit addrlen into operandAux.
            emit(Insn(LDX_W, dst = 5, src = 7, off = (40 + lenArgIndex * 8).toShort()))
            emit(Insn(STX_W, dst = 7, src = 5, off = SyscallInvocationEvent.OFF_OPERAND_AUX.toShort()))
            emit(Insn(LDX_DW, dst = 3, src = 7, off = (40 + addrArgIndex * 8).toShort()))
            val nullAddr = emit(Insn(JEQ_IMM, dst = 3, imm = 0))
            emit(Insn(MOV32_REG, dst = 5, src = 5))
            val zeroLen = emit(Insn(JEQ_IMM, dst = 5, imm = 0))
            val lenOk = emit(Insn(JLE_IMM, dst = 5, imm = SyscallInvocationEvent.SOCKADDR_MAX_BYTES))
            emit(Insn(MOV_IMM, dst = 5, imm = SyscallInvocationEvent.SOCKADDR_MAX_BYTES))
            emit(Insn(OR_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_FLAG_TRUNCATED shl OPERAND_FLAGS_SHIFT))
            val doRead = p.size
            emit(Insn(STX_W, dst = FP, src = 5, off = SCRATCH_LEN_STACK_OFF))
            emit(Insn(MOV_REG, dst = 1, src = 7))
            emit(Insn(ADD_IMM, dst = 1, imm = SyscallInvocationEvent.OFF_OPERAND_PAYLOAD))
            emit(Insn(MOV_REG, dst = 2, src = 5))
            emit(Insn(CALL, imm = H_PROBE_READ_USER))
            val readOk = emit(Insn(JEQ_IMM, dst = 0, imm = 0))
            emit(Insn(OR_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_FLAG_READ_FAILED shl OPERAND_FLAGS_SHIFT))
            val failDone = emit(Insn(JA))
            val okStart = p.size
            emit(Insn(LDX_W, dst = 5, src = FP, off = SCRATCH_LEN_STACK_OFF))
            emit(Insn(LSH_IMM, dst = 5, imm = OPERAND_LEN_SHIFT))
            emit(Insn(OR_REG, dst = 6, src = 5))
            val done = p.size
            p[nullAddr] = p[nullAddr].copy(off = (done - nullAddr - 1).toShort())
            p[zeroLen] = p[zeroLen].copy(off = (done - zeroLen - 1).toShort())
            p[lenOk] = p[lenOk].copy(off = (doRead - lenOk - 1).toShort())
            p[readOk] = p[readOk].copy(off = (okStart - readOk - 1).toShort())
            p[failDone] = p[failDone].copy(off = (done - failDone - 1).toShort())
        }

        if (options.ringSubmissionMode == TierERingSubmissionMode.BENCHMARK_DISABLED) {
            // This benchmark-only build intentionally preserves the target filter, active-marker
            // admission, task-storage lookup, diagnostic maps, and in-flight accounting. It omits
            // only ring reservation, payload construction, and submission, so it is never evidence.
            // Falling through retains unique-edge diagnostic coverage without leaving dead code.
        } else if (!options.captureOperands) {
            ldMap(1, 1)
            emit(Insn(MOV_IMM, dst = 2, imm = SyscallInvocationEvent.SIZE_BYTES))
            emit(Insn(MOV_IMM, dst = 3, imm = 0))
            emit(Insn(CALL, imm = H_RB_RESERVE))
            reservationFailures += emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_REG, dst = 7, src = 0))
            emitRingRecordHeader()
        } else {
            val allOperandSyscalls =
                ARG0_PATH_SYSCALLS +
                    ARG1_PATH_SYSCALLS +
                    TWO_PATH_0_1_SYSCALLS +
                    TWO_PATH_1_3_SYSCALLS +
                    intArrayOf(OPENAT2_SYSCALL_NR) +
                    SOCKADDR_1_2_SYSCALLS +
                    SOCKADDR_4_5_SYSCALLS
            loadSyscallNumber()
            val extendedJumps = allOperandSyscalls.map { nr -> emit(Insn(JEQ_IMM, dst = 5, imm = nr)) }

            // Plain 88-byte path for non-operand syscalls.
            ldMap(1, 1)
            emit(Insn(MOV_IMM, dst = 2, imm = SyscallInvocationEvent.SIZE_BYTES))
            emit(Insn(MOV_IMM, dst = 3, imm = 0))
            emit(Insn(CALL, imm = H_RB_RESERVE))
            reservationFailures += emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_REG, dst = 7, src = 0))
            emitRingRecordHeader()
            val plainDone = emit(Insn(JA))

            // Extended 352-byte path for operand-bearing syscalls.
            val extendedStart = p.size
            extendedJumps.forEach { idx -> p[idx] = p[idx].copy(off = (extendedStart - idx - 1).toShort()) }
            ldMap(1, 1)
            emit(Insn(MOV_IMM, dst = 2, imm = SyscallInvocationEvent.EXTENDED_SIZE_BYTES))
            emit(Insn(MOV_IMM, dst = 3, imm = 0))
            emit(Insn(CALL, imm = H_RB_RESERVE))
            reservationFailures += emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_REG, dst = 7, src = 0))
            emitRingRecordHeader()

            // Always initialize operandMeta and operandAux (ringbuf pages are not zeroed).
            emit(Insn(MOV_IMM, dst = 6, imm = 0))
            emit(Insn(STX_DW, dst = 7, src = 6, off = SyscallInvocationEvent.OFF_OPERAND_META.toShort()))
            emit(Insn(LDX_W, dst = 5, src = 7, off = 16))
            val bArg0 = ARG0_PATH_SYSCALLS.map { nr -> emit(Insn(JEQ_IMM, dst = 5, imm = nr)) }
            val bArg1 = ARG1_PATH_SYSCALLS.map { nr -> emit(Insn(JEQ_IMM, dst = 5, imm = nr)) }
            val bTwo01 = TWO_PATH_0_1_SYSCALLS.map { nr -> emit(Insn(JEQ_IMM, dst = 5, imm = nr)) }
            val bTwo13 = TWO_PATH_1_3_SYSCALLS.map { nr -> emit(Insn(JEQ_IMM, dst = 5, imm = nr)) }
            val bOpenAt2 = emit(Insn(JEQ_IMM, dst = 5, imm = OPENAT2_SYSCALL_NR))
            val bSock12 = SOCKADDR_1_2_SYSCALLS.map { nr -> emit(Insn(JEQ_IMM, dst = 5, imm = nr)) }
            // Remaining extended syscalls fall through directly to SOCKADDR_4_5 (sendto).
            emitSockAddrRead(addrArgIndex = 4, lenArgIndex = 5)
            val endSock45 = emit(Insn(JA))

            val startArg0 = p.size
            bArg0.forEach { idx -> p[idx] = p[idx].copy(off = (startArg0 - idx - 1).toShort()) }
            emit(Insn(MOV_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_KIND_PATH))
            emitUserStrRead(
                dstOffset = SyscallInvocationEvent.OFF_OPERAND_PAYLOAD,
                maxBytes = SyscallInvocationEvent.OPERAND_PAYLOAD_BYTES,
                argIndex = 0,
                readFailedFlag = SyscallInvocationEvent.OPERAND_FLAG_READ_FAILED,
                truncatedFlag = SyscallInvocationEvent.OPERAND_FLAG_TRUNCATED,
            )
            val endArg0 = emit(Insn(JA))

            val startArg1 = p.size
            bArg1.forEach { idx -> p[idx] = p[idx].copy(off = (startArg1 - idx - 1).toShort()) }
            emit(Insn(MOV_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_KIND_PATH))
            emitUserStrRead(
                dstOffset = SyscallInvocationEvent.OFF_OPERAND_PAYLOAD,
                maxBytes = SyscallInvocationEvent.OPERAND_PAYLOAD_BYTES,
                argIndex = 1,
                readFailedFlag = SyscallInvocationEvent.OPERAND_FLAG_READ_FAILED,
                truncatedFlag = SyscallInvocationEvent.OPERAND_FLAG_TRUNCATED,
            )
            val endArg1 = emit(Insn(JA))

            val startTwo01 = p.size
            bTwo01.forEach { idx -> p[idx] = p[idx].copy(off = (startTwo01 - idx - 1).toShort()) }
            emit(Insn(MOV_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_KIND_TWO_PATHS))
            emitUserStrRead(
                dstOffset = SyscallInvocationEvent.OFF_OPERAND_PAYLOAD,
                maxBytes = SyscallInvocationEvent.TWO_PATH_SLOT_BYTES,
                argIndex = 0,
                readFailedFlag = SyscallInvocationEvent.OPERAND_FLAG_READ_FAILED,
                truncatedFlag = SyscallInvocationEvent.OPERAND_FLAG_TRUNCATED,
            )
            emitUserStrRead(
                dstOffset = SyscallInvocationEvent.OFF_OPERAND_PAYLOAD + SyscallInvocationEvent.TWO_PATH_SLOT_BYTES,
                maxBytes = SyscallInvocationEvent.TWO_PATH_SLOT_BYTES,
                argIndex = 1,
                readFailedFlag = SyscallInvocationEvent.OPERAND_FLAG_AUX_READ_FAILED,
                truncatedFlag = SyscallInvocationEvent.OPERAND_FLAG_AUX_TRUNCATED,
                storeLenInAux = true,
            )
            val endTwo01 = emit(Insn(JA))

            val startTwo13 = p.size
            bTwo13.forEach { idx -> p[idx] = p[idx].copy(off = (startTwo13 - idx - 1).toShort()) }
            emit(Insn(MOV_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_KIND_TWO_PATHS))
            emitUserStrRead(
                dstOffset = SyscallInvocationEvent.OFF_OPERAND_PAYLOAD,
                maxBytes = SyscallInvocationEvent.TWO_PATH_SLOT_BYTES,
                argIndex = 1,
                readFailedFlag = SyscallInvocationEvent.OPERAND_FLAG_READ_FAILED,
                truncatedFlag = SyscallInvocationEvent.OPERAND_FLAG_TRUNCATED,
            )
            emitUserStrRead(
                dstOffset = SyscallInvocationEvent.OFF_OPERAND_PAYLOAD + SyscallInvocationEvent.TWO_PATH_SLOT_BYTES,
                maxBytes = SyscallInvocationEvent.TWO_PATH_SLOT_BYTES,
                argIndex = 3,
                readFailedFlag = SyscallInvocationEvent.OPERAND_FLAG_AUX_READ_FAILED,
                truncatedFlag = SyscallInvocationEvent.OPERAND_FLAG_AUX_TRUNCATED,
                storeLenInAux = true,
            )
            val endTwo13 = emit(Insn(JA))

            val startOpenAt2 = p.size
            p[bOpenAt2] = p[bOpenAt2].copy(off = (startOpenAt2 - bOpenAt2 - 1).toShort())
            emit(Insn(MOV_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_KIND_OPENAT2))
            emit(Insn(LDX_DW, dst = 5, src = 7, off = (40 + 3 * 8).toShort()))
            val smallHow = emit(Insn(JLT_IMM, dst = 5, imm = SyscallInvocationEvent.OPEN_HOW_BYTES))
            emit(Insn(LDX_DW, dst = 3, src = 7, off = (40 + 2 * 8).toShort()))
            val nullHow = emit(Insn(JEQ_IMM, dst = 3, imm = 0))
            emit(Insn(MOV_REG, dst = 1, src = 7))
            emit(Insn(ADD_IMM, dst = 1, imm = SyscallInvocationEvent.OFF_OPERAND_PAYLOAD))
            emit(Insn(MOV_IMM, dst = 2, imm = SyscallInvocationEvent.OPEN_HOW_BYTES))
            emit(Insn(CALL, imm = H_PROBE_READ_USER))
            val howOk = emit(Insn(JEQ_IMM, dst = 0, imm = 0))
            val howFail = p.size
            emit(Insn(OR_IMM, dst = 6, imm = SyscallInvocationEvent.OPERAND_FLAG_AUX_READ_FAILED shl OPERAND_FLAGS_SHIFT))
            val howDone = p.size
            p[smallHow] = p[smallHow].copy(off = (howFail - smallHow - 1).toShort())
            p[nullHow] = p[nullHow].copy(off = (howFail - nullHow - 1).toShort())
            p[howOk] = p[howOk].copy(off = (howDone - howOk - 1).toShort())
            emitUserStrRead(
                dstOffset = SyscallInvocationEvent.OPENAT2_PATH_OFFSET,
                maxBytes = SyscallInvocationEvent.OPENAT2_PATH_BYTES,
                argIndex = 1,
                readFailedFlag = SyscallInvocationEvent.OPERAND_FLAG_READ_FAILED,
                truncatedFlag = SyscallInvocationEvent.OPERAND_FLAG_TRUNCATED,
            )
            val endOpenAt2 = emit(Insn(JA))

            val startSock12 = p.size
            bSock12.forEach { idx -> p[idx] = p[idx].copy(off = (startSock12 - idx - 1).toShort()) }
            emitSockAddrRead(addrArgIndex = 1, lenArgIndex = 2)

            val writeMeta = p.size
            listOf(endSock45, endArg0, endArg1, endTwo01, endTwo13, endOpenAt2).forEach { idx ->
                p[idx] = p[idx].copy(off = (writeMeta - idx - 1).toShort())
            }
            emit(Insn(STX_W, dst = 7, src = 6, off = SyscallInvocationEvent.OFF_OPERAND_META.toShort()))

            val afterPayload = p.size
            p[plainDone] = p[plainDone].copy(off = (afterPayload - plainDone - 1).toShort())
        }
        if (kernelCoverageMode != TierEKernelCoverageMode.NONE) {
            // Do not turn a malformed observation into a covered edge. A later
            // syscall from the same stack must be allowed to provide the first
            // valid representative instead of being suppressed by this one.
            emit(Insn(LDX_DW, dst = 5, src = FP, off = -24))
            val noContextForUpdate = emit(Insn(JEQ_IMM, dst = 5))
            // Capture flags were already copied from task storage to this stack slot. Reading
            // them here avoids making diagnostic coverage depend on a ring payload existing.
            emit(Insn(LDX_W, dst = 5, src = FP, off = -8))
            val argumentsWereRead = emit(Insn(JEQ_IMM, dst = 5))
            val skipInvalidCoverageUpdate = emit(Insn(JA))
            val coverageUpdateStart = p.size
            ldMap(1, 4)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -56))
            emit(Insn(CALL, imm = H_LOOKUP))
            if (kernelCoverageMode == TierEKernelCoverageMode.DIAGNOSTIC_UPDATE) {
                ldMap(1, 4)
                emit(Insn(MOV_REG, dst = 2, src = FP))
                emit(Insn(ADD_IMM, dst = 2, imm = -56))
                emit(Insn(MOV_IMM, dst = 5, imm = 1))
                emit(Insn(STX_DW, dst = FP, src = 5, off = -64))
                emit(Insn(MOV_REG, dst = 3, src = FP))
                emit(Insn(ADD_IMM, dst = 3, imm = -64))
                emit(Insn(MOV_IMM, dst = 4, imm = 0))
                emit(Insn(CALL, imm = H_UPDATE))
            }
            val afterCoverageUpdate = p.size
            p[argumentsWereRead] = p[argumentsWereRead].copy(off = (coverageUpdateStart - argumentsWereRead - 1).toShort())
            p[noContextForUpdate] = p[noContextForUpdate].copy(off = (afterCoverageUpdate - noContextForUpdate - 1).toShort())
            p[skipInvalidCoverageUpdate] = p[skipInvalidCoverageUpdate].copy(off = (afterCoverageUpdate - skipInvalidCoverageUpdate - 1).toShort())
        }
        if (options.ringSubmissionMode == TierERingSubmissionMode.ENABLED) {
            emitExactAdmissionAuditCounter(EXACT_ADMISSION_AUDIT_SUBMITTED_OFFSET)
            emit(Insn(MOV_REG, dst = 1, src = 7))
            emit(Insn(MOV_IMM, dst = 2, imm = 0))
            emit(Insn(CALL, imm = H_RB_SUBMIT))
            if (options.allTargetCapture) {
                emit(Insn(MOV_IMM, dst = 5, imm = 14))
                emit(Insn(STX_W, dst = FP, src = 5, off = -4))
                ldMap(1, COUNTER_MAP_INDEX)
                emit(Insn(MOV_REG, dst = 2, src = FP))
                emit(Insn(ADD_IMM, dst = 2, imm = -4))
                emit(Insn(CALL, imm = H_LOOKUP))
                missingCaptureSubmittedCounter = emit(Insn(JEQ_IMM, dst = 0))
                emit(Insn(MOV_IMM, dst = 5, imm = 1))
                emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
            }
            submitted = emit(Insn(JA))
        }
        val lossHandler: Int?
        val missingLossCounter: Int?
        if (options.ringSubmissionMode == TierERingSubmissionMode.ENABLED) {
            lossHandler = p.size
            intentionalRingDrop?.let { index ->
                p[index] = p[index].copy(off = (lossHandler - index - 1).toShort())
            }
            emit(Insn(MOV_IMM, dst = 5, imm = 0))
            emit(Insn(STX_W, dst = FP, src = 5, off = -4))
            ldMap(1, 2)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -4))
            emit(Insn(CALL, imm = H_LOOKUP))
            missingLossCounter = emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_IMM, dst = 5, imm = 1))
            emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        } else {
            lossHandler = null
            missingLossCounter = null
        }
        val completeActive = p.size
        captureDisabled?.let { index ->
            p[index] = p[index].copy(off = (completeActive - index - 1).toShort())
        }
        // Rejection handlers reuse FP-4 for their diagnostic counter key.
        // Restore the sole in-flight map key (zero) before every completion
        // decrement, including inactive, detached and failed-reservation paths.
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 5, off = -4))
        ldMap(1, IN_FLIGHT_MAP_INDEX)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -4))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingCompletionCounter = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = -1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        val activeExit = p.size
        emit(Insn(MOV_IMM, dst = 0, imm = 0))
        emit(Insn(EXIT))

        fun emitCounterAndComplete(counterIndex: Int) {
            ldMap(1, COUNTER_MAP_INDEX)
            emit(Insn(MOV_IMM, dst = 5, imm = counterIndex))
            emit(Insn(STX_W, dst = FP, src = 5, off = -4))
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = -4))
            emit(Insn(CALL, imm = H_LOOKUP))
            val missingCounter = emit(Insn(JEQ_IMM, dst = 0))
            emit(Insn(MOV_IMM, dst = 5, imm = 1))
            emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
            val complete = emit(Insn(JA))
            p[missingCounter] = p[missingCounter].copy(off = (completeActive - missingCounter - 1).toShort())
            p[complete] = p[complete].copy(off = (completeActive - complete - 1).toShort())
        }
        val markerFailureHandler = if (markerStateUnavailableDiagnostic == null) {
            p.size.also { emitCounterAndComplete(MARKER_FAILURE_COUNTER_INDEX) }
        } else {
            null
        }
        val ambientInactiveHandler = if (inactiveInvocationDiagnostic == null) {
            p.size.also { emitCounterAndComplete(AMBIENT_INACTIVE_COUNTER_INDEX) }
        } else {
            null
        }
        val markerDetachedHandler = if (markerDetachedDiagnostic == null) {
            p.size.also { emitCounterAndComplete(MARKER_DETACHED_COUNTER_INDEX) }
        } else {
            null
        }
        val taskStorageUnavailableHandler = if (taskStorageUnavailableDiagnostic == null) {
            p.size.also { emitCounterAndComplete(TASK_STORAGE_UNAVAILABLE_COUNTER_INDEX) }
        } else {
            null
        }
        val staleMarkerGenerationHandler = if (staleMarkerGenerationDiagnostic == null) {
            p.size.also { emitCounterAndComplete(STALE_MARKER_GENERATION_COUNTER_INDEX) }
        } else {
            null
        }
        // Map descriptors are fixed for the program lifetime, but if lookup
        // nevertheless fails we cannot prove this handler was counted. Mark
        // the run incomplete without executing the completion decrement.
        val inFlightCounterFailureHandler = p.size
        ldMap(1, COUNTER_MAP_INDEX)
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 5, off = -4))
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -4))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingLossCounterForInFlightFailure = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5))
        val finishInFlightFailure = emit(Insn(JA))
        val inFlightFailureExit = p.size
        emit(Insn(MOV_IMM, dst = 0, imm = 0))
        emit(Insn(EXIT))

        fun emitExactAdmissionAuditRejection(
            reasonOffset: Int,
            continuation: Int,
        ): Int {
            if (!options.benchmarkExactAdmissionAudit) return continuation
            val start = p.size
            emitExactAdmissionAuditCounter(reasonOffset)
            val complete = emit(Insn(JA))
            p[complete] = p[complete].copy(off = (continuation - complete - 1).toShort())
            return start
        }

        val markerFailureTarget = markerStateUnavailableDiagnostic?.start ?: requireNotNull(markerFailureHandler)
        val taskStorageTarget = taskStorageUnavailableDiagnostic?.start ?: requireNotNull(taskStorageUnavailableHandler)
        val inactiveTarget = inactiveInvocationDiagnostic?.start ?: requireNotNull(ambientInactiveHandler)
        val staleGenerationTarget = staleMarkerGenerationDiagnostic?.start ?: requireNotNull(staleMarkerGenerationHandler)
        val detachedTarget = markerDetachedDiagnostic?.start ?: requireNotNull(markerDetachedHandler)
        val missingSessionAuditTarget = emitExactAdmissionAuditRejection(EXACT_ADMISSION_AUDIT_SESSION_UNAVAILABLE_OFFSET, activeExit)
        val wrongTargetAuditTarget = emitExactAdmissionAuditRejection(EXACT_ADMISSION_AUDIT_WRONG_TARGET_OFFSET, activeExit)
        val missingInFlightAuditTarget = emitExactAdmissionAuditRejection(EXACT_ADMISSION_AUDIT_IN_FLIGHT_UNAVAILABLE_OFFSET, inFlightCounterFailureHandler)
        val noTaskAuditTarget = emitExactAdmissionAuditRejection(EXACT_ADMISSION_AUDIT_MARKER_STATE_UNAVAILABLE_OFFSET, markerFailureTarget)
        val noStorageAuditTarget = emitExactAdmissionAuditRejection(EXACT_ADMISSION_AUDIT_TASK_STORAGE_UNAVAILABLE_OFFSET, taskStorageTarget)
        val inactiveAuditTarget = emitExactAdmissionAuditRejection(EXACT_ADMISSION_AUDIT_INACTIVE_INVOCATION_OFFSET, inactiveTarget)
        val staleAuditTarget = emitExactAdmissionAuditRejection(EXACT_ADMISSION_AUDIT_STALE_GENERATION_OFFSET, staleGenerationTarget)
        val detachedAuditTarget = emitExactAdmissionAuditRejection(EXACT_ADMISSION_AUDIT_MARKER_DETACHED_OFFSET, detachedTarget)
        val reservationAuditTarget = emitExactAdmissionAuditRejection(
            EXACT_ADMISSION_AUDIT_RING_RESERVATION_FAILED_OFFSET,
            lossHandler ?: activeExit,
        )

        fun boundaryTarget(
            stage: BoundaryStage,
            continuation: Int,
        ): Int {
            if (boundary == null) return continuation
            val start = p.size
            if (stage == BoundaryStage.MAIN_NO_INFLIGHT) boundary.constant(BoundaryLayout.WORD_4, 0, BoundaryLayout.WORD_4_BIT)
            boundary.terminal(stage)
            val jump = emit(Insn(JA))
            p[jump] = p[jump].copy(off = (continuation - jump - 1).toShort())
            return start
        }
        val boundaryMissingSession = boundaryTarget(BoundaryStage.MAIN_NO_SESSION, missingSessionAuditTarget)
        val boundaryWrongTarget = boundaryTarget(BoundaryStage.MAIN_WRONG_TARGET, wrongTargetAuditTarget)
        val boundaryNoTask = boundaryTarget(BoundaryStage.MAIN_NO_TASK, noTaskAuditTarget)
        val boundaryNoStorage = boundaryTarget(BoundaryStage.MAIN_NO_STORAGE, noStorageAuditTarget)
        val boundaryInactive = boundaryTarget(BoundaryStage.MAIN_INACTIVE, inactiveAuditTarget)
        val boundaryStale = boundaryTarget(BoundaryStage.MAIN_STALE, staleAuditTarget)
        val boundaryDetached = boundaryTarget(BoundaryStage.MAIN_DETACHED, detachedAuditTarget)
        val boundaryNoInFlight = boundaryTarget(BoundaryStage.MAIN_NO_INFLIGHT, missingInFlightAuditTarget)
        val boundaryPartialFailure = if (boundary == null) {
            inFlightCounterFailureHandler
        } else {
            val start = p.size
            boundary.partialFailure()
            val jump = emit(Insn(JA))
            p[jump] = p[jump].copy(off = (inFlightCounterFailureHandler - jump - 1).toShort())
            start
        }
        captureDisabled?.let { index ->
            val target = boundaryTarget(BoundaryStage.MAIN_CAPTURE_DISABLED, completeActive)
            p[index] = p[index].copy(off = (target - index - 1).toShort())
        }

        reservationFailures.forEach { index ->
            p[index] = p[index].copy(off = (reservationAuditTarget - index - 1).toShort())
        }
        p[missingSession] = p[missingSession].copy(off = (boundaryMissingSession - missingSession - 1).toShort())
        p[wrongTarget] = p[wrongTarget].copy(off = (boundaryWrongTarget - wrongTarget - 1).toShort())
        p[noTask] = p[noTask].copy(
            off = (boundaryNoTask - noTask - 1).toShort(),
        )
        p[noStorage] = p[noStorage].copy(
            off = (boundaryNoStorage - noStorage - 1).toShort(),
        )
        p[inactiveInvocation] = p[inactiveInvocation].copy(
            off = (boundaryInactive - inactiveInvocation - 1).toShort(),
        )
        p[staleAttachmentGeneration] = p[staleAttachmentGeneration].copy(
            off = (boundaryStale - staleAttachmentGeneration - 1).toShort(),
        )
        p[markerDetached] = p[markerDetached].copy(
            off = (boundaryDetached - markerDetached - 1).toShort(),
        )
        p[markerAttached] = p[markerAttached].copy(off = (activeMarkerObservation - markerAttached - 1).toShort())
        submitted?.let { index -> p[index] = p[index].copy(off = (completeActive - index - 1).toShort()) }
        missingLossCounter?.let { index ->
            p[index] = p[index].copy(off = (completeActive - index - 1).toShort())
        }
        p[missingInFlightCounter] = p[missingInFlightCounter].copy(off = (boundaryNoInFlight - missingInFlightCounter - 1).toShort())
        missingCaptureAdmissionCounter?.let { index ->
            p[index] = p[index].copy(off = (boundaryPartialFailure - index - 1).toShort())
        }
        missingCaptureSubmittedCounter?.let { index ->
            p[index] = p[index].copy(off = (inFlightCounterFailureHandler - index - 1).toShort())
        }
        listOfNotNull(
            taskStorageUnavailableDiagnostic,
            markerDetachedDiagnostic,
            staleMarkerGenerationDiagnostic,
            inactiveInvocationDiagnostic,
            markerStateUnavailableDiagnostic,
        ).forEach { diagnostic ->
            p[diagnostic.missingCounter] = p[diagnostic.missingCounter].copy(
                off = (inFlightCounterFailureHandler - diagnostic.missingCounter - 1).toShort(),
            )
        }
        p[missingCompletionCounter] = p[missingCompletionCounter].copy(off = (activeExit - missingCompletionCounter - 1).toShort())
        p[missingLossCounterForInFlightFailure] = p[missingLossCounterForInFlightFailure].copy(off = (inFlightFailureExit - missingLossCounterForInFlightFailure - 1).toShort())
        p[finishInFlightFailure] = p[finishInFlightFailure].copy(off = (inFlightFailureExit - finishInFlightFailure - 1).toShort())
        notInPidNamespace?.let { index -> p[index] = p[index].copy(off = (activeExit - index - 1).toShort()) }
        exits.forEach { index -> p[index] = p[index].copy(off = (activeExit - index - 1).toShort()) }

        return p.toList()
    }

    private data class MarkerLossDiagnostic(
        val start: Int,
        val missingCounter: Int,
        val skipToReserve: Int,
    )

    /**
     * Builds the x86_64 uprobe program for `mazewall_stack_marker(uint64_t)`.
     */
    public fun buildMarkerProgram(): List<Insn> = buildMarkerProgram(TierEOptions())

    private fun emitMarkerMapLoad(
        program: MutableList<Insn>,
        destination: Int,
        index: Int,
    ) {
        program += Insn(LD_MAP_FD, dst = destination, src = PSEUDO_FD, imm = index)
        program += Insn(code = 0)
    }

    private fun emitMarkerArguments(
        program: MutableList<Insn>,
        options: TierEOptions,
    ) {
        if (options.markerVersion == MarkerVersion.V2) {
            // Native ABI: RDI=invocation, RSI=stack, RDX=flags. Restore
            // generation last: FP-44 overlaps the upper half of FP-48.
            program += Insn(LDX_DW, dst = 3, src = 9, off = 104)
            program += Insn(STX_DW, dst = FP, src = 3, off = -48)
            program += Insn(LDX_DW, dst = 8, src = 9, off = 96)
            program += Insn(LDX_W, dst = 5, src = FP, off = -56)
            program += Insn(STX_W, dst = FP, src = 5, off = -44)
        } else {
            program += Insn(LDX_DW, dst = 8, src = 9, off = 104)
        }
    }

    private fun markerInitializerOffset(
        program: MutableList<Insn>,
        options: TierEOptions,
    ): Int =
        if (options.markerVersion == MarkerVersion.V2) {
            program += Insn(STX_DW, dst = FP, src = 5, off = V2_INITIALIZER_OFFSET.toShort())
            V2_INITIALIZER_OFFSET
        } else {
            V1_INITIALIZER_OFFSET
        }

    private data class MarkerFailureHandler(
        val start: Int,
        val missingCounter: Int,
        val exit: Int,
    )

    private fun emitMarkerFailureHandler(program: MutableList<Insn>): MarkerFailureHandler {
        val start = program.size
        program += Insn(MOV_IMM, dst = 5, imm = 3)
        program += Insn(STX_W, dst = FP, src = 5, off = -28)
        emitMarkerMapLoad(program, 1, 1)
        program += Insn(MOV_REG, dst = 2, src = FP)
        program += Insn(ADD_IMM, dst = 2, imm = -28)
        program += Insn(CALL, imm = H_LOOKUP)
        val missingCounter = program.size
        program += Insn(JEQ_IMM, dst = 0)
        program += Insn(MOV_IMM, dst = 5, imm = 1)
        program += Insn(ATOMIC_ADD_DW, dst = 0, src = 5)
        program += Insn(MOV_IMM, dst = 0, imm = 0)
        program += Insn(EXIT)
        return MarkerFailureHandler(start, missingCounter, program.lastIndex)
    }

    private const val V2_INITIALIZER_OFFSET = -32
    private const val V1_INITIALIZER_OFFSET = -24

    /** Scratch is below production FP-280; entry kills only helper-clobbered registers, fields only r1-r3. */
    private class BoundaryEmitter(
        private val p: MutableList<Insn>,
        target: Int,
        private val marker: Boolean,
    ) {
        private val targetTgid = target.also { require(it > 0) }
        private val flightOffset = if (marker) BoundaryLayout.MARKER_IN_FLIGHT else BoundaryLayout.MAIN_IN_FLIGHT

        private fun emit(i: Insn): Int {
            p += i
            return p.lastIndex
        }

        private fun patch(
            index: Int,
            target: Int = p.size,
        ) {
            val distance = target - index - 1
            require(distance in Short.MIN_VALUE..Short.MAX_VALUE)
            p[index] = p[index].copy(off = distance.toShort())
        }

        private fun map(index: Int) {
            emit(Insn(LD_MAP_FD, dst = 1, src = PSEUDO_FD, imm = index))
            emit(Insn(0))
        }

        private fun store(
            offset: Int,
            source: Int,
            wide: Boolean = true,
            destination: Int = FP,
        ) {
            emit(Insn(if (wide) STX_DW else STX_W, dst = destination, src = source, off = offset.toShort()))
        }

        private fun load(
            destination: Int,
            offset: Int,
        ) {
            emit(Insn(LDX_DW, dst = destination, src = FP, off = offset.toShort()))
        }

        private fun imm(
            register: Int,
            value: Int,
        ) {
            emit(Insn(MOV_IMM, dst = register, imm = value))
        }

        private fun add(
            offset: Int,
            value: Int = 1,
        ) {
            imm(R_SCRATCH, value)
            emit(Insn(ATOMIC_ADD_DW, dst = 4, src = 5, off = offset.toShort()))
        }

        fun entry() {
            imm(R_SCRATCH, 0)
            store(BOUNDARY_ROW_STACK, R_SCRATCH)
            store(BOUNDARY_CONTROL_STACK, R_SCRATCH)
            store(BOUNDARY_KEY_STACK, R_SCRATCH, wide = false)
            emit(Insn(MOV_REG, dst = 5, src = if (marker) 6 else 8))
            emit(Insn(RSH_IMM, dst = 5, imm = 32))
            val foreign = emit(Insn(JNE_IMM, dst = 5, imm = targetTgid))
            map(if (marker) BOUNDARY_MARKER_CONTROL_MAP else BOUNDARY_MAIN_CONTROL_MAP)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = BOUNDARY_KEY_STACK))
            emit(Insn(CALL, imm = H_LOOKUP))
            val noControl = emit(Insn(JEQ_IMM, dst = 0))
            store(BOUNDARY_CONTROL_STACK, 0)
            emit(Insn(MOV_REG, dst = 4, src = 0))
            add(flightOffset)
            emit(Insn(LD_MAP_FD, dst = 1, imm = -1)) // Signed codec bound; saturation is explicit diagnostic failure.
            emit(Insn(0, imm = Int.MAX_VALUE))
            imm(2, 0)
            val attempt = p.size
            emit(Insn(LDX_DW, dst = 5, src = 4))
            val exhausted = emit(Insn(JGE_REG, dst = 5, src = 1))
            emit(Insn(MOV_REG, dst = 0, src = 5))
            emit(Insn(MOV_REG, dst = 3, src = 5))
            emit(Insn(ADD_IMM, dst = 3, imm = 1))
            emit(Insn(ATOMIC_ADD_DW, dst = 4, src = 3, imm = ATOMIC_CMPXCHG)) // Saturating bounded attempt accounting.
            val counted = emit(Insn(JEQ_REG, dst = 0, src = 5))
            emit(Insn(ADD_IMM, dst = 2, imm = 1))
            val contention = emit(Insn(JGE_IMM, dst = 2, imm = BOUNDARY_RESERVATION_RETRIES))
            val retry = emit(Insn(JA))
            patch(retry, attempt)
            patch(counted)
            val full = emit(Insn(JGE_IMM, dst = 5, imm = BoundaryLayout.CAPACITY))
            imm(R_SCRATCH, 1)
            emit(Insn(ATOMIC_ADD_DW, dst = 4, src = 5, off = 8, imm = 1)) // Fetch-add reserves a unique, never-reused bounded slot.
            store(BOUNDARY_KEY_STACK, R_SCRATCH, wide = false)
            map(if (marker) BOUNDARY_MARKER_RECORDS_MAP else BOUNDARY_MAIN_RECORDS_MAP)
            emit(Insn(MOV_REG, dst = 2, src = FP))
            emit(Insn(ADD_IMM, dst = 2, imm = BOUNDARY_KEY_STACK))
            emit(Insn(CALL, imm = H_LOOKUP))
            val noRow = emit(Insn(JEQ_IMM, dst = 0))
            store(BOUNDARY_ROW_STACK, 0)
            emit(Insn(MOV_REG, dst = 1, src = 0))
            imm(R_SCRATCH, if (marker) 1 else 2)
            store(BoundaryLayout.RECORD_PLANE, R_SCRATCH, wide = false, destination = 1)
            store(BoundaryLayout.RECORD_PID_TGID, if (marker) R_MARKER_PID else R_MAIN_PID_OR_FLAGS, destination = 1)
            emit(Insn(LDX_DW, dst = 5, src = 9, off = (if (marker) PT_REGS_RDI_OFFSET else RAW_SYSCALL_ID_OFFSET).toShort()))
            store(BoundaryLayout.RECORD_RAW_ID, R_SCRATCH, destination = 1)
            emit(Insn(CALL, imm = H_KTIME))
            load(1, BOUNDARY_ROW_STACK)
            store(BoundaryLayout.RECORD_KTIME, 0, destination = 1)
            imm(R_SCRATCH, 1)
            store(0, R_SCRATCH, wide = false, destination = 1)
            load(R_CONTROL, BOUNDARY_CONTROL_STACK)
            add(BoundaryLayout.ENTRIES)
            val done = emit(Insn(JA))
            patch(full)
            load(R_CONTROL, BOUNDARY_CONTROL_STACK)
            add(BoundaryLayout.DROPS)
            val dropped = emit(Insn(JA))
            patch(noRow)
            load(R_CONTROL, BOUNDARY_CONTROL_STACK)
            add(BoundaryLayout.HELPER_FAILURES)
            val helperFailed = emit(Insn(JA))
            patch(exhausted)
            patch(contention)
            imm(R_SCRATCH, 1)
            emit(Insn(ATOMIC_ADD_DW, dst = 4, src = 5, off = BoundaryLayout.HELPER_FAILURES.toShort(), imm = ATOMIC_OR)) // Latch failure without risking a counter wrap.
            patch(done)
            patch(dropped)
            patch(helperFailed)
            patch(noControl)
            patch(foreign)
        }

        fun field(
            offset: Int,
            register: Int,
            bit: Int,
            wide: Boolean = true,
        ) {
            emit(Insn(MOV_REG, dst = 2, src = register))
            load(1, BOUNDARY_ROW_STACK)
            val absent = emit(Insn(JEQ_IMM, dst = 1))
            store(offset, 2, wide, destination = 1)
            emit(Insn(LDX_W, dst = 3, src = 1, off = BoundaryLayout.RECORD_VALID.toShort()))
            emit(Insn(OR_IMM, dst = 3, imm = 1 shl bit))
            store(BoundaryLayout.RECORD_VALID, R_VALID_MASK, wide = false, destination = 1)
            patch(absent)
        }

        fun constant(
            offset: Int,
            value: Int,
            bit: Int,
        ) {
            load(1, BOUNDARY_ROW_STACK)
            val absent = emit(Insn(JEQ_IMM, dst = 1))
            imm(2, value)
            store(offset, 2, destination = 1)
            emit(Insn(LDX_W, dst = 3, src = 1, off = BoundaryLayout.RECORD_VALID.toShort()))
            emit(Insn(OR_IMM, dst = 3, imm = 1 shl bit))
            store(BoundaryLayout.RECORD_VALID, R_VALID_MASK, wide = false, destination = 1)
            patch(absent)
        }

        fun terminal(stage: BoundaryStage) {
            load(1, BOUNDARY_ROW_STACK)
            val noRow = emit(Insn(JEQ_IMM, dst = 1))
            imm(R_SCRATCH, stage.encoding)
            store(BoundaryLayout.RECORD_STAGE, R_SCRATCH, wide = false, destination = 1)
            imm(R_SCRATCH, BoundaryLayout.TERMINAL_COMMIT)
            store(0, R_SCRATCH, wide = false, destination = 1)
            load(R_CONTROL, BOUNDARY_CONTROL_STACK)
            add(BoundaryLayout.TERMINALS)
            patch(noRow)
            load(R_CONTROL, BOUNDARY_CONTROL_STACK)
            val noControl = emit(Insn(JEQ_IMM, dst = 4))
            add(flightOffset, -1)
            patch(noControl)
            imm(R_SCRATCH, 0)
            store(BOUNDARY_ROW_STACK, R_SCRATCH)
            store(BOUNDARY_CONTROL_STACK, R_SCRATCH)
        }

        fun partialFailure() {
            load(R_CONTROL, BOUNDARY_CONTROL_STACK)
            val absent = emit(Insn(JEQ_IMM, dst = 4))
            add(BoundaryLayout.HELPER_FAILURES)
            add(flightOffset, -1)
            patch(absent)
            imm(R_SCRATCH, 0)
            store(BOUNDARY_ROW_STACK, R_SCRATCH)
            store(BOUNDARY_CONTROL_STACK, R_SCRATCH)
        }

        fun markerFlagsStored() {
            emit(Insn(MOV32_REG, dst = 5, src = 8)) // Zero-extend the value actually stored by STX_W.
            field(BoundaryLayout.WORD_4, R_SCRATCH, BoundaryLayout.WORD_4_BIT)
        }

        fun markerStored() {
            field(BoundaryLayout.RECORD_INVOCATION, R_INVOCATION, BoundaryLayout.INVOCATION_BIT)
            emit(Insn(LDX_DW, dst = 5, src = 0, off = 8))
            field(BoundaryLayout.RECORD_SEQUENCE, R_SCRATCH, BoundaryLayout.SEQUENCE_BIT)
            val cleared = emit(Insn(JEQ_IMM, dst = 7))
            terminal(BoundaryStage.MARKER_SET)
            val set = emit(Insn(JA))
            patch(cleared)
            terminal(BoundaryStage.MARKER_CLEAR)
            patch(set)
        }

        fun markerRejected(
            stage: BoundaryStage,
            continuation: Int,
        ): Int {
            val start = p.size
            if (stage == BoundaryStage.MARKER_STORAGE_FAILED) constant(BoundaryLayout.WORD_2, 0, 2)
            terminal(stage)
            val jump = emit(Insn(JA))
            patch(jump, continuation)
            return start
        }
    }

    public fun buildMarkerProgram(options: TierEOptions): List<Insn> = buildMarkerProgram(options, null)

    private fun buildMarkerProgram(
        options: TierEOptions,
        boundaryTarget: Int?,
    ): List<Insn> {
        val program = mutableListOf<Insn>()
        val boundary = boundaryTarget?.let { BoundaryEmitter(program, it, marker = true) }

        fun emit(instruction: Insn): Int {
            program += instruction
            return program.lastIndex
        }

        emit(Insn(MOV_REG, dst = 9, src = 1))
        val notInPidNamespace = emitReadPidTgid(options.pidNamespace, NS_PID_INFO_STACK_OFFSET, ::emit)
        emit(Insn(MOV_REG, dst = 6, src = 0))
        boundary?.entry()
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 5, off = -28))
        emitMarkerMapLoad(program, 1, 2)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -28))
        emit(Insn(CALL, imm = H_LOOKUP))
        val noTargetConfig = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_W, dst = 4, src = 0, off = 4))
        boundary?.field(BoundaryLayout.WORD_1, R_CONTROL, 1)
        emit(Insn(LDX_W, dst = 5, src = 0, off = 12))
        if (options.markerVersion == MarkerVersion.V2) {
            emit(Insn(STX_W, dst = FP, src = 5, off = -56))
        } else {
            emit(Insn(STX_W, dst = FP, src = 5, off = -44))
        }
        emit(Insn(MOV_REG, dst = 5, src = 6))
        emit(Insn(RSH_IMM, dst = 5, imm = 32))
        val wrongTarget = emit(Insn(JNE_REG, dst = 5, src = 4))
        emit(Insn(LDX_DW, dst = 7, src = 9, off = 112)) // pt_regs.di (invocation_id, both versions)
        emitMarkerArguments(program, options)
        boundary?.field(BoundaryLayout.WORD_3, R_MAIN_PID_OR_FLAGS, BoundaryLayout.WORD_3_BIT)
        val clearMarker = emit(Insn(JEQ_IMM, dst = 7))
        emit(Insn(MOV_REG, dst = 5, src = 7))
        emit(Insn(RSH_IMM, dst = 5, imm = 32))
        emit(Insn(STX_W, dst = FP, src = 5, off = -32))
        emit(Insn(MOV_IMM, dst = 4, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 4, off = -28))
        emitMarkerMapLoad(program, 1, 2)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -28))
        emit(Insn(CALL, imm = H_LOOKUP))
        val noSession = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_W, dst = 4, src = 0))
        boundary?.field(BoundaryLayout.RECORD_WORDS, R_CONTROL, 0)
        emit(Insn(LDX_W, dst = 5, src = FP, off = -32))
        val wrongSession = emit(Insn(JNE_REG, dst = 5, src = 4))
        val acceptedMarker = program.size
        val (noMarkerCounter, noPidSlot) = MarkerAdmissionCounters.emit(program, reusePidTgidFromR6 = options.pidNamespace != null)
        emit(Insn(STX_DW, dst = FP, src = 7, off = -24))
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_DW, dst = FP, src = 5, off = -16))
        emit(Insn(STX_DW, dst = FP, src = 5, off = -8))
        // The creation buffer below must cover the whole map value: 24 bytes
        // for v1, 32 bytes for v2. FP-32 still holds the session tag here, but
        // its last read was the session check above, so v2 may reuse the slot.
        val taskStorageInitOff = markerInitializerOffset(program, options)
        emitMarkerMapLoad(program, 6, 0)
        emit(Insn(CALL, imm = H_CURRENT_TASK_BTF))
        val noTask = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_REG, dst = 1, src = 6))
        emit(Insn(MOV_REG, dst = 2, src = 0))
        emit(Insn(MOV_REG, dst = 3, src = FP))
        emit(Insn(ADD_IMM, dst = 3, imm = taskStorageInitOff))
        emit(Insn(MOV_IMM, dst = 4, imm = 1))
        emit(Insn(CALL, imm = H_TASK_STORAGE_GET))
        val noStorage = emit(Insn(JEQ_IMM, dst = 0))
        boundary?.constant(BoundaryLayout.WORD_2, 1, 2)
        emit(Insn(STX_DW, dst = 0, src = 7, off = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 1))
        emit(Insn(ATOMIC_ADD_DW, dst = 0, src = 5, off = 8))
        emit(Insn(STX_W, dst = 0, src = 8, off = 16))
        boundary?.markerFlagsStored()
        boundary?.field(BoundaryLayout.RECORD_AUX, R_MAIN_PID_OR_FLAGS, BoundaryLayout.AUX_BIT, wide = false)
        emit(Insn(LDX_W, dst = 5, src = FP, off = -44))
        emit(Insn(STX_W, dst = 0, src = 5, off = 20))
        boundary?.field(BoundaryLayout.RECORD_GENERATION, R_SCRATCH, BoundaryLayout.GENERATION_BIT, wide = false)
        if (options.markerVersion == MarkerVersion.V2) {
            // FP-44 holds attachment generation, so only the low 32 bits of
            // the canonical stack ID at FP-48 belong in task storage. The
            // 32-bit load zero-extends before the 64-bit store.
            emit(Insn(LDX_W, dst = 5, src = FP, off = -48))
            emit(Insn(STX_DW, dst = 0, src = 5, off = 24))
        }
        boundary?.markerStored()
        val markerStored = emit(Insn(JA))
        val (markerFailureHandler, noFailureCounter, exitIndex) = emitMarkerFailureHandler(program)

        fun rejected(
            stage: BoundaryStage,
            continuation: Int,
        ): Int = boundary?.markerRejected(stage, continuation) ?: continuation
        val missingConfig = rejected(BoundaryStage.MARKER_CONFIG_MISSING, exitIndex)
        val wrongTargetReceipt = rejected(BoundaryStage.MARKER_WRONG_TARGET, exitIndex)
        val missingSession = rejected(BoundaryStage.MARKER_SESSION_MISSING, exitIndex)
        val wrongSessionReceipt = rejected(BoundaryStage.MARKER_WRONG_SESSION, exitIndex)
        val missingCounter = rejected(BoundaryStage.MARKER_COUNTER_MISSING, exitIndex)
        val missingPidSlot = rejected(BoundaryStage.MARKER_PID_SLOT_MISSING, exitIndex)
        val missingTask = rejected(BoundaryStage.MARKER_NO_TASK, markerFailureHandler)
        val missingStorage = rejected(BoundaryStage.MARKER_STORAGE_FAILED, markerFailureHandler)
        program[clearMarker] = program[clearMarker].copy(off = (acceptedMarker - clearMarker - 1).toShort())
        program[noSession] = program[noSession].copy(off = (missingSession - noSession - 1).toShort())
        program[noTargetConfig] = program[noTargetConfig].copy(off = (missingConfig - noTargetConfig - 1).toShort())
        program[wrongTarget] = program[wrongTarget].copy(off = (wrongTargetReceipt - wrongTarget - 1).toShort())
        program[wrongSession] = program[wrongSession].copy(off = (wrongSessionReceipt - wrongSession - 1).toShort())
        program[noMarkerCounter] = program[noMarkerCounter].copy(off = (missingCounter - noMarkerCounter - 1).toShort())
        program[noPidSlot] = program[noPidSlot].copy(off = (missingPidSlot - noPidSlot - 1).toShort())
        program[noTask] = program[noTask].copy(off = (missingTask - noTask - 1).toShort())
        program[noStorage] = program[noStorage].copy(off = (missingStorage - noStorage - 1).toShort())
        program[markerStored] = program[markerStored].copy(off = (exitIndex - markerStored - 2).toShort())
        notInPidNamespace?.let { index -> program[index] = program[index].copy(off = (exitIndex - 1 - index - 1).toShort()) }
        program[noFailureCounter] = program[noFailureCounter].copy(off = (exitIndex - noFailureCounter - 1).toShort())
        return program
    }

    private object MarkerAdmissionCounters {
    fun emit(
        program: MutableList<Insn>,
        reusePidTgidFromR6: Boolean = false,
    ): Pair<Int, Int> {
        program += Insn(MOV_IMM, dst = 5, imm = 1)
        program += Insn(STX_W, dst = FP, src = 5, off = -28)
        emitMarkerMapLoad(program, 1, 1)
        program += Insn(MOV_REG, dst = 2, src = FP)
        program += Insn(ADD_IMM, dst = 2, imm = -28)
        program += Insn(CALL, imm = H_LOOKUP)
        val noMarkerCounter = program.size
        program += Insn(JEQ_IMM, dst = 0)
        program += Insn(MOV_IMM, dst = 5, imm = 1)
        program += Insn(ATOMIC_ADD_DW, dst = 0, src = 5)
        if (reusePidTgidFromR6) {
            program += Insn(STX_DW, dst = FP, src = 6, off = -40)
        } else {
            program += Insn(CALL, imm = H_PID_TGID)
            program += Insn(STX_DW, dst = FP, src = 0, off = -40)
        }
        program += Insn(MOV_IMM, dst = 5, imm = 2)
        program += Insn(STX_W, dst = FP, src = 5, off = -28)
        emitMarkerMapLoad(program, 1, 1)
        program += Insn(MOV_REG, dst = 2, src = FP)
        program += Insn(ADD_IMM, dst = 2, imm = -28)
        program += Insn(CALL, imm = H_LOOKUP)
        val noPidSlot = program.size
        program += Insn(JEQ_IMM, dst = 0)
        program += Insn(LDX_DW, dst = 5, src = FP, off = -40)
        program += Insn(STX_DW, dst = 0, src = 5)
        return noMarkerCounter to noPidSlot
    }
    }

    /**
     * Clears task-local marker state after the kernel has committed an exec transition.
     *
     * This attaches to `sched_process_exec`, rather than execve entry: failed exec attempts
     * retain the original image and may safely continue their active native scope.
     */
    public fun buildProcessExecProgram(): List<Insn> = buildProcessExecProgram(TierEOptions())

    public fun buildProcessExecProgram(options: TierEOptions): List<Insn> {
        val program = mutableListOf<Insn>()

        fun emit(instruction: Insn): Int {
            program += instruction
            return program.lastIndex
        }

        fun loadMap(
            destination: Int,
            index: Int,
        ) {
            emit(Insn(LD_MAP_FD, dst = destination, src = PSEUDO_FD, imm = index))
            emit(Insn(code = 0))
        }

        val notInPidNamespace = emitReadPidTgid(options.pidNamespace, EXEC_NS_PID_INFO_STACK_OFFSET, ::emit)
        emit(Insn(MOV_REG, dst = 7, src = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_W, dst = FP, src = 5, off = -4))
        loadMap(1, 2)
        emit(Insn(MOV_REG, dst = 2, src = FP))
        emit(Insn(ADD_IMM, dst = 2, imm = -4))
        emit(Insn(CALL, imm = H_LOOKUP))
        val missingSession = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(LDX_W, dst = 5, src = 0, off = 4))
        emit(Insn(MOV_REG, dst = 6, src = 7))
        emit(Insn(RSH_IMM, dst = 6, imm = 32))
        val wrongTarget = emit(Insn(JNE_REG, dst = 6, src = 5))
        loadMap(6, 0)
        emit(Insn(CALL, imm = H_CURRENT_TASK_BTF))
        val missingTask = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_REG, dst = 1, src = 6))
        emit(Insn(MOV_REG, dst = 2, src = 0))
        emit(Insn(MOV_IMM, dst = 3, imm = 0))
        emit(Insn(MOV_IMM, dst = 4, imm = 0))
        emit(Insn(CALL, imm = H_TASK_STORAGE_GET))
        val missingStorage = emit(Insn(JEQ_IMM, dst = 0))
        emit(Insn(MOV_IMM, dst = 5, imm = 0))
        emit(Insn(STX_DW, dst = 0, src = 5, off = 0))
        emit(Insn(STX_DW, dst = 0, src = 5, off = 8))
        emit(Insn(STX_W, dst = 0, src = 5, off = 16))
        emit(Insn(STX_W, dst = 0, src = 5, off = 20))
        if (options.markerVersion == MarkerVersion.V2) {
            emit(Insn(STX_DW, dst = 0, src = 5, off = 24))
        }
        emit(Insn(MOV_IMM, dst = 0, imm = 0))
        emit(Insn(EXIT))
        val exit = program.lastIndex
        notInPidNamespace?.let { index -> program[index] = program[index].copy(off = (exit - 1 - index - 1).toShort()) }
        listOf(missingSession, wrongTarget, missingTask, missingStorage).forEach { branch ->
            program[branch] = program[branch].copy(off = (exit - branch - 1).toShort())
        }
        return program
    }

    /**
     * Emits `(tgid << 32) | tid` into `r0`. When [pidNamespace] is null, emits the
     * single `bpf_get_current_pid_tgid` call to keep initial-namespace bytecode identical.
     */
    private fun emitReadPidTgid(
        pidNamespace: PidNamespaceIdentity?,
        stackOffset: Int,
        emit: (Insn) -> Int,
    ): Int? {
        if (pidNamespace == null) {
            emit(Insn(CALL, imm = H_PID_TGID))
            return null
        }
        emit(Insn(MOV_IMM, dst = 0, imm = 0))
        emit(Insn(STX_DW, dst = FP, src = 0, off = stackOffset.toShort()))
        emit(Insn(LD_IMM64, dst = 1, src = 0, imm = pidNamespace.dev.toInt()))
        emit(Insn(code = 0, imm = (pidNamespace.dev ushr PID_TGID_HIGH_HALF_SHIFT).toInt()))
        emit(Insn(LD_IMM64, dst = 2, src = 0, imm = pidNamespace.ino.toInt()))
        emit(Insn(code = 0, imm = (pidNamespace.ino ushr PID_TGID_HIGH_HALF_SHIFT).toInt()))
        emit(Insn(MOV_REG, dst = 3, src = FP))
        emit(Insn(ADD_IMM, dst = 3, imm = stackOffset))
        emit(Insn(MOV_IMM, dst = 4, imm = BPF_PIDNS_INFO_SIZE))
        emit(Insn(CALL, imm = H_NS_PID_TGID))
        val notInNamespace = emit(Insn(JNE_IMM, dst = 0, imm = 0))
        emit(Insn(LDX_W, dst = 5, src = FP, off = (stackOffset + Int.SIZE_BYTES).toShort()))
        emit(Insn(LSH_IMM, dst = 5, imm = PID_TGID_HIGH_HALF_SHIFT))
        emit(Insn(LDX_W, dst = 0, src = FP, off = stackOffset.toShort()))
        emit(Insn(OR_REG, dst = 0, src = 5))
        return notInNamespace
    }
}
