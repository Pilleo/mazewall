package dev.mazewall.enforcer.internal.seccomp

import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.diagnostics.MazewallEvents
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.seccomp.ArgCheck
import dev.mazewall.seccomp.BpfBuilder
import dev.mazewall.seccomp.BpfLabel
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfStaticVerifier
import dev.mazewall.seccomp.BpfStatus
import dev.mazewall.seccomp.Clone3Inspector
import dev.mazewall.seccomp.DefaultSyscallInspectionPipeline
import dev.mazewall.seccomp.InspectionContext
import dev.mazewall.seccomp.MmapExecInspector
import dev.mazewall.seccomp.SeccompMonotonicInspector
import dev.mazewall.seccomp.SocketAddressFamilyInspector
import dev.mazewall.seccomp.SyscallInspection
import dev.mazewall.seccomp.SyscallInspectionPipeline
import dev.mazewall.seccomp.ThreadCloneInspector
import dev.mazewall.seccomp.UnsafePrctlInspector
import java.util.logging.Logger

// @ref: docs/architecture/enforcer-bpf.md#bpf-construction — BPF linear scan architecture, instruction limits, and 8-bit relative jump constraint
// @ref: docs/internals/research/jvm-syscall-floor-research.md — JVM coordination syscalls that must never be blocked

/**
 * Builds seccomp-bpf programs using checked forward jumps and bounded dispatch groups.
 * Label resolution rejects backward destinations and conditional-offset overflow.
 *
 * ARCHITECTURAL INVARIANT: System call argument inspections are handled via a
 * [dev.mazewall.seccomp.SyscallInspectionPipeline]. This enforces the Open/Closed Principle,
 * allowing new inspections (e.g., for `openat2`) to be added to the BPF build loop
 * without modifying the core [BpfFilter] logic.
 */
@MazewallInternal
public object BpfFilter {
    private val logger = Logger.getLogger(BpfFilter::class.java.name)

    // Eagerly initialized so seccomp filters blocking openat never trigger comparator classloads mid-compile.
    private val bySyscallNr = Comparator<Pair<Int, SeccompAction>> { a, b -> a.first.compareTo(b.first) }
    private val byKernelReturnCode = Comparator<SeccompAction> { a, b ->
        a.toKernelReturnCode().compareTo(b.toKernelReturnCode())
    }

    internal const val SECCOMP_DATA_NR_OFFSET = 0
    internal const val SECCOMP_DATA_ARCH_OFFSET = 4
    private val SECCOMP_DATA_ARGS_OFFSET = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt()

    public fun build(
        arch: Arch,
        policy: PolicyDefinition<*>,
        profilingMode: Boolean = false,
        warnOnUnsafePrctl: Boolean = true,
    ): BpfProgram<BpfStatus.Verified> {
        if (policy.allowUnsafePrctl && warnOnUnsafePrctl) {
            // Loud acknowledgment at compile time (issue-20260726_011928_05): allowUnsafePrctl
            // permits prctl options with pointer arguments, which are inherently TOCTOU-vulnerable
            // to concurrent mutation by sibling threads after the BPF check.
            logger.severe(
                "[SECURITY] Policy enables allowUnsafePrctl: pointer-argument prctl options are " +
                    "TOCTOU-vulnerable (sibling threads can mutate referenced memory between the " +
                    "BPF check and kernel execution). Use only when the risk is accepted.",
            )
            dev.mazewall.enforcer.diagnostics.MazewallEvents.emit(
                dev.mazewall.enforcer.diagnostics.MazewallEvents.FallbackEngaged(
                    behaviorName = "ALLOW_UNSAFE_PRCTL",
                    reason = "TOCTOU-vulnerable prctl options permitted by policy",
                ),
            )
        }
        val unverified = buildFromActions(
            arch,
            policy.syscallActionNumbers(arch),
            policy.defaultAction,
            getSyscallInspectionPipeline(),
            policy.allowMmapExec || profilingMode,
            // Profiling bypasses implicit non-thread clone trapping on default-ALLOW policies:
            // glibc fork() holds malloc arena locks across clone(), which would deadlock against
            // synchronous in-JVM ProfilerTraceListener ACK/stack capture (execve is still trapped).
            policy.allowNonThreadClone || profilingMode,
            policy.allowUnsafePrctl,
            profilingMode,
            policy.allowedSocketDomains,
        )
        return BpfStaticVerifier.verify(unverified)
    }

    private fun validateSpawnComposition(
        defaultAction: SeccompAction,
        actions: Map<Int, SeccompAction>,
        spawnSyscalls: List<Int>,
        profilingMode: Boolean,
    ) {
        val auditDefault = defaultAction == SeccompAction.ACT_LOG || defaultAction is SeccompAction.ACT_TRACE
        require(profilingMode || !auditDefault || spawnSyscalls.all { it in actions }) {
            "Supervised exec cannot compose with inherited LOG or TRACE spawn action"
        }
    }

    internal fun getSyscallInspectionPipeline(): SyscallInspectionPipeline {
        return DefaultSyscallInspectionPipeline(
            listOf(
                MmapExecInspector(),
                ThreadCloneInspector(),
                UnsafePrctlInspector(),
                Clone3Inspector(),
                SocketAddressFamilyInspector(),
                SeccompMonotonicInspector(),
            ),
        )
    }

    private fun resolveAction(
        action: SeccompAction,
        profilingMode: Boolean,
    ): SeccompAction = if (profilingMode && action is SeccompAction.ACT_ERRNO) SeccompAction.ACT_NOTIFY else action

    /**
     * Constructs the BPF bytecode using a linear scan approach.
     *
     * @param arch Target CPU architecture for syscall number encoding.
     * @param syscallActions Per-syscall action overrides keyed by Linux syscall number.
     * @param defaultAction Fallback action for unmatched syscalls.
     * @param pipeline Inspection pipeline used to emit argument-level BPF checks.
     * @param allowMmapExec Whether executable `mmap`/`mprotect` mappings are permitted.
     * @param allowNonThreadClone Whether non-thread `clone`/`clone3` invocations are permitted.
     * @param allowUnsafePrctl When set to true, allows dangerous prctl options. WARNING: enabling this is
     * extremely dangerous and inherently vulnerable to concurrent memory mutation attacks (TOCTOU) by sibling threads.
     * While the register-based prctl option argument (args[0]) is immune to TOCTOU, pointer-based arguments in
     * options like PR_SET_MM or PR_SET_NAME can point to memory regions that are concurrently mutated by sibling threads
     * after the seccomp check but before kernel execution.
     * @param profilingMode When true, rewrites `ACT_ERRNO` verdicts to `ACT_NOTIFY` for profiling.
     * @param allowedSocketDomains Policy controlling allowed Linux socket address families.
     */
    internal fun buildFromActions(
        arch: Arch,
        syscallActions: Map<Int, SeccompAction>,
        defaultAction: SeccompAction,
        pipeline: dev.mazewall.seccomp.SyscallInspectionPipeline,
        allowMmapExec: Boolean = false,
        allowNonThreadClone: Boolean = false,
        allowUnsafePrctl: Boolean = false,
        profilingMode: Boolean = false,
        allowedSocketDomains: dev.mazewall.enforcer.api.SocketDomainPolicy = dev.mazewall.enforcer.api.SocketDomainPolicy.Unrestricted,
    ): BpfProgram<BpfStatus.Unverified> {
        if (!profilingMode) {
            validateNotifyActions(arch, syscallActions, defaultAction)
        }
        val effectiveSyscallActions = syscallActions.toMutableMap()

        if (profilingMode) {
            effectiveSyscallActions[arch[Syscall.IOCTL]] = SeccompAction.ACT_ALLOW
        }

        // --- STACKTRACE PROPAGATION FOR PROCESS SPAWNING ---
        // To enforce stacktrace scoping on execve/execveat, we must first capture the
        // parent thread's stack trace during the spawn entry (fork/vfork/clone).
        // If execve is supervised, we automatically upgrade spawn syscalls to ACT_NOTIFY.
        upgradeSpawnSyscallsForExecSupervision(arch, defaultAction, effectiveSyscallActions, profilingMode)
        if (!profilingMode) {
            validateSupervisedAliasSymmetry(arch, effectiveSyscallActions, defaultAction)
        }

        val defaultNativeAction = resolveAction(defaultAction, profilingMode)

        // Syscalls absolutely required for safepoints, GC, and thread stability.
        val jvmCriticalNrs = getJvmCriticalNrs(arch)

        // 1. Initialize Builder and enforce sequence: Arch Check -> Load NR
        val builder = BpfProgram
            .builder()
            .checkArch(arch)
            .loadSyscallNr()

        // 2. Specialized Syscall Argument Inspections (Plugin-based)
        val handledNrs = mutableSetOf<Int>()
        val context = InspectionContext(
            effectiveSyscallActions,
            defaultAction,
            jvmCriticalNrs,
            allowMmapExec,
            allowNonThreadClone,
            allowUnsafePrctl,
            allowedSocketDomains,
        )

        // Collect and emit all argument-based inspections
        val inspections = pipeline.getInspections(arch, context)
        emitInspections(builder, inspections, profilingMode, handledNrs)

        // Emit any special non-arg-based logic (e.g. clone3)
        pipeline.emitSpecial(builder, arch, context, handledNrs)

        // 3. Block-based checks (Linear Scan)
        emitLinearScan(builder, effectiveSyscallActions, jvmCriticalNrs, profilingMode, defaultNativeAction, handledNrs)

        // 4. Default Action & Build
        val program = builder.ret(defaultNativeAction).build()
        require(program.instructions.size <= NativeConstants.BPF_MAXINSNS) {
            "BPF program exceeds kernel maximum instruction limit"
        }
        return program
    }

    /**
     * Returns the set of system calls absolutely required for safepoints, GC, and thread stability.
     * Crucially, this list includes `rt_sigprocmask`, `rt_sigaction`, and `rt_sigreturn`. This ensures that
     * even if a policy attempts to restrict these system calls, they are unconditionally whitelisted
     * to protect against unhandled signal mask inheritance risks (where newly spawned threads inheriting
     * parent signal masks would otherwise remain trapped with blocked signals, causing missed thread interrupts
     * or unkillable JVM threads).
     */
    internal fun getJvmCriticalNrs(arch: Arch): Set<Int> =
        dev.mazewall.platform.syscall.SyscallGroups.JVM_CRITICAL
            .map { it.numberFor(arch) }
            .filter { it >= 0 }
            .toSet()

    internal fun emitInspections(
        builder: BpfBuilder.Active,
        inspections: List<SyscallInspection>,
        profilingMode: Boolean,
        handledNrs: MutableSet<Int>,
    ) {
        for ((idx, inspection) in inspections.withIndex()) {
            val nr = inspection.syscallNumber
            require(handledNrs.add(nr)) { "Duplicate inspection for syscall $nr" }

            val ifMatchedNative = resolveAction(inspection.ifMatched, profilingMode)
            val ifNotMatchedNative = resolveAction(inspection.ifNotMatched, profilingMode)

            val labelPrefix = "inspect_${nr}_$idx"
            builder.expect(nr) {
                val argOffsetLo = SECCOMP_DATA_ARGS_OFFSET + inspection.argument.index * 8
                val argOffsetHi = argOffsetLo + 4

                when (val check = inspection.check) {
                    is ArgCheck.EqualsAny ->
                        if (check.allowedValues.isEmpty()) {
                            ret(ifNotMatchedNative)
                        } else {
                            val allowLabel = nextLabel("${labelPrefix}_allow")
                            check.allowedValues.forEachIndexed { valIdx, value ->
                                val hi = (value ushr 32).toInt()
                                val lo = value.toInt()

                                val nextValLabel = nextLabel("${labelPrefix}_next_$valIdx")
                                val checkLoLabel = nextLabel("${labelPrefix}_check_lo_$valIdx")

                                // A = args[i][63:32]: cBPF can load only one 32-bit word at a time.
                                loadAbsolute(argOffsetHi)
                                // If the high word matches, continue with args[i][31:0]; otherwise try the next value.
                                jumpIfEqual(hi, jt = checkLoLabel, jf = nextValLabel)
                                mark(checkLoLabel)
                                // A = args[i][31:0]. A match selects the inspection's matched action.
                                loadAbsolute(argOffsetLo)
                                jumpIfEqual(lo, jt = allowLabel, jf = nextValLabel)
                                mark(nextValLabel)
                            }
                            ret(ifNotMatchedNative)
                            mark(allowLabel)
                            ret(ifMatchedNative)
                        }

                    is ArgCheck.EqualsAny32 ->
                        if (check.allowedValues.isEmpty()) {
                            ret(ifNotMatchedNative)
                        } else {
                            // Low 32 bits of seccomp_data.args[i] (BPF_LD|BPF_W|BPF_ABS).
                            val allowLabel = nextLabel("${labelPrefix}_allow")
                            check.allowedValues.forEachIndexed { valIdx, value ->
                                val nextValLabel = nextLabel("${labelPrefix}_next_$valIdx")
                                loadAbsolute(argOffsetLo)
                                jumpIfEqual(value, jt = allowLabel, jf = nextValLabel)
                                mark(nextValLabel)
                            }
                            ret(ifNotMatchedNative)
                            mark(allowLabel)
                            ret(ifMatchedNative)
                        }

                    is ArgCheck.MaskEquals ->
                        emitMaskEquals(
                            check = check,
                            argOffsetLo = argOffsetLo,
                            argOffsetHi = argOffsetHi,
                            labelPrefix = labelPrefix,
                            ifMatchedNative = ifMatchedNative,
                            ifNotMatchedNative = ifNotMatchedNative,
                        )
                }
            }
        }
    }

    private fun BpfBuilder.Active.emitMaskEquals(
        check: ArgCheck.MaskEquals,
        argOffsetLo: Int,
        argOffsetHi: Int,
        labelPrefix: String,
        ifMatchedNative: SeccompAction,
        ifNotMatchedNative: SeccompAction,
    ): BpfBuilder.Terminated {
        val maskHi = (check.mask ushr 32).toInt()
        val expectedHi = (check.expected ushr 32).toInt()
        val maskLo = check.mask.toInt()
        val expectedLo = check.expected.toInt()

        return when {
            maskHi == 0 && maskLo == 0 -> ret(ifMatchedNative)
            maskHi == 0 -> {
                // Never emit a vacuous (argHi & 0) == 0 check: enforce argHi == 0 so upper-32-bit
                // flags (e.g. CLONE_INTO_CGROUP = 1L << 33) cannot silently bypass the check.
                val checkLoLabel = nextLabel("${labelPrefix}_check_lo")
                val denyLabel = nextLabel("${labelPrefix}_deny")
                val allowLabel = nextLabel("${labelPrefix}_allow")
                loadAbsolute(argOffsetHi)
                jumpIfEqual(0, jt = checkLoLabel, jf = denyLabel)
                mark(checkLoLabel)
                loadAbsolute(argOffsetLo)
                and(maskLo)
                jumpIfEqual(expectedLo, jt = allowLabel, jf = denyLabel)
                mark(denyLabel)
                ret(ifNotMatchedNative)
                mark(allowLabel)
                ret(ifMatchedNative)
            }
            maskLo == 0 -> {
                val denyLabel = nextLabel("${labelPrefix}_deny")
                val allowLabel = nextLabel("${labelPrefix}_allow")
                loadAbsolute(argOffsetHi)
                and(maskHi)
                jumpIfEqual(expectedHi, jt = allowLabel, jf = denyLabel)
                mark(denyLabel)
                ret(ifNotMatchedNative)
                mark(allowLabel)
                ret(ifMatchedNative)
            }
            else -> {
                val checkLoLabel = nextLabel("${labelPrefix}_check_lo")
                val denyLabel = nextLabel("${labelPrefix}_deny")
                val allowLabel = nextLabel("${labelPrefix}_allow")
                loadAbsolute(argOffsetHi)
                and(maskHi)
                jumpIfEqual(expectedHi, jt = checkLoLabel, jf = denyLabel)
                mark(checkLoLabel)
                loadAbsolute(argOffsetLo)
                and(maskLo)
                jumpIfEqual(expectedLo, jt = allowLabel, jf = denyLabel)
                mark(denyLabel)
                ret(ifNotMatchedNative)
                mark(allowLabel)
                ret(ifMatchedNative)
            }
        }
    }

    private fun emitLinearScan(
        builder: BpfBuilder.Active,
        syscallActions: Map<Int, SeccompAction>,
        jvmCriticalNrs: Set<Int>,
        profilingMode: Boolean,
        defaultNativeAction: SeccompAction,
        handledNrs: MutableSet<Int>,
    ) {
        val actionsToEmit = collectLinearActions(syscallActions, jvmCriticalNrs, profilingMode, defaultNativeAction, handledNrs)
        if (shouldUseBst(defaultNativeAction, actionsToEmit)) {
            emitBstActions(builder, actionsToEmit)
        } else {
            emitGroupedActions(builder, actionsToEmit)
        }
    }

    private fun collectLinearActions(
        syscallActions: Map<Int, SeccompAction>,
        jvmCriticalNrs: Set<Int>,
        profilingMode: Boolean,
        defaultNativeAction: SeccompAction,
        handledNrs: MutableSet<Int>,
    ): List<Pair<Int, SeccompAction>> {
        val actions = syscallActions.entries
            .sortedBy { it.key }
            .filter { (nr, _) -> handledNrs.add(nr) }
            .mapNotNull { (nr, action) ->
                val effectiveAction = if (nr in jvmCriticalNrs) SeccompAction.ACT_ALLOW else action
                val nativeAction = resolveAction(effectiveAction, profilingMode)
                (nr to nativeAction).takeIf { nativeAction != defaultNativeAction }
            }
        return actions + immutableBaseActions(defaultNativeAction, jvmCriticalNrs, handledNrs)
    }

    private fun immutableBaseActions(
        defaultNativeAction: SeccompAction,
        jvmCriticalNrs: Set<Int>,
        handledNrs: MutableSet<Int>,
    ): List<Pair<Int, SeccompAction>> =
        jvmCriticalNrs
            .sorted()
            .takeIf { defaultNativeAction != SeccompAction.ACT_ALLOW }
            ?.filter { handledNrs.add(it) }
            ?.map { it to SeccompAction.ACT_ALLOW }
            .orEmpty()

    private fun shouldUseBst(
        defaultNativeAction: SeccompAction,
        actions: List<Pair<Int, SeccompAction>>,
    ): Boolean = defaultNativeAction == SeccompAction.ACT_ALLOW && actions.size in 1..32

    private fun emitBstActions(
        builder: BpfBuilder.Active,
        actions: List<Pair<Int, SeccompAction>>,
    ) {
        val sortedActions = actions.sortedWith(bySyscallNr)
        val actionLabels = sortedActions.map { it.second }.distinct().associateWith { builder.nextLabel("action_ret") }
        emitBst(builder, sortedActions, 0, sortedActions.size - 1, actionLabels)
        val doneLabel = builder.nextLabel("bst_done")
        builder.jumpUnconditional(doneLabel)
        for ((action, label) in actionLabels) {
            builder.mark(label)
            builder.ret(action)
        }
        builder.mark(doneLabel)
    }

    private fun emitGroupedActions(
        builder: BpfBuilder.Active,
        actions: List<Pair<Int, SeccompAction>>,
    ) {
        val groups = actions
            .groupBy { it.second }
            .mapValues { (_, pairs) -> pairs.map { it.first }.sorted() }
            .toSortedMap(byKernelReturnCode)

        for ((nativeAction, nrs) in groups) {
            for (chunk in nrs.chunked(100)) {
                val actionLabel = builder.nextLabel("action_ret")
                val skipLabel = builder.nextLabel("skip_ret")

                for (nr in chunk) {
                    builder.jumpIfEqual(nr, jt = actionLabel)
                }

                // Unconditional jump to skip the RET instruction when no syscall in the chunk matched
                builder.jumpUnconditional(skipLabel)

                builder.mark(actionLabel)
                builder.ret(nativeAction)

                builder.mark(skipLabel)
            }
        }
    }

    private fun validateNotifyActions(
        arch: Arch,
        syscallActions: Map<Int, SeccompAction>,
        defaultAction: SeccompAction,
    ) {
        require(defaultAction != SeccompAction.ACT_NOTIFY) {
            "Default ACT_NOTIFY has no supervisor handler for unknown syscalls; supervise supported syscalls explicitly"
        }
        syscallActions.forEach { (nr, action) ->
            require(action != SeccompAction.ACT_NOTIFY || isSupervisableSyscall(nr, arch)) {
                "ACT_NOTIFY syscall $nr on ${arch.name} has no supervisor handler"
            }
        }
    }

    /**
     * When a supervised listener FD closes on supervisor exit, Linux wakes blocked `USER_NOTIF`
     * waiters with `-ENOSYS`, which triggers glibc fallbacks (e.g. `openat2 -> openat -> open`,
     * `accept4 -> accept`, `execveat -> execve`, `clone -> fork`). Every sibling in a fallback
     * family must therefore also be supervised or denied — never `ACT_ALLOW` or `ACT_LOG`.
     */
    private fun validateSupervisedAliasSymmetry(
        arch: Arch,
        effectiveSyscallActions: Map<Int, SeccompAction>,
        defaultAction: SeccompAction,
    ) {
        val families = listOf(
            "open" to listOf(arch[Syscall.OPEN], arch[Syscall.OPENAT], arch[Syscall.OPENAT2], arch[Syscall.CREAT]),
            "accept" to listOf(arch[Syscall.ACCEPT], arch[Syscall.ACCEPT4]),
            "exec" to listOf(arch[Syscall.EXECVE], arch[Syscall.EXECVEAT]),
            "spawn" to listOf(arch[Syscall.FORK], arch[Syscall.VFORK], arch[Syscall.CLONE]),
        )
        for ((family, rawMembers) in families) {
            val members = rawMembers.filter { it >= 0 }
            if (members.none { effectiveSyscallActions[it] == SeccompAction.ACT_NOTIFY }) continue
            for (siblingNr in members) {
                val siblingAction = effectiveSyscallActions[siblingNr] ?: defaultAction
                require(siblingAction != SeccompAction.ACT_ALLOW && siblingAction != SeccompAction.ACT_LOG) {
                    "Asymmetric ACT_NOTIFY in '$family' syscall family on ${arch.name}: " +
                        "sibling syscall $siblingNr falls back to $siblingAction " +
                        "(must be ACT_NOTIFY or denied so supervisor exit ENOSYS cannot fail open)"
                }
            }
        }
    }

    private fun upgradeSpawnSyscallsForExecSupervision(
        arch: Arch,
        defaultAction: SeccompAction,
        effectiveSyscallActions: MutableMap<Int, SeccompAction>,
        profilingMode: Boolean,
    ) {
        val isExecSupervised = effectiveSyscallActions[arch[Syscall.EXECVE]] == SeccompAction.ACT_NOTIFY ||
            effectiveSyscallActions[arch[Syscall.EXECVEAT]] == SeccompAction.ACT_NOTIFY
        if (!isExecSupervised) return

        val spawnSyscalls = listOf(arch[Syscall.FORK], arch[Syscall.VFORK], arch[Syscall.CLONE]).filter { it >= 0 }
        validateSpawnComposition(defaultAction, effectiveSyscallActions, spawnSyscalls, profilingMode)
        val inheritedDenial =
            when (defaultAction) {
                SeccompAction.ACT_KILL_PROCESS, SeccompAction.ACT_KILL_THREAD, SeccompAction.ACT_TRAP, is SeccompAction.ACT_ERRNO -> true
                SeccompAction.ACT_ALLOW, SeccompAction.ACT_NOTIFY, SeccompAction.ACT_LOG, is SeccompAction.ACT_TRACE -> false
            }
        for (nr in spawnSyscalls) {
            // Only upgrade if not already explicitly set to something else by the user
            val existing = effectiveSyscallActions[nr]
            if (existing == SeccompAction.ACT_ALLOW || (existing == null && (profilingMode || !inheritedDenial))) {
                effectiveSyscallActions[nr] = SeccompAction.ACT_NOTIFY
            }
        }
    }

    private fun emitBst(
        builder: BpfBuilder.Active,
        actionsToEmit: List<Pair<Int, SeccompAction>>,
        low: Int,
        high: Int,
        actionLabels: Map<SeccompAction, BpfLabel>,
    ) {
        if (low > high) return

        if (low == high) {
            val (nr, action) = actionsToEmit[low]
            val label = checkNotNull(actionLabels[action]) { "Missing label for action $action" }
            builder.jumpIfEqual(nr, jt = label)
            return
        }

        val mid = (low + high) ushr 1
        val (midNr, midAction) = actionsToEmit[mid]

        val matchLabel = checkNotNull(actionLabels[midAction]) { "Missing label for action $midAction" }
        builder.jumpIfEqual(midNr, jt = matchLabel)

        if (low <= mid - 1 && mid + 1 <= high) {
            val rightLabel = builder.nextLabel("bst_right")
            val nextLabel = builder.nextLabel("bst_next")

            builder.jumpIfGreaterThan(midNr, jt = rightLabel)

            // Left subtree
            emitBst(builder, actionsToEmit, low, mid - 1, actionLabels)
            builder.jumpUnconditional(nextLabel)

            // Right subtree
            builder.mark(rightLabel)
            emitBst(builder, actionsToEmit, mid + 1, high, actionLabels)

            builder.mark(nextLabel)
        } else if (low <= mid - 1) {
            // Only Left subtree exists
            emitBst(builder, actionsToEmit, low, mid - 1, actionLabels)
        } else if (mid + 1 <= high) {
            // Only Right subtree exists
            val rightLabel = builder.nextLabel("bst_right")
            val nextLabel = builder.nextLabel("bst_next")
            builder.jumpIfGreaterThan(midNr, jt = rightLabel)
            builder.jumpUnconditional(nextLabel)

            builder.mark(rightLabel)
            emitBst(builder, actionsToEmit, mid + 1, high, actionLabels)
            builder.mark(nextLabel)
        }
    }

    private fun isSupervisableSyscall(
        nr: Int,
        arch: Arch,
    ): Boolean =
        nr >= 0 &&
            dev.mazewall.platform.seccomp.SupervisedKind
                .classify(
                    dev.mazewall.platform.lifecycle
                        .SyscallNumber(nr),
                    arch,
                ) != dev.mazewall.platform.seccomp.SupervisedKind.Unknown
}
