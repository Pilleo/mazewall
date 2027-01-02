package dev.mazewall.ffi.internal

import dev.mazewall.platform.engine.CodeGeneration
import dev.mazewall.platform.engine.Enrollment
import dev.mazewall.platform.engine.InstallationOwner
import dev.mazewall.platform.engine.InstallationState
import dev.mazewall.platform.engine.InvocationId
import dev.mazewall.platform.engine.LiveAbsentReason
import dev.mazewall.platform.engine.LiveArgumentMatch
import dev.mazewall.platform.engine.LiveBinding
import dev.mazewall.platform.engine.LiveFailure
import dev.mazewall.platform.engine.LiveFailureReason
import dev.mazewall.platform.engine.LiveFailureStatus
import dev.mazewall.platform.engine.LiveFrame
import dev.mazewall.platform.engine.LiveIncompleteReason
import dev.mazewall.platform.engine.LiveMatchArguments
import dev.mazewall.platform.engine.LivePendingReason
import dev.mazewall.platform.engine.LiveRead
import dev.mazewall.platform.engine.LiveSnapshot
import dev.mazewall.platform.engine.LiveStaleReason
import dev.mazewall.platform.engine.LiveUnsupportedReason
import dev.mazewall.platform.engine.MethodToken
import dev.mazewall.platform.engine.ProcessCookie
import dev.mazewall.platform.engine.ProcessIdentity
import dev.mazewall.platform.engine.ProcessStartTicks
import dev.mazewall.platform.engine.PublicationId
import dev.mazewall.platform.engine.TaskLease
import dev.mazewall.platform.engine.WorkerCapacity
import dev.mazewall.platform.engine.WorkerOwner
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG

@MazewallInternal
public sealed interface LiveStackCommand {
    public val operation: LiveStackOperation

    public sealed interface Lifecycle : LiveStackCommand

    public class Reserve(
        public val capacity: WorkerCapacity,
    ) : Lifecycle {
        override val operation: LiveStackOperation = LiveStackOperation.Reserve
    }

    public class Seal(
        public val owner: InstallationOwner,
        public val generation: CodeGeneration,
    ) : Lifecycle {
        override val operation: LiveStackOperation = LiveStackOperation.Seal
    }

    public class Register(
        public val owner: InstallationOwner,
        public val generation: CodeGeneration,
        public val tid: Tid,
    ) : Lifecycle {
        override val operation: LiveStackOperation = LiveStackOperation.Register
    }

    public class Begin(
        public val worker: WorkerOwner,
    ) : Lifecycle {
        override val operation: LiveStackOperation = LiveStackOperation.Begin
    }

    public class End(
        public val task: TaskLease,
    ) : Lifecycle {
        override val operation: LiveStackOperation = LiveStackOperation.End
    }

    public class Invalidate(
        public val owner: InstallationOwner,
    ) : Lifecycle {
        override val operation: LiveStackOperation = LiveStackOperation.Invalidate
    }

    public class RetireWorker(
        public val worker: WorkerOwner,
    ) : Lifecycle {
        override val operation: LiveStackOperation = LiveStackOperation.RetireWorker
    }

    public class RetireInstallation(
        public val owner: InstallationOwner,
    ) : Lifecycle {
        override val operation: LiveStackOperation = LiveStackOperation.RetireInstallation
    }

    public class Copy(
        public val task: TaskLease,
        public val invocation: InvocationId? = null,
    ) : LiveStackCommand {
        override val operation: LiveStackOperation = LiveStackOperation.Copy
    }
}

@MazewallInternal
public object LiveStackProtocolCodec {
    init {
        val preloaded = arrayOf(
            LiveStackCommand::class.java,
            LiveStackCommand.Lifecycle::class.java,
            LiveStackCommand.Reserve::class.java,
            LiveStackCommand.Seal::class.java,
            LiveStackCommand.Register::class.java,
            LiveStackCommand.Begin::class.java,
            LiveStackCommand.End::class.java,
            LiveStackCommand.Invalidate::class.java,
            LiveStackCommand.RetireWorker::class.java,
            LiveStackCommand.RetireInstallation::class.java,
            LiveStackCommand.Copy::class.java,
        )
        for (type in preloaded) {
            Class.forName(type.name)
        }
    }

    private val commonPairs = setOf(
        STATUS_OK to REASON_NONE,
        STATUS_INVALID_ARGUMENT to REASON_MALFORMED,
        STATUS_UNSUPPORTED to REASON_ABI_MISMATCH,
        STATUS_INTERNAL_FAILURE to REASON_NATIVE_FAILURE,
    )
    private val readinessPairs = setOf(
        STATUS_UNSUPPORTED to REASON_MISSING_BINDING,
        STATUS_UNSUPPORTED to REASON_RUNTIME_MISMATCH,
        STATUS_UNSUPPORTED to REASON_RETRANSFORM_UNAVAILABLE,
    )
    private val stalePairs = setOf(
        STATUS_STALE to REASON_IDENTITY_MISMATCH,
        STATUS_STALE to REASON_GENERATION_INVALID,
        STATUS_STALE to REASON_SHUTDOWN,
        STATUS_STALE to REASON_INSTALLATION_REVOKED,
    )
    private val busyPair = STATUS_BUSY to REASON_SLOT_CONTENDED
    private val identityPair = STATUS_STALE to REASON_IDENTITY_MISMATCH
    private val shutdownPair = STATUS_STALE to REASON_SHUTDOWN
    private val exhaustedPair = STATUS_EXHAUSTED to REASON_ID_EXHAUSTED
    private val capacityPair = STATUS_EXHAUSTED to REASON_CAPACITY
    private val infoPairs = commonPairs + readinessPairs + shutdownPair + exhaustedPair
    private val operationPairs = LiveStackOperation.entries.associateWith { operation ->
        commonPairs +
            when (operation) {
                LiveStackOperation.Copy ->
                    readinessPairs +
                        stalePairs +
                        setOf(
                            busyPair,
                            exhaustedPair,
                            STATUS_ABSENT to REASON_NO_TASK,
                            STATUS_ABSENT to REASON_NO_ACTIVE_INVOCATION,
                            STATUS_INCOMPLETE to REASON_CAPTURE_FAILED,
                            STATUS_INCOMPLETE to REASON_OVERFLOW,
                            STATUS_INCOMPLETE to REASON_UNKNOWN_METHOD,
                            STATUS_INCOMPLETE to REASON_NESTED_OR_CALLBACK,
                        )
                LiveStackOperation.Reserve -> readinessPairs + setOf(busyPair, shutdownPair, capacityPair, exhaustedPair)
                LiveStackOperation.Seal -> readinessPairs + stalePairs + setOf(busyPair, exhaustedPair)
                LiveStackOperation.Register -> readinessPairs + stalePairs + setOf(busyPair, capacityPair, exhaustedPair)
                LiveStackOperation.Begin -> stalePairs + setOf(busyPair, exhaustedPair)
                LiveStackOperation.End -> setOf(identityPair, busyPair)
                LiveStackOperation.Invalidate -> setOf(identityPair)
                LiveStackOperation.RetireWorker -> setOf(busyPair, identityPair, STATUS_BUSY to REASON_NOT_PHYSICALLY_RETIRED)
                LiveStackOperation.RetireInstallation -> setOf(busyPair, identityPair, STATUS_BUSY to REASON_CLEANUP_PENDING)
            }
    }
    private val failureStatuses = mapOf(
        STATUS_BUSY to LiveFailureStatus.Busy,
        STATUS_STALE to LiveFailureStatus.Stale,
        STATUS_UNSUPPORTED to LiveFailureStatus.Unsupported,
        STATUS_INVALID_ARGUMENT to LiveFailureStatus.InvalidArgument,
        STATUS_EXHAUSTED to LiveFailureStatus.Exhausted,
        STATUS_INTERNAL_FAILURE to LiveFailureStatus.InternalFailure,
    )
    private val failureReasons = mapOf(
        REASON_SLOT_CONTENDED to LiveFailureReason.SlotContended,
        REASON_IDENTITY_MISMATCH to LiveFailureReason.IdentityMismatch,
        REASON_GENERATION_INVALID to LiveFailureReason.GenerationInvalid,
        REASON_SHUTDOWN to LiveFailureReason.Shutdown,
        REASON_MISSING_BINDING to LiveFailureReason.MissingBinding,
        REASON_RUNTIME_MISMATCH to LiveFailureReason.RuntimeMismatch,
        REASON_ABI_MISMATCH to LiveFailureReason.AbiMismatch,
        REASON_CAPACITY to LiveFailureReason.Capacity,
        REASON_ID_EXHAUSTED to LiveFailureReason.IdExhausted,
        REASON_MALFORMED to LiveFailureReason.Malformed,
        REASON_NATIVE_FAILURE to LiveFailureReason.NativeFailure,
        REASON_RETRANSFORM_UNAVAILABLE to LiveFailureReason.RetransformUnavailable,
        REASON_INSTALLATION_REVOKED to LiveFailureReason.InstallationRevoked,
        REASON_NOT_PHYSICALLY_RETIRED to LiveFailureReason.NotPhysicallyRetired,
        REASON_CLEANUP_PENDING to LiveFailureReason.CleanupPending,
    )
    private val incompleteReasons = mapOf(
        REASON_CAPTURE_FAILED to LiveIncompleteReason.CaptureFailed,
        REASON_OVERFLOW to LiveIncompleteReason.Overflow,
        REASON_UNKNOWN_METHOD to LiveIncompleteReason.UnknownMethod,
        REASON_NESTED_OR_CALLBACK to LiveIncompleteReason.NestedOrCallback,
    )
    private val staleReasons = mapOf(
        REASON_IDENTITY_MISMATCH to LiveStaleReason.IdentityMismatch,
        REASON_GENERATION_INVALID to LiveStaleReason.GenerationInvalid,
        REASON_SHUTDOWN to LiveStaleReason.Shutdown,
        REASON_INSTALLATION_REVOKED to LiveStaleReason.InstallationRevoked,
    )
    private val unsupportedReasons = mapOf(
        REASON_MISSING_BINDING to LiveUnsupportedReason.MissingBinding,
        REASON_RUNTIME_MISMATCH to LiveUnsupportedReason.RuntimeMismatch,
        REASON_ABI_MISMATCH to LiveUnsupportedReason.AbiMismatch,
        REASON_RETRANSFORM_UNAVAILABLE to LiveUnsupportedReason.RetransformUnavailable,
    )

    public fun deploymentProcess(tuple: LongArray): ProcessIdentity {
        nativeCheck(tuple.size == PROCESS_TUPLE_SIZE && tuple[COOKIE_INDEX] != 0L && tuple[START_TICKS_INDEX] != 0L && tuple[PID_INDEX] in 1..Int.MAX_VALUE.toLong())
        return ProcessIdentity(Pid(tuple[PID_INDEX].toInt()), ProcessCookie(tuple[COOKIE_INDEX].toULong()), ProcessStartTicks(tuple[START_TICKS_INDEX].toULong()))
    }

    public fun header(
        output: MemorySegment,
        bytes: Int,
        raw: Int,
    ): Int {
        nativeCheck(output.byteSize() == bytes.toLong() && output.address() % LiveStackLayouts.alignment == 0L)
        nativeCheck(
            output.get(JAVA_INT, LiveStackLayouts.versionOffset) == LIVE_ABI_VERSION &&
                output.get(JAVA_INT, LiveStackLayouts.bytesOffset) == bytes &&
                output.get(JAVA_INT, LiveStackLayouts.statusOffset) == raw,
        )
        return output.get(JAVA_INT, LiveStackLayouts.reasonOffset)
    }

    public fun validateInfoPayload(
        output: MemorySegment,
        process: ProcessIdentity,
        mask: Int,
    ) {
        nativeCheck(
            output.get(JAVA_LONG, LiveStackLayouts.infoCookie) == process.cookie.value.toLong() &&
                output.get(JAVA_LONG, LiveStackLayouts.infoStartTicks) == process.startTicks.value.toLong() &&
                output.get(JAVA_INT, LiveStackLayouts.infoPid) == process.pid.value,
        )
        nativeCheck(
            output.get(JAVA_INT, LiveStackLayouts.infoArch) == LIVE_ARCH_X86_64 &&
                output.get(JAVA_INT, LiveStackLayouts.infoWorkers) == LIVE_MAX_WORKERS &&
                output.get(JAVA_INT, LiveStackLayouts.infoClasses) == LIVE_MAX_CLASSES &&
                output.get(JAVA_INT, LiveStackLayouts.infoMethods) == LIVE_MAX_METHODS &&
                output.get(JAVA_INT, LiveStackLayouts.infoFrames) == LIVE_MAX_FRAMES,
        )
        nativeCheck(mask in 1..ALL_BINDINGS && output.get(JAVA_INT, LiveStackLayouts.infoBindings) == mask && output.get(JAVA_INT, LiveStackLayouts.infoReserved) == 0)
    }

    public fun validateEnrollmentTuple(
        tuple: LongArray,
        installationId: Long,
        classCount: Int,
        methodCount: Int,
    ): VerifiedEnrollmentTuple {
        nativeCheck(tuple.size == ENROLLMENT_TOKEN_START + classCount + methodCount)
        nativeCheck(tuple[CLASS_COUNT_INDEX] == classCount.toLong() && tuple[METHOD_COUNT_INDEX] == methodCount.toLong())
        nativeCheck(tuple.all { token -> semanticId(token) })
        nativeCheck(tuple[GENERATION_INDEX] != installationId && tuple.drop(ENROLLMENT_TOKEN_START).none { token -> token == installationId })
        val classTokens = tuple.slice(ENROLLMENT_TOKEN_START until ENROLLMENT_TOKEN_START + classCount)
        val methodTokens = tuple.slice(ENROLLMENT_TOKEN_START + classCount until tuple.size)
        nativeCheck(classTokens.distinct().size == classCount && methodTokens.distinct().size == methodCount)
        nativeCheck((classTokens + methodTokens + tuple[GENERATION_INDEX]).distinct().size == classCount + methodCount + 1)
        return VerifiedEnrollmentTuple(tuple[GENERATION_INDEX], classTokens, methodTokens)
    }

    public fun zeroPayload(output: MemorySegment) {
        for (offset in LiveStackLayouts.payloadOffset until output.byteSize()) nativeCheck(output.get(JAVA_BYTE, offset) == 0.toByte())
    }

    public fun semanticId(value: Long): Boolean = value in 1..LIVE_MAX_ID

    public fun nativeCheck(
        valid: Boolean,
        lazyMessage: () -> String = { "malformed native result" },
    ) {
        if (!valid) throw MalformedResult(lazyMessage())
    }

    public fun legalInfoPair(
        status: Int,
        reason: Int,
    ): Boolean = (status to reason) in infoPairs

    public fun legalOperationPair(
        operation: LiveStackOperation,
        status: Int,
        reason: Int,
    ): Boolean = (status to reason) in operationPairs.getValue(operation)

    public fun failure(
        status: Int,
        reason: Int,
    ): LiveFailure = LiveFailure(requireEntry(failureStatuses[status]), requireEntry(failureReasons[reason]))

    public fun readFailure(
        status: Int,
        reason: Int,
    ): LiveRead =
        when (status) {
            STATUS_ABSENT -> LiveRead.Absent(if (reason == REASON_NO_TASK) LiveAbsentReason.NoTask else LiveAbsentReason.NoActiveInvocation)
            STATUS_INCOMPLETE -> LiveRead.Incomplete(requireEntry(incompleteReasons[reason]))
            STATUS_BUSY -> LiveRead.Busy
            STATUS_STALE -> LiveRead.Stale(requireEntry(staleReasons[reason]))
            STATUS_UNSUPPORTED -> LiveRead.Unsupported(requireEntry(unsupportedReasons[reason]))
            STATUS_INVALID_ARGUMENT -> LiveRead.Incomplete(LiveIncompleteReason.InvalidArgument)
            STATUS_EXHAUSTED -> LiveRead.Incomplete(LiveIncompleteReason.IdExhausted)
            STATUS_INTERNAL_FAILURE -> LiveRead.Incomplete(LiveIncompleteReason.NativeFailure)
            else -> throw MalformedResult()
        }

    public fun pendingReasonForBusyFailure(reason: LiveFailureReason): LivePendingReason =
        when (reason) {
            LiveFailureReason.SlotContended -> LivePendingReason.SlotContended
            LiveFailureReason.NotPhysicallyRetired -> LivePendingReason.NotPhysicallyRetired
            LiveFailureReason.CleanupPending -> LivePendingReason.CleanupPending
            LiveFailureReason.IdentityMismatch, LiveFailureReason.GenerationInvalid, LiveFailureReason.Shutdown,
            LiveFailureReason.MissingBinding, LiveFailureReason.RuntimeMismatch, LiveFailureReason.AbiMismatch,
            LiveFailureReason.Capacity, LiveFailureReason.IdExhausted, LiveFailureReason.Malformed,
            LiveFailureReason.RegistrationMissing, LiveFailureReason.NativeFailure, LiveFailureReason.RetransformUnavailable,
            LiveFailureReason.InstallationRevoked, LiveFailureReason.AdapterNotImplemented,
            -> throw MalformedResult()
        }

    public fun refusedReadForFailure(failure: LiveFailure): LiveRead =
        when (failure.reason) {
            LiveFailureReason.MissingBinding -> LiveRead.Unsupported(LiveUnsupportedReason.MissingBinding)
            LiveFailureReason.RuntimeMismatch -> LiveRead.Unsupported(LiveUnsupportedReason.RuntimeMismatch)
            LiveFailureReason.AbiMismatch -> LiveRead.Unsupported(LiveUnsupportedReason.AbiMismatch)
            LiveFailureReason.RetransformUnavailable -> LiveRead.Unsupported(LiveUnsupportedReason.RetransformUnavailable)
            LiveFailureReason.AdapterNotImplemented -> LiveRead.Unsupported(LiveUnsupportedReason.AdapterNotImplemented)
            LiveFailureReason.IdentityMismatch -> LiveRead.Stale(LiveStaleReason.IdentityMismatch)
            LiveFailureReason.GenerationInvalid -> LiveRead.Stale(LiveStaleReason.GenerationInvalid)
            LiveFailureReason.Shutdown -> LiveRead.Stale(LiveStaleReason.Shutdown)
            LiveFailureReason.InstallationRevoked -> LiveRead.Stale(LiveStaleReason.InstallationRevoked)
            LiveFailureReason.SlotContended -> LiveRead.Busy
            LiveFailureReason.Malformed -> LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult)
            LiveFailureReason.IdExhausted -> LiveRead.Incomplete(LiveIncompleteReason.IdExhausted)
            LiveFailureReason.Capacity, LiveFailureReason.RegistrationMissing, LiveFailureReason.NativeFailure,
            LiveFailureReason.NotPhysicallyRetired, LiveFailureReason.CleanupPending,
            -> LiveRead.Incomplete(LiveIncompleteReason.NativeFailure)
        }

    public fun decodeMatchStatus(
        output: MemorySegment,
        raw: Int,
    ): LiveArgumentMatch {
        val reserved = header(output, LiveStackLayouts.matchResultBytes, raw)
        nativeCheck(reserved == 0 && output.get(JAVA_INT, LiveStackLayouts.matchResultReserved) == 0)
        return when (raw) {
            MATCH_STATUS_MATCH -> LiveArgumentMatch.Match
            MATCH_STATUS_UNAVAILABLE -> LiveArgumentMatch.Unavailable
            MATCH_STATUS_MALFORMED -> throw MalformedResult()
            else -> throw MalformedResult()
        }
    }

    public fun request(
        process: ProcessIdentity,
        arena: Arena,
        command: LiveStackCommand,
    ): MemorySegment =
        arena.allocate(LiveStackLayouts.request).also { request ->
            writeRequestFields(request, process, command)
        }

    public fun matchRequest(
        process: ProcessIdentity,
        arena: Arena,
        task: TaskLease,
        snapshot: LiveSnapshot,
        arguments: LiveMatchArguments,
    ): MemorySegment =
        arena.allocate(LiveStackLayouts.matchRequest).also { request ->
            writeRequestFields(request, process, LiveStackCommand.Copy(task, snapshot.invocation))
            request.set(JAVA_LONG, LiveStackLayouts.matchRequestExpectedPublication, snapshot.publication.value)
            arguments.encodeDigest { kind, dirfdBits, pathBits, flagsBits, modeBits, pathSha256 ->
                request.set(JAVA_INT, LiveStackLayouts.matchRequestKind, kind)
                request.set(JAVA_INT, LiveStackLayouts.matchRequestFlagsBits, flagsBits)
                request.set(JAVA_INT, LiveStackLayouts.matchRequestModeBits, modeBits)
                request.set(JAVA_INT, LiveStackLayouts.matchRequestDirfdBits, dirfdBits)
                request.set(JAVA_LONG, LiveStackLayouts.matchRequestPathBits, pathBits)
                if (pathSha256 != null) {
                    nativeCheck(pathSha256.size == PATH_DIGEST_BYTES)
                    MemorySegment.copy(
                        pathSha256,
                        0,
                        request,
                        JAVA_BYTE,
                        LiveStackLayouts.matchRequestPathSha256,
                        PATH_DIGEST_BYTES,
                    )
                }
            }
            request.set(JAVA_LONG, LiveStackLayouts.matchRequestReserved, 0L)
        }

    public fun decodeReceipt(
        output: MemorySegment,
        process: ProcessIdentity,
        command: LiveStackCommand.Lifecycle,
    ): LiveReceipt {
        validateReceipt(output, process, command)
        return LiveReceipt(
            output.get(JAVA_LONG, LiveStackLayouts.receiptInstallation),
            output.get(JAVA_LONG, LiveStackLayouts.receiptWorker),
            output.get(JAVA_LONG, LiveStackLayouts.receiptTask),
        )
    }

    public fun validateReceipt(
        output: MemorySegment,
        process: ProcessIdentity,
        command: LiveStackCommand.Lifecycle,
    ) {
        nativeCheck(
            output.get(JAVA_LONG, LiveStackLayouts.receiptCookie) == process.cookie.value.toLong() &&
                output.get(JAVA_LONG, LiveStackLayouts.receiptStartTicks) == process.startTicks.value.toLong(),
        )
        nativeCheck(output.get(JAVA_INT, LiveStackLayouts.receiptPid) == process.pid.value)
        validateIds(output, command)
        val expectedGeneration = expectedGeneration(command)
        nativeCheck(output.get(JAVA_LONG, LiveStackLayouts.receiptGeneration) == expectedGeneration && output.get(JAVA_LONG, LiveStackLayouts.receiptInvocation) == 0L)
        nativeCheck(output.get(JAVA_INT, LiveStackLayouts.receiptTid) == expectedTid(command))
        val retainedCapacity = expectedReceiptCapacity(command)
        nativeCheck(output.get(JAVA_INT, LiveStackLayouts.receiptCapacity) == retainedCapacity && output.get(JAVA_INT, LiveStackLayouts.receiptSlots) == retainedCapacity)
    }

    public fun decodeSnapshot(
        output: MemorySegment,
        process: ProcessIdentity,
        bindingMask: Int,
        task: TaskLease,
        expectedInvocation: InvocationId?,
    ): LiveSnapshot {
        checkSnapshotIdentity(output, process, task)
        val invocation = output.get(JAVA_LONG, LiveStackLayouts.snapshotInvocation)
        val publication = output.get(JAVA_LONG, LiveStackLayouts.snapshotPublication)
        nativeCheck(semanticId(invocation) && semanticId(publication) && output.get(JAVA_LONG, LiveStackLayouts.snapshotParent) == 0L)
        val retainedIds = knownIds(task.worker.owner, task.worker, task)
        nativeCheck(invocation !in retainedIds && publication !in retainedIds && publication != invocation)
        nativeCheck(expectedInvocation == null || invocation == expectedInvocation.value)
        val selected = output.get(JAVA_INT, LiveStackLayouts.snapshotBinding)
        nativeCheck(selected in OPEN0_BINDING..RAF_OPEN0_BINDING && (bindingMask and (1 shl (selected - 1))) != 0)
        val binding =
            when (selected) {
                OPEN0_BINDING -> LiveBinding.Open0
                OPENAT0_BINDING -> LiveBinding.Openat0
                FIS_OPEN0_BINDING -> LiveBinding.FisOpen0
                FOS_OPEN0_BINDING -> LiveBinding.FosOpen0
                RAF_OPEN0_BINDING -> LiveBinding.RafOpen0
                else -> throw MalformedResult()
            }
        val frames = decodeFrames(output, task.worker.enrollment)
        return LiveSnapshot(task, InvocationId(invocation), PublicationId(publication), binding, frames)
    }

    private fun <T> requireEntry(value: T?): T = value ?: throw MalformedResult()

    private fun writeRequestFields(
        target: MemorySegment,
        process: ProcessIdentity,
        command: LiveStackCommand,
    ) {
        target.fill(0)
        target.set(JAVA_INT, LiveStackLayouts.requestVersion, LIVE_ABI_VERSION)
        target.set(JAVA_INT, LiveStackLayouts.requestSize, LiveStackLayouts.requestBytes)
        target.set(JAVA_INT, LiveStackLayouts.requestOperation, command.operation.wire)
        target.set(JAVA_LONG, LiveStackLayouts.requestCookie, process.cookie.value.toLong())
        target.set(JAVA_LONG, LiveStackLayouts.requestStartTicks, process.startTicks.value.toLong())
        target.set(JAVA_LONG, LiveStackLayouts.requestInstallation, requestInstallation(command))
        target.set(JAVA_LONG, LiveStackLayouts.requestWorker, requestWorker(command))
        target.set(JAVA_LONG, LiveStackLayouts.requestTask, requestTask(command))
        target.set(JAVA_LONG, LiveStackLayouts.requestGeneration, expectedGeneration(command))
        target.set(JAVA_LONG, LiveStackLayouts.requestInvocation, if (command is LiveStackCommand.Copy) command.invocation?.value ?: 0L else 0L)
        target.set(JAVA_INT, LiveStackLayouts.requestPid, process.pid.value)
        target.set(JAVA_INT, LiveStackLayouts.requestTid, expectedTid(command))
        target.set(JAVA_INT, LiveStackLayouts.requestCapacity, if (command is LiveStackCommand.Reserve) command.capacity.value else 0)
    }

    private fun validateIds(
        output: MemorySegment,
        command: LiveStackCommand.Lifecycle,
    ) {
        val installation = output.get(JAVA_LONG, LiveStackLayouts.receiptInstallation)
        val workerId = output.get(JAVA_LONG, LiveStackLayouts.receiptWorker)
        val taskId = output.get(JAVA_LONG, LiveStackLayouts.receiptTask)
        when (command) {
            is LiveStackCommand.Reserve -> nativeCheck(semanticId(installation) && workerId == 0L && taskId == 0L)
            is LiveStackCommand.Seal -> verifyExactIds(installation, workerId, taskId, command.owner.installation.value)
            is LiveStackCommand.Invalidate -> verifyExactIds(installation, workerId, taskId, command.owner.installation.value)
            is LiveStackCommand.RetireInstallation -> verifyExactIds(installation, workerId, taskId, command.owner.installation.value)
            is LiveStackCommand.Register -> {
                nativeCheck(installation == command.owner.installation.value && taskId == 0L)
                verifyFreshId(workerId, knownIds(command.owner, null, null))
            }
            is LiveStackCommand.Begin -> {
                nativeCheck(installation == command.worker.owner.installation.value && workerId == command.worker.worker.value)
                verifyFreshId(taskId, knownIds(command.worker.owner, command.worker, null))
            }
            is LiveStackCommand.End -> verifyExactIds(
                installation,
                workerId,
                taskId,
                command.task.worker.owner.installation.value,
                command.task.worker.worker.value,
                command.task.task.value,
            )
            is LiveStackCommand.RetireWorker -> verifyExactIds(
                installation,
                workerId,
                taskId,
                command.worker.owner.installation.value,
                command.worker.worker.value,
            )
        }
    }

    private fun verifyExactIds(
        installation: Long,
        workerId: Long,
        taskId: Long,
        expectedInstallation: Long,
        expectedWorker: Long = 0L,
        expectedTask: Long = 0L,
    ) {
        nativeCheck(installation == expectedInstallation && workerId == expectedWorker && taskId == expectedTask)
    }

    private fun verifyFreshId(
        id: Long,
        known: Set<Long>,
    ) {
        nativeCheck(semanticId(id) && id !in known)
    }

    private fun knownIds(
        owner: InstallationOwner,
        worker: WorkerOwner?,
        task: TaskLease?,
    ): Set<Long> {
        val enrollment = when (val state = owner.state) {
            InstallationState.Staging -> null
            is InstallationState.Sealed -> state.enrollment
        }
        return buildSet {
            add(owner.installation.value)
            enrollment?.let { enrolled ->
                add(enrolled.generation.value)
                addAll(enrolled.classes.map { entry -> entry.token.value })
                addAll(enrolled.methods.map { entry -> entry.token.value })
            }
            worker?.let { item -> add(item.worker.value) }
            task?.let { item -> add(item.task.value) }
        }
    }

    private fun checkSnapshotIdentity(
        output: MemorySegment,
        process: ProcessIdentity,
        task: TaskLease,
    ) {
        nativeCheck(
            output.get(JAVA_LONG, LiveStackLayouts.snapshotCookie) == process.cookie.value.toLong() &&
                output.get(JAVA_LONG, LiveStackLayouts.snapshotStartTicks) == process.startTicks.value.toLong(),
        )
        nativeCheck(
            output.get(JAVA_LONG, LiveStackLayouts.snapshotInstallation) == task.worker.owner.installation.value &&
                output.get(JAVA_LONG, LiveStackLayouts.snapshotWorker) == task.worker.worker.value,
        )
        nativeCheck(
            output.get(JAVA_LONG, LiveStackLayouts.snapshotTask) == task.task.value &&
                output.get(JAVA_LONG, LiveStackLayouts.snapshotGeneration) == task.worker.enrollment.generation.value,
        )
        nativeCheck(output.get(JAVA_INT, LiveStackLayouts.snapshotPid) == process.pid.value && output.get(JAVA_INT, LiveStackLayouts.snapshotTid) == task.worker.tid.value)
    }

    private fun decodeFrames(
        output: MemorySegment,
        enrollment: Enrollment,
    ): List<LiveFrame> {
        val count = output.get(JAVA_INT, LiveStackLayouts.snapshotCount)
        nativeCheck(count in 1..LIVE_MAX_FRAMES)
        val tokens = enrollment.methods.map { method -> method.token.value }.toSet()
        val frames = (0 until count).map { index ->
            val offset = LiveStackLayouts.snapshotFrames + index * LiveStackLayouts.frameStride
            val token = output.get(JAVA_LONG, offset + LiveStackLayouts.frameToken)
            nativeCheck(semanticId(token) && token in tokens)
            LiveFrame(MethodToken(token), output.get(JAVA_LONG, offset + LiveStackLayouts.frameLocation))
        }
        val unusedStart = LiveStackLayouts.snapshotFrames + count * LiveStackLayouts.frameStride
        for (offset in unusedStart until LiveStackLayouts.snapshotBytes.toLong()) nativeCheck(output.get(JAVA_BYTE, offset) == 0.toByte())
        return frames
    }
}

@MazewallInternal
public data class VerifiedEnrollmentTuple(
    val generation: Long,
    val classTokens: List<Long>,
    val methodTokens: List<Long>,
)

private fun requestInstallation(command: LiveStackCommand): Long =
    when (command) {
        is LiveStackCommand.Reserve -> 0L
        is LiveStackCommand.Seal -> command.owner.installation.value
        is LiveStackCommand.Register -> command.owner.installation.value
        is LiveStackCommand.Begin -> command.worker.owner.installation.value
        is LiveStackCommand.End -> command.task.worker.owner.installation.value
        is LiveStackCommand.Invalidate -> command.owner.installation.value
        is LiveStackCommand.RetireWorker -> command.worker.owner.installation.value
        is LiveStackCommand.RetireInstallation -> command.owner.installation.value
        is LiveStackCommand.Copy -> command.task.worker.owner.installation.value
    }

private fun requestWorker(command: LiveStackCommand): Long =
    when (command) {
        is LiveStackCommand.Reserve,
        is LiveStackCommand.Seal,
        is LiveStackCommand.Register,
        is LiveStackCommand.Invalidate,
        is LiveStackCommand.RetireInstallation,
        -> 0L
        is LiveStackCommand.Begin -> command.worker.worker.value
        is LiveStackCommand.RetireWorker -> command.worker.worker.value
        is LiveStackCommand.End -> command.task.worker.worker.value
        is LiveStackCommand.Copy -> command.task.worker.worker.value
    }

private fun requestTask(command: LiveStackCommand): Long =
    when (command) {
        is LiveStackCommand.End -> command.task.task.value
        is LiveStackCommand.Copy -> command.task.task.value
        is LiveStackCommand.Reserve,
        is LiveStackCommand.Seal,
        is LiveStackCommand.Register,
        is LiveStackCommand.Begin,
        is LiveStackCommand.Invalidate,
        is LiveStackCommand.RetireWorker,
        is LiveStackCommand.RetireInstallation,
        -> 0L
    }

private fun expectedGeneration(command: LiveStackCommand): Long =
    when (command) {
        is LiveStackCommand.Reserve,
        is LiveStackCommand.Invalidate,
        is LiveStackCommand.RetireInstallation,
        -> 0L
        is LiveStackCommand.Seal -> command.generation.value
        is LiveStackCommand.Register -> command.generation.value
        is LiveStackCommand.Begin -> command.worker.enrollment.generation.value
        is LiveStackCommand.RetireWorker -> command.worker.enrollment.generation.value
        is LiveStackCommand.End -> command.task.worker.enrollment.generation.value
        is LiveStackCommand.Copy -> command.task.worker.enrollment.generation.value
    }

private fun expectedTid(command: LiveStackCommand): Int =
    when (command) {
        is LiveStackCommand.Reserve,
        is LiveStackCommand.Seal,
        is LiveStackCommand.Invalidate,
        is LiveStackCommand.RetireInstallation,
        -> 0
        is LiveStackCommand.Register -> command.tid.value
        is LiveStackCommand.Begin -> command.worker.tid.value
        is LiveStackCommand.RetireWorker -> command.worker.tid.value
        is LiveStackCommand.End -> command.task.worker.tid.value
        is LiveStackCommand.Copy -> command.task.worker.tid.value
    }

private fun expectedReceiptCapacity(command: LiveStackCommand.Lifecycle): Int =
    when (command) {
        is LiveStackCommand.Reserve -> command.capacity.value
        is LiveStackCommand.Seal -> command.owner.capacity.value
        is LiveStackCommand.Register -> command.owner.capacity.value
        is LiveStackCommand.RetireWorker -> command.worker.owner.capacity.value
        is LiveStackCommand.Begin,
        is LiveStackCommand.End,
        is LiveStackCommand.Invalidate,
        is LiveStackCommand.RetireInstallation,
        -> 0
    }
