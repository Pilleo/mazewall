// SUPPRESSION-RATIONALE: [host-boundary] Actual Executable identity is the enrollment contract, not reflective access to implementation internals.
@file:Suppress("ForbiddenImport")

package dev.mazewall.platform.engine

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import java.lang.reflect.Executable

private const val SEMANTIC_ID_BITS = 60
private const val MAX_WORKERS = 256
private const val MAX_CLASSES = 512
private const val MAX_METHODS = 4096
private const val MAX_FRAMES = 128
private const val PATH_DIGEST_BYTES = 32
private const val ARGUMENT_KIND_PATH_DIGEST = 3

@MazewallInternal
public interface NativeStackContextProvider {
    public val stackContexts: NativeStackContexts
}

@MazewallInternal
public interface WorkerRegistrationReceipt

@MazewallInternal
public interface TaskBeginReceipt

private object UnsupportedWorkerReceipt : WorkerRegistrationReceipt

private object UnsupportedTaskReceipt : TaskBeginReceipt

private val unsupportedReceiptSetup = LiveSetup.Refused(
    LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.AdapterNotImplemented),
)

@MazewallInternal
public interface NativeStackContexts {
    public fun reserve(capacity: WorkerCapacity): LiveSetup<InstallationOwner>

    public fun enroll(
        owner: InstallationOwner,
        owners: List<Class<*>>,
        methods: List<Executable>,
    ): LiveSetup<Enrollment>

    public fun seal(
        owner: InstallationOwner,
        enrollment: Enrollment,
    ): LiveSetup<InstallationOwner>

    public fun registerCurrent(owner: InstallationOwner): LiveSetup<WorkerOwner>

    public fun prepareWorkerReceipt(owner: InstallationOwner): WorkerRegistrationReceipt = UnsupportedWorkerReceipt

    public fun registerCurrent(
        owner: InstallationOwner,
        receipt: WorkerRegistrationReceipt,
    ): LiveSetup<WorkerOwner> = unsupportedReceiptSetup

    public fun recoverWorker(receipt: WorkerRegistrationReceipt): LiveSetup<WorkerOwner> = unsupportedReceiptSetup

    public fun beginCurrent(worker: WorkerOwner): LiveSetup<TaskLease>

    public fun prepareTaskReceipt(worker: WorkerOwner): TaskBeginReceipt = UnsupportedTaskReceipt

    public fun beginCurrent(
        worker: WorkerOwner,
        receipt: TaskBeginReceipt,
    ): LiveSetup<TaskLease> = unsupportedReceiptSetup

    public fun recoverTask(receipt: TaskBeginReceipt): LiveSetup<TaskLease> = unsupportedReceiptSetup

    public fun endCurrent(task: TaskLease): LiveCompletion

    public fun invalidate(owner: InstallationOwner): LiveCompletion

    public fun retireWorker(worker: WorkerOwner): LiveCompletion

    public fun retireInstallation(owner: InstallationOwner): LiveCompletion

    public fun copy(
        task: TaskLease,
        expectedInvocation: InvocationId? = null,
    ): LiveRead
}

@MazewallInternal
public object UnsupportedNativeStackContexts : NativeStackContexts {
    private val failure = LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.AdapterNotImplemented)
    private val setup = LiveSetup.Refused(failure)
    private val completion = LiveCompletion.Refused(failure)

    override fun reserve(capacity: WorkerCapacity): LiveSetup<InstallationOwner> = setup

    override fun enroll(
        owner: InstallationOwner,
        owners: List<Class<*>>,
        methods: List<Executable>,
    ): LiveSetup<Enrollment> = setup

    override fun seal(
        owner: InstallationOwner,
        enrollment: Enrollment,
    ): LiveSetup<InstallationOwner> = setup

    override fun registerCurrent(owner: InstallationOwner): LiveSetup<WorkerOwner> = setup

    override fun beginCurrent(worker: WorkerOwner): LiveSetup<TaskLease> = setup

    override fun endCurrent(task: TaskLease): LiveCompletion = completion

    override fun invalidate(owner: InstallationOwner): LiveCompletion = completion

    override fun retireWorker(worker: WorkerOwner): LiveCompletion = completion

    override fun retireInstallation(owner: InstallationOwner): LiveCompletion = completion

    override fun copy(
        task: TaskLease,
        expectedInvocation: InvocationId?,
    ): LiveRead = LiveRead.Unsupported(LiveUnsupportedReason.AdapterNotImplemented)
}

@MazewallInternal
public sealed class LiveMatchArguments {
    public abstract val binding: LiveBinding

    public abstract fun <R> encode(target: (kind: Int, dirfdBits: Int, pathBits: Long, flagsBits: Int, modeBits: Int) -> R): R

    public abstract fun <R> encodeDigest(target: (kind: Int, dirfdBits: Int, pathBits: Long, flagsBits: Int, modeBits: Int, pathSha256: ByteArray?) -> R): R

    final override fun toString(): String = "${javaClass.simpleName}(redacted)"

    public class Open0(
        private val pathBits: Long,
        private val flagsBits: Int,
        private val modeBits: Int,
    ) : LiveMatchArguments() {
        override val binding: LiveBinding get() = LiveBinding.Open0

        override fun <R> encode(target: (kind: Int, dirfdBits: Int, pathBits: Long, flagsBits: Int, modeBits: Int) -> R): R = target(1, 0, pathBits, flagsBits, modeBits)

        override fun <R> encodeDigest(target: (kind: Int, dirfdBits: Int, pathBits: Long, flagsBits: Int, modeBits: Int, pathSha256: ByteArray?) -> R): R =
            target(1, 0, pathBits, flagsBits, modeBits, null)
    }

    public class Openat0(
        private val dirfdBits: Int,
        private val pathBits: Long,
        private val flagsBits: Int,
        private val modeBits: Int,
    ) : LiveMatchArguments() {
        override val binding: LiveBinding get() = LiveBinding.Openat0

        override fun <R> encode(target: (kind: Int, dirfdBits: Int, pathBits: Long, flagsBits: Int, modeBits: Int) -> R): R = target(2, dirfdBits, pathBits, flagsBits, modeBits)

        override fun <R> encodeDigest(target: (kind: Int, dirfdBits: Int, pathBits: Long, flagsBits: Int, modeBits: Int, pathSha256: ByteArray?) -> R): R =
            target(2, dirfdBits, pathBits, flagsBits, modeBits, null)
    }

    public class PathDigest(
        override val binding: LiveBinding,
        pathSha256: ByteArray,
        private val flagsBits: Int,
        private val modeBits: Int,
    ) : LiveMatchArguments() {
        private val digest: ByteArray = pathSha256.copyOf()

        init {
            require(
                when (binding) {
                    LiveBinding.FisOpen0, LiveBinding.FosOpen0, LiveBinding.RafOpen0 -> true
                    LiveBinding.Open0, LiveBinding.Openat0 -> false
                },
            ) { "PathDigest requires FisOpen0, FosOpen0, or RafOpen0 binding" }
            require(digest.size == PATH_DIGEST_BYTES) { "pathSha256 must be exactly $PATH_DIGEST_BYTES bytes" }
        }

        override fun <R> encode(target: (kind: Int, dirfdBits: Int, pathBits: Long, flagsBits: Int, modeBits: Int) -> R): R = target(ARGUMENT_KIND_PATH_DIGEST, 0, 0L, flagsBits, modeBits)

        override fun <R> encodeDigest(target: (kind: Int, dirfdBits: Int, pathBits: Long, flagsBits: Int, modeBits: Int, pathSha256: ByteArray?) -> R): R =
            target(ARGUMENT_KIND_PATH_DIGEST, 0, 0L, flagsBits, modeBits, digest.copyOf())
    }
}

@MazewallInternal
public sealed interface LiveArgumentMatch {
    public data object Match : LiveArgumentMatch

    public data object Unavailable : LiveArgumentMatch

    public data object Unsupported : LiveArgumentMatch

    public data class Corrupt(
        val failure: LiveFailure,
    ) : LiveArgumentMatch
}

@MazewallInternal
public interface NativeStackArgumentMatcher {
    public fun matchArguments(
        task: TaskLease,
        snapshot: LiveSnapshot,
        arguments: LiveMatchArguments,
    ): LiveArgumentMatch
}

@MazewallInternal
public fun matchLiveArguments(
    task: TaskLease,
    snapshot: LiveSnapshot,
    arguments: LiveMatchArguments,
): LiveArgumentMatch {
    if (snapshot.task !== task || snapshot.binding != arguments.binding) return LiveArgumentMatch.Unavailable
    val matcher = task.worker.owner.capability as? NativeStackArgumentMatcher ?: return LiveArgumentMatch.Unsupported
    return matcher.matchArguments(task, snapshot, arguments)
}

@MazewallInternal
public fun NativeEngine.stackContextsOrUnsupported(): NativeStackContexts = (this as? NativeStackContextProvider)?.stackContexts ?: UnsupportedNativeStackContexts

// Incarnation values are native uint64 bits, not members of the semantic ID allocator.
@JvmInline
@MazewallInternal
public value class ProcessCookie(
    public val value: ULong,
) {
    init {
        require(value != 0uL) { "Process cookie must be nonzero" }
    }
}

@JvmInline
@MazewallInternal
public value class ProcessStartTicks(
    public val value: ULong,
) {
    init {
        require(value != 0uL) { "Process start ticks must be nonzero" }
    }
}

private fun requireSemanticId(value: Long) {
    require(value in 1..((1L shl SEMANTIC_ID_BITS) - 1)) { "Semantic ID outside native allocator bounds: $value" }
}

@JvmInline
@MazewallInternal
public value class InstallationId(
    public val value: Long,
) {
    init {
        requireSemanticId(value)
    }
}

@JvmInline
@MazewallInternal
public value class WorkerId(
    public val value: Long,
) {
    init {
        requireSemanticId(value)
    }
}

@JvmInline
@MazewallInternal
public value class TaskId(
    public val value: Long,
) {
    init {
        requireSemanticId(value)
    }
}

@JvmInline
@MazewallInternal
public value class CodeGeneration(
    public val value: Long,
) {
    init {
        requireSemanticId(value)
    }
}

@JvmInline
@MazewallInternal
public value class MethodToken(
    public val value: Long,
) {
    init {
        requireSemanticId(value)
    }
}

@JvmInline
@MazewallInternal
public value class ClassToken(
    public val value: Long,
) {
    init {
        requireSemanticId(value)
    }
}

@JvmInline
@MazewallInternal
public value class InvocationId(
    public val value: Long,
) {
    init {
        requireSemanticId(value)
    }
}

@JvmInline
@MazewallInternal
public value class PublicationId(
    public val value: Long,
) {
    init {
        requireSemanticId(value)
    }
}

@JvmInline
@MazewallInternal
public value class WorkerCapacity(
    public val value: Int,
) {
    init {
        require(value in 1..MAX_WORKERS) { "Worker capacity outside 1..$MAX_WORKERS: $value" }
    }
}

@JvmInline
@MazewallInternal
public value class ClassCount(
    public val value: Int,
) {
    init {
        require(value in 1..MAX_CLASSES) { "Class count outside 1..$MAX_CLASSES: $value" }
    }
}

@JvmInline
@MazewallInternal
public value class MethodCount(
    public val value: Int,
) {
    init {
        require(value in 1..MAX_METHODS) { "Method count outside 1..$MAX_METHODS: $value" }
    }
}

@JvmInline
@MazewallInternal
public value class FrameCount(
    public val value: Int,
) {
    init {
        require(value in 1..MAX_FRAMES) { "Frame count outside 1..$MAX_FRAMES: $value" }
    }
}

@MazewallInternal
public data class ProcessIdentity(
    val pid: Pid,
    val cookie: ProcessCookie,
    val startTicks: ProcessStartTicks,
) {
    init {
        require(pid.value > 0) { "Live process PID must be positive" }
    }
}

@MazewallInternal
public sealed interface InstallationState {
    public data object Staging : InstallationState

    public class Sealed(
        public val enrollment: Enrollment,
    ) : InstallationState
}

/** Staging retains cleanup authority; sealing never mutates or replaces that owner. */
@MazewallInternal
public class InstallationOwner private constructor(
    public val capability: NativeStackContexts,
    public val process: ProcessIdentity,
    public val installation: InstallationId,
    public val capacity: WorkerCapacity,
    public val state: InstallationState,
) {
    public constructor(
        capability: NativeStackContexts,
        process: ProcessIdentity,
        installation: InstallationId,
        capacity: WorkerCapacity,
    ) : this(capability, process, installation, capacity, InstallationState.Staging)

    public fun sealed(enrollment: Enrollment): InstallationOwner {
        require(state === InstallationState.Staging && enrollment.owner === this) { "Enrollment belongs to another staging owner" }
        return InstallationOwner(capability, process, installation, capacity, InstallationState.Sealed(enrollment))
    }
}

@MazewallInternal
public data class EnrolledClass(
    val token: ClassToken,
    val identity: Class<*>,
)

/** Metadata is projection only; the actual Executable and declaring Class carry identity. */
@MazewallInternal
public data class EnrolledMethod(
    val token: MethodToken,
    val identity: Executable,
    val name: String,
    val descriptor: String,
    val modifiers: Int,
)

@MazewallInternal
public class Enrollment(
    public val owner: InstallationOwner,
    public val generation: CodeGeneration,
    classes: List<EnrolledClass>,
    methods: List<EnrolledMethod>,
) {
    public val classes: List<EnrolledClass> = java.util.List.copyOf(classes)
    public val methods: List<EnrolledMethod> = java.util.List.copyOf(methods)
    public val classCount: ClassCount = ClassCount(this.classes.size)
    public val methodCount: MethodCount = MethodCount(this.methods.size)

    init {
        require(owner.state === InstallationState.Staging) { "Enrollment requires a staging owner" }
        require(
            this.classes
            .map { it.token }
            .distinct()
            .size == this.classes.size,
        ) { "Duplicate class token" }
        require(
            this.classes
            .map { it.identity }
            .distinct()
            .size == this.classes.size,
        ) { "Duplicate Class identity" }
        require(
            this.methods
            .map { it.token }
            .distinct()
            .size == this.methods.size,
        ) { "Duplicate method token" }
        require(
            this.methods
            .map { it.identity }
            .distinct()
            .size == this.methods.size,
        ) { "Duplicate Executable identity" }
        require(this.methods.all { method -> this.classes.any { it.identity === method.identity.declaringClass } }) {
            "Method declaring Class is not enrolled"
        }
    }
}

@MazewallInternal
public class WorkerOwner(
    public val owner: InstallationOwner,
    public val worker: WorkerId,
    public val tid: Tid,
) {
    public val enrollment: Enrollment

    init {
        require(tid.value > 0) { "Live worker TID must be positive" }
        val state = owner.state
        require(state is InstallationState.Sealed) { "Worker requires a sealed installation" }
        enrollment = state.enrollment
    }
}

@MazewallInternal
public class TaskLease(
    public val worker: WorkerOwner,
    public val task: TaskId,
)

@MazewallInternal
public data class LiveFrame(
    val method: MethodToken,
    val location: Long,
)

@MazewallInternal
public enum class LiveBinding { Open0, Openat0, FisOpen0, FosOpen0, RafOpen0 }

/** Available is a complete owned copy, never a permission or containment decision. */
@MazewallInternal
public class LiveSnapshot(
    public val task: TaskLease,
    public val invocation: InvocationId,
    public val publication: PublicationId,
    public val binding: LiveBinding,
    frames: List<LiveFrame>,
) {
    public val frames: List<LiveFrame> = java.util.List.copyOf(frames)
    public val frameCount: FrameCount = FrameCount(this.frames.size)

    // v1 suppresses nesting rather than exposing a parent as restored authority.
    public val parentInvocation: InvocationId? get() = null

    init {
        val tokens = task.worker.enrollment.methods
            .map { it.token }
            .toSet()
        require(this.frames.all { it.method in tokens }) { "Snapshot contains an unenrolled method token" }
    }
}

@MazewallInternal
public enum class LiveAbsentReason { NoTask, NoActiveInvocation }

@MazewallInternal
public enum class LiveIncompleteReason {
    CaptureFailed,
    Overflow,
    UnknownMethod,
    NestedOrCallback,
    MalformedNativeResult,
    InvalidArgument,
    IdExhausted,
    NativeFailure,
}

@MazewallInternal
public enum class LiveStaleReason { IdentityMismatch, GenerationInvalid, Shutdown, InstallationRevoked }

@MazewallInternal
public enum class LiveUnsupportedReason { MissingBinding, RuntimeMismatch, AbiMismatch, RetransformUnavailable, AdapterNotImplemented }

@MazewallInternal
public sealed interface LiveRead {
    public data class Available(
        val snapshot: LiveSnapshot,
    ) : LiveRead

    public data class Absent(
        val reason: LiveAbsentReason,
    ) : LiveRead

    public data class Incomplete(
        val reason: LiveIncompleteReason,
    ) : LiveRead

    public data object Busy : LiveRead

    public data class Stale(
        val reason: LiveStaleReason,
    ) : LiveRead

    public data class Unsupported(
        val reason: LiveUnsupportedReason,
    ) : LiveRead
}

@MazewallInternal
public enum class LiveFailureStatus { Busy, Stale, Unsupported, InvalidArgument, Exhausted, InternalFailure }

@MazewallInternal
public enum class LiveFailureReason {
    SlotContended,
    IdentityMismatch,
    GenerationInvalid,
    Shutdown,
    MissingBinding,
    RuntimeMismatch,
    AbiMismatch,
    Capacity,
    IdExhausted,
    Malformed,
    RegistrationMissing,
    NativeFailure,
    RetransformUnavailable,
    InstallationRevoked,
    NotPhysicallyRetired,
    CleanupPending,
    AdapterNotImplemented,
}

@MazewallInternal
public data class LiveFailure(
    val status: LiveFailureStatus,
    val reason: LiveFailureReason,
    val cause: Throwable? = null,
)

@MazewallInternal
public sealed interface LiveSetup<out T> {
    public data class Ready<T>(
        val value: T,
    ) : LiveSetup<T>

    public data class Refused(
        val failure: LiveFailure,
    ) : LiveSetup<Nothing>
}

@MazewallInternal
public enum class LivePendingReason { SlotContended, NotPhysicallyRetired, CleanupPending }

@MazewallInternal
public sealed interface LiveCompletion {
    public data object Complete : LiveCompletion

    public data class Pending(
        val reason: LivePendingReason,
    ) : LiveCompletion

    public data class Refused(
        val failure: LiveFailure,
    ) : LiveCompletion
}
