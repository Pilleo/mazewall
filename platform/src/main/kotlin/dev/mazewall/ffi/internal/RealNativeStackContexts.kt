// SUPPRESSION-RATIONALE: [host-boundary] Actual Executable objects are required by JNI enrollment, not reflective implementation access.
@file:Suppress("ForbiddenImport")

package dev.mazewall.ffi.internal

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.platform.engine.ClassToken
import dev.mazewall.platform.engine.CodeGeneration
import dev.mazewall.platform.engine.EnrolledClass
import dev.mazewall.platform.engine.EnrolledMethod
import dev.mazewall.platform.engine.Enrollment
import dev.mazewall.platform.engine.InstallationId
import dev.mazewall.platform.engine.InstallationOwner
import dev.mazewall.platform.engine.InstallationState
import dev.mazewall.platform.engine.InvocationId
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.LiveArgumentMatch
import dev.mazewall.platform.engine.LiveBinding
import dev.mazewall.platform.engine.LiveCompletion
import dev.mazewall.platform.engine.LiveFailure
import dev.mazewall.platform.engine.LiveFailureReason
import dev.mazewall.platform.engine.LiveFailureStatus
import dev.mazewall.platform.engine.LiveIncompleteReason
import dev.mazewall.platform.engine.LiveMatchArguments
import dev.mazewall.platform.engine.LiveRead
import dev.mazewall.platform.engine.LiveSetup
import dev.mazewall.platform.engine.LiveSnapshot
import dev.mazewall.platform.engine.LiveStaleReason
import dev.mazewall.platform.engine.MethodToken
import dev.mazewall.platform.engine.NativeStackArgumentMatcher
import dev.mazewall.platform.engine.NativeStackContexts
import dev.mazewall.platform.engine.ProcessIdentity
import dev.mazewall.platform.engine.RuntimeSnapshot
import dev.mazewall.platform.engine.TaskBeginReceipt
import dev.mazewall.platform.engine.TaskId
import dev.mazewall.platform.engine.TaskLease
import dev.mazewall.platform.engine.WorkerCapacity
import dev.mazewall.platform.engine.WorkerId
import dev.mazewall.platform.engine.WorkerOwner
import dev.mazewall.platform.engine.WorkerRegistrationReceipt
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.Tid
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout.ADDRESS
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodType
import java.lang.ref.Reference
import java.lang.reflect.Executable
import java.lang.reflect.Method
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference

@MazewallInternal
public class RealNativeStackContexts private constructor(
    private val binding: Binding,
    private val runtime: RuntimeSnapshot,
    private val process: ProcessIdentity,
    private val bridge: LiveStackBridge,
    private val bindingMask: Int,
    private val afterValidated: (Int) -> Unit,
) : NativeStackContexts,
    NativeStackArgumentMatcher {
    private constructor(binding: Binding, runtime: RuntimeSnapshot, process: ProcessIdentity, bridge: LiveStackBridge, bindingMask: Int) :
        this(binding, runtime, process, bridge, bindingMask, noAfterValidated)

    public sealed interface BootstrapResult {
        public sealed interface Checked : BootstrapResult

        public data class Refused(
            val failure: LiveFailure,
        ) : BootstrapResult
    }

    internal class Corruption(
        val failure: LiveFailure,
        val owner: InstallationOwner?,
    ) {
        val invalidation: AtomicReference<LiveCompletion?> = AtomicReference<LiveCompletion?>()
    }

    private class ReceiptKey

    private val corruption = AtomicReference<Corruption?>()
    private val receiptKey = ReceiptKey()

    private fun matchesReceiptKey(candidate: ReceiptKey): Boolean = candidate === receiptKey

    internal val bindingForTest: Binding get() = binding
    internal val corruptionForTest: Corruption? get() = corruption.get()

    internal fun forgeUnboundReceiptForTest(owner: InstallationOwner): WorkerRegistrationReceipt = AttachedReceipt(this, ReceiptKey(), binding, runtime, bridge, owner, null, afterValidated)

    internal class Binding(
        val arena: Arena,
        val lookup: SymbolLookup,
        val transport: LiveNativeTransport,
    )

    private class AttachedReceipt(
        private val adapter: RealNativeStackContexts,
        private val key: ReceiptKey,
        private val retained: Binding,
        private val runtime: RuntimeSnapshot,
        private val bridge: LiveStackBridge,
        private val owner: InstallationOwner,
        private val worker: WorkerOwner?,
        private val afterValidated: (Int) -> Unit,
    ) : WorkerRegistrationReceipt,
        TaskBeginReceipt {
        private sealed interface ReceiptState {
            data object New : ReceiptState

            data object Preparing : ReceiptState

            data object Attempting : ReceiptState

            data object Unverified : ReceiptState

            data class Validated(
                val tid: Tid,
                val id: Long,
            ) : ReceiptState

            data object Terminal : ReceiptState

            data class AttachedWorker(
                val result: LiveSetup.Ready<WorkerOwner>,
            ) : ReceiptState

            data class AttachedTask(
                val result: LiveSetup.Ready<TaskLease>,
            ) : ReceiptState
        }

        private val thread = Thread.currentThread()
        private val process = owner.process
        private val enrollment = (owner.state as InstallationState.Sealed).enrollment

        @Volatile
        private var state: ReceiptState = ReceiptState.New

        private fun validAdapter(): Boolean =
            adapter.matchesReceiptKey(key) &&
                owner.capability === adapter &&
                owner.process == process &&
                (owner.state as? InstallationState.Sealed)?.enrollment === enrollment &&
                (worker == null || (worker.owner === owner && worker.enrollment === enrollment))

        fun matches(
            expectedAdapter: RealNativeStackContexts,
            expectedOwner: InstallationOwner,
            expectedWorker: WorkerOwner?,
        ): Boolean = adapter === expectedAdapter && owner === expectedOwner && worker === expectedWorker && validAdapter()

        fun matchesAdapter(expectedAdapter: RealNativeStackContexts): Boolean = adapter === expectedAdapter && validAdapter()

        fun register(): LiveSetup<WorkerOwner> {
            require(worker == null && validAdapter() && Thread.currentThread() === thread && !thread.isVirtual && state === ReceiptState.New)
            return perform(::recoverWorker) { currentTid -> LiveStackCommand.Register(owner, enrollment.generation, currentTid) }
        }

        fun begin(): LiveSetup<TaskLease> {
            val originalWorker = requireNotNull(worker)
            require(validAdapter() && Thread.currentThread() === thread && !thread.isVirtual && state === ReceiptState.New)
            require(runtime.process.gettid() == originalWorker.tid) { "Task worker TID differs from current thread" }
            return perform(::recoverTask) { LiveStackCommand.Begin(originalWorker) }
        }

        private fun <T> perform(
            finish: () -> LiveSetup<T>,
            buildCommand: (Tid) -> LiveStackCommand.Lifecycle,
        ): LiveSetup<T> {
            val result = adapter.setup(owner) {
                val currentTid = resolveReceiptTid()
                val command = buildCommand(currentTid)
                executeReceiptOperation(command, currentTid)
                afterValidated(command.operation.wire)
                finish()
            }
            Reference.reachabilityFence(retained)
            return when (result) {
                is LiveSetup.Ready -> result.value
                is LiveSetup.Refused -> result
            }
        }

        private fun resolveReceiptTid(): Tid =
            if (worker == null) {
                state = ReceiptState.Preparing
                bridge.prepareWorker()
                runtime.process.gettid().also { preparedTid -> require(preparedTid.value > 0) }
            } else {
                worker.tid
            }

        private fun executeReceiptOperation(
            command: LiveStackCommand.Lifecycle,
            currentTid: Tid,
        ) {
            val operation = command.operation
            NativeArena.ofConfined().use { nativeArena ->
                val arena = nativeArena.unwrap
                val request = LiveStackProtocolCodec.request(process, arena, command)
                val input = request.toArray(JAVA_INT)
                val output = arena.allocate(LiveStackLayouts.receipt)
                state = ReceiptState.Attempting
                val raw = retained.transport.lifecycle(request, LiveStackLayouts.requestBytes, output, LiveStackLayouts.receiptBytes)
                val rawId = output.get(JAVA_LONG, if (operation == LiveStackOperation.Register) LiveStackLayouts.receiptWorker else LiveStackLayouts.receiptTask)
                state = ReceiptState.Unverified
                LiveStackProtocolCodec.nativeCheck(input.contentEquals(request.toArray(JAVA_INT)))
                val reason = header(output, LiveStackLayouts.receiptBytes, raw)
                LiveStackProtocolCodec.nativeCheck(LiveStackProtocolCodec.legalOperationPair(operation, raw, reason))
                if (raw != STATUS_OK) {
                    LiveStackProtocolCodec.zeroPayload(output)
                    state = ReceiptState.Terminal
                    throw NativeRefusal(LiveStackProtocolCodec.failure(raw, reason))
                }
                LiveStackProtocolCodec.validateReceipt(output, process, command)
                state = ReceiptState.Validated(currentTid, rawId)
            }
        }

        @Synchronized
        fun recoverWorker(): LiveSetup<WorkerOwner> {
            require(worker == null && validAdapter() && (Thread.currentThread() === thread || (thread.state == Thread.State.TERMINATED && !thread.isAlive)))
            return when (val current = state) {
                is ReceiptState.AttachedWorker -> current.result
                is ReceiptState.Validated -> {
                    val ready = LiveSetup.Ready(WorkerOwner(owner, WorkerId(current.id), current.tid))
                    state = ReceiptState.AttachedWorker(ready)
                    ready
                }
                ReceiptState.New, ReceiptState.Preparing, ReceiptState.Attempting, ReceiptState.Unverified, ReceiptState.Terminal, is ReceiptState.AttachedTask ->
                    invalidReceiptState(current)
            }
        }

        fun recoverTask(): LiveSetup<TaskLease> {
            val originalWorker = requireNotNull(worker)
            require(validAdapter() && Thread.currentThread() === thread)
            return when (val current = state) {
                is ReceiptState.AttachedTask -> current.result
                is ReceiptState.Validated -> {
                    val ready = LiveSetup.Ready(TaskLease(originalWorker, TaskId(current.id)))
                    state = ReceiptState.AttachedTask(ready)
                    ready
                }
                ReceiptState.New, ReceiptState.Preparing, ReceiptState.Attempting, ReceiptState.Unverified, ReceiptState.Terminal, is ReceiptState.AttachedWorker ->
                    invalidReceiptState(current)
            }
        }

        private fun invalidReceiptState(current: ReceiptState): Nothing {
            require(false) { "Receipt is not recoverable in state $current" }
            error("unreachable")
        }
    }

    override fun prepareWorkerReceipt(owner: InstallationOwner): WorkerRegistrationReceipt {
        require(owns(owner) && owner.state is InstallationState.Sealed && !Thread.currentThread().isVirtual)
        return AttachedReceipt(this, receiptKey, binding, runtime, bridge, owner, null, afterValidated)
    }

    override fun registerCurrent(
        owner: InstallationOwner,
        receipt: WorkerRegistrationReceipt,
    ): LiveSetup<WorkerOwner> {
        require(receipt is AttachedReceipt && receipt.matches(this, owner, null))
        return receipt.register()
    }

    override fun recoverWorker(receipt: WorkerRegistrationReceipt): LiveSetup<WorkerOwner> {
        require(receipt is AttachedReceipt && receipt.matchesAdapter(this))
        return receipt.recoverWorker()
    }

    override fun prepareTaskReceipt(worker: WorkerOwner): TaskBeginReceipt {
        require(owns(worker.owner) && !Thread.currentThread().isVirtual && runtime.process.gettid() == worker.tid)
        return AttachedReceipt(this, receiptKey, binding, runtime, bridge, worker.owner, worker, afterValidated)
    }

    override fun beginCurrent(
        worker: WorkerOwner,
        receipt: TaskBeginReceipt,
    ): LiveSetup<TaskLease> {
        require(receipt is AttachedReceipt && receipt.matches(this, worker.owner, worker))
        return receipt.begin()
    }

    override fun recoverTask(receipt: TaskBeginReceipt): LiveSetup<TaskLease> {
        require(receipt is AttachedReceipt && receipt.matchesAdapter(this))
        return receipt.recoverTask()
    }

    override fun reserve(capacity: WorkerCapacity): LiveSetup<InstallationOwner> =
        setup(null) {
            val receipt = lifecycle(LiveStackCommand.Reserve(capacity))
            InstallationOwner(this, process, InstallationId(receipt.installation), capacity)
        }

    override fun enroll(
        owner: InstallationOwner,
        owners: List<Class<*>>,
        methods: List<Executable>,
    ): LiveSetup<Enrollment> =
        setup(owner) {
            require(owner.state === InstallationState.Staging) { "Enrollment needs its staging owner" }
            val classes = owners.toTypedArray()
            val executables = methods.toTypedArray()
            require(classes.size in 1..LIVE_MAX_CLASSES && executables.size in 1..LIVE_MAX_METHODS)
            require(classes.distinct().size == classes.size && executables.distinct().size == executables.size)
            require(executables.all { method -> classes.any { target -> target === method.declaringClass } })
            val tuple = bridge.enroll(owner.installation.value, classes.copyOf(), executables.copyOf()).copyOf()
            val verified = LiveStackProtocolCodec.validateEnrollmentTuple(tuple, owner.installation.value, classes.size, executables.size)
            Enrollment(
                owner,
                CodeGeneration(verified.generation),
                classes.mapIndexed { index, type -> EnrolledClass(ClassToken(verified.classTokens[index]), type) },
                executables.mapIndexed { index, method ->
                    val returnType = if (method is Method) method.returnType else Void.TYPE
                    EnrolledMethod(
                        MethodToken(verified.methodTokens[index]),
                        method,
                        if (method is Method) method.name else "<init>",
                        MethodType.methodType(returnType, method.parameterTypes.toList()).descriptorString(),
                        method.modifiers,
                    )
                },
            )
        }

    override fun seal(
        owner: InstallationOwner,
        enrollment: Enrollment,
    ): LiveSetup<InstallationOwner> =
        setup(owner) {
            require(enrollment.owner === owner && owner.state === InstallationState.Staging)
            bridge.checkSeal(owner.installation.value, enrollment.generation.value)
            lifecycle(LiveStackCommand.Seal(owner, enrollment.generation))
            owner.sealed(enrollment)
        }

    override fun registerCurrent(owner: InstallationOwner): LiveSetup<WorkerOwner> =
        setup(owner) {
            val state = owner.state
            require(state is InstallationState.Sealed)
            require(!Thread.currentThread().isVirtual) { "Live worker must be a platform thread" }
            bridge.prepareWorker()
            val tid = runtime.process.gettid()
            require(tid.value > 0)
            val receipt = lifecycle(LiveStackCommand.Register(owner, state.enrollment.generation, tid))
            WorkerOwner(owner, WorkerId(receipt.worker), tid)
        }

    override fun beginCurrent(worker: WorkerOwner): LiveSetup<TaskLease> =
        setup(worker.owner) {
            val receipt = lifecycle(LiveStackCommand.Begin(worker))
            TaskLease(worker, TaskId(receipt.task))
        }

    override fun endCurrent(task: TaskLease): LiveCompletion =
        completion(task.worker.owner) {
            lifecycle(LiveStackCommand.End(task))
        }

    override fun invalidate(owner: InstallationOwner): LiveCompletion = completion(owner) { lifecycle(LiveStackCommand.Invalidate(owner)) }

    override fun retireWorker(worker: WorkerOwner): LiveCompletion =
        completion(worker.owner) {
            lifecycle(LiveStackCommand.RetireWorker(worker))
        }

    override fun retireInstallation(owner: InstallationOwner): LiveCompletion = completion(owner) { lifecycle(LiveStackCommand.RetireInstallation(owner)) }

    override fun copy(
        task: TaskLease,
        expectedInvocation: InvocationId?,
    ): LiveRead {
        if (!owns(task.worker.owner)) return LiveRead.Stale(LiveStaleReason.IdentityMismatch)
        if (corruption.get() != null) return LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult)
        val retained = binding
        return try {
            NativeArena.ofConfined().use { nativeArena ->
                val arena = nativeArena.unwrap
                val request = LiveStackProtocolCodec.request(process, arena, LiveStackCommand.Copy(task, expectedInvocation))
                val input = request.toArray(JAVA_INT)
                val output = arena.allocate(LiveStackLayouts.snapshot)
                val raw = retained.transport.copy(request, LiveStackLayouts.requestBytes, output, LiveStackLayouts.snapshotBytes)
                LiveStackProtocolCodec.nativeCheck(input.contentEquals(request.toArray(JAVA_INT)))
                val reason = header(output, LiveStackLayouts.snapshotBytes, raw)
                LiveStackProtocolCodec.nativeCheck(LiveStackProtocolCodec.legalOperationPair(LiveStackOperation.Copy, raw, reason))
                if (raw != STATUS_OK) {
                    LiveStackProtocolCodec.zeroPayload(output)
                    LiveStackProtocolCodec.readFailure(raw, reason)
                } else {
                    LiveRead.Available(LiveStackProtocolCodec.decodeSnapshot(output, process, bindingMask, task, expectedInvocation))
                }
            }
        } catch (malformed: MalformedResult) {
            poison(task.worker.owner, malformed)
            LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult)
        } finally {
            Reference.reachabilityFence(retained)
        }
    }

    override fun matchArguments(
        task: TaskLease,
        snapshot: LiveSnapshot,
        arguments: LiveMatchArguments,
    ): LiveArgumentMatch {
        val requiredBit =
            when (arguments.binding) {
                LiveBinding.Open0 -> 1 shl (OPEN0_BINDING - 1)
                LiveBinding.Openat0 -> 1 shl (OPENAT0_BINDING - 1)
                LiveBinding.FisOpen0 -> 1 shl (FIS_OPEN0_BINDING - 1)
                LiveBinding.FosOpen0 -> 1 shl (FOS_OPEN0_BINDING - 1)
                LiveBinding.RafOpen0 -> 1 shl (RAF_OPEN0_BINDING - 1)
            }
        val poisoned = corruption.get()
        return when {
            snapshot.task !== task || snapshot.binding != arguments.binding || !owns(task.worker.owner) -> LiveArgumentMatch.Unavailable
            (bindingMask and requiredBit) == 0 -> LiveArgumentMatch.Unsupported
            poisoned != null -> LiveArgumentMatch.Corrupt(poisoned.failure)
            !binding.transport.hasMatchArguments -> LiveArgumentMatch.Unsupported
            else -> invokeMatchArguments(task, snapshot, arguments)
        }
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Invokes user/JNI matcher callback; preserve exceptions as explicit failure outcomes.
    @Suppress("TooGenericExceptionCaught")
    private fun invokeMatchArguments(
        task: TaskLease,
        snapshot: LiveSnapshot,
        arguments: LiveMatchArguments,
    ): LiveArgumentMatch {
        val retained = binding
        var interrupted = Thread.currentThread().isInterrupted
        return try {
            NativeArena.ofConfined().use { nativeArena ->
                val arena = nativeArena.unwrap
                val request = LiveStackProtocolCodec.matchRequest(process, arena, task, snapshot, arguments)
                val input = request.toArray(JAVA_INT)
                val output = arena.allocate(LiveStackLayouts.matchResult)
                val raw = retained.transport.matchArguments(request, LiveStackLayouts.matchRequestBytes, output, LiveStackLayouts.matchResultBytes)
                LiveStackProtocolCodec.nativeCheck(input.contentEquals(request.toArray(JAVA_INT)))
                LiveStackProtocolCodec.decodeMatchStatus(output, raw)
            }
        } catch (failure: InterruptedException) {
            interrupted = true
            LiveArgumentMatch.Corrupt(poison(task.worker.owner, failure).failure)
        } catch (failure: Exception) {
            LiveArgumentMatch.Corrupt(poison(task.worker.owner, failure).failure)
        } finally {
            Reference.reachabilityFence(retained)
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    private fun owns(owner: InstallationOwner): Boolean = owner.capability === this && owner.process == process

    // SUPPRESSION-RATIONALE: [host-boundary] JNI may throw any application exception; preserve it as the explicit setup cause, never catch Error.
    @Suppress("TooGenericExceptionCaught")
    private fun <T> setup(
        owner: InstallationOwner?,
        action: () -> T,
    ): LiveSetup<T> {
        if (owner != null && !owns(owner)) return LiveSetup.Refused(identityFailure)
        corruption.get()?.let { existing -> return LiveSetup.Refused(existing.failure) }
        return try {
            LiveSetup.Ready(action())
        } catch (failure: NativeRefusal) {
            LiveSetup.Refused(failure.failure)
        } catch (malformed: MalformedResult) {
            LiveSetup.Refused(poison(owner, malformed).failure)
        } catch (invalid: IllegalArgumentException) {
            LiveSetup.Refused(LiveFailure(LiveFailureStatus.InvalidArgument, LiveFailureReason.Malformed, invalid))
        } catch (failure: Exception) {
            LiveSetup.Refused(LiveFailure(LiveFailureStatus.InternalFailure, LiveFailureReason.NativeFailure, failure))
        }
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Native completion hook must capture Throwable outcomes without swallowing Error.
    @Suppress("TooGenericExceptionCaught")
    private fun completion(
        owner: InstallationOwner,
        action: () -> Unit,
    ): LiveCompletion {
        if (!owns(owner)) return LiveCompletion.Refused(identityFailure)
        return try {
            action()
            LiveCompletion.Complete
        } catch (refused: NativeRefusal) {
            val failure = refused.failure
            if (failure.status == LiveFailureStatus.Busy) {
                LiveCompletion.Pending(LiveStackProtocolCodec.pendingReasonForBusyFailure(failure.reason))
            } else {
                LiveCompletion.Refused(failure)
            }
        } catch (malformed: MalformedResult) {
            LiveCompletion.Refused(poison(owner, malformed).failure)
        } catch (failure: Exception) {
            LiveCompletion.Refused(LiveFailure(LiveFailureStatus.InternalFailure, LiveFailureReason.NativeFailure, failure))
        }
    }

    @IgnorableReturnValue
    private fun poison(
        owner: InstallationOwner?,
        cause: Throwable,
    ): Corruption {
        val failed = Corruption(LiveFailure(LiveFailureStatus.InternalFailure, LiveFailureReason.Malformed, cause), owner)
        if (corruption.compareAndSet(null, failed) && owner != null) {
            // Retain the real cleanup owner and outcome; corrupt payload never mints authority.
            failed.invalidation.set(completion(owner) { lifecycle(LiveStackCommand.Invalidate(owner)) })
        }
        // The first latch owns invalidation; each caller must retain its own failure cause.
        return failed
    }

    @IgnorableReturnValue
    private fun lifecycle(command: LiveStackCommand.Lifecycle): LiveReceipt {
        val retained = binding
        val operation = command.operation
        return try {
            NativeArena.ofConfined().use { nativeArena ->
                val arena = nativeArena.unwrap
                val request = LiveStackProtocolCodec.request(process, arena, command)
                val input = request.toArray(JAVA_INT)
                val output = arena.allocate(LiveStackLayouts.receipt)
                val raw = retained.transport.lifecycle(request, LiveStackLayouts.requestBytes, output, LiveStackLayouts.receiptBytes)
                LiveStackProtocolCodec.nativeCheck(input.contentEquals(request.toArray(JAVA_INT)))
                val reason = header(output, LiveStackLayouts.receiptBytes, raw)
                LiveStackProtocolCodec.nativeCheck(LiveStackProtocolCodec.legalOperationPair(operation, raw, reason))
                if (raw != STATUS_OK) {
                    LiveStackProtocolCodec.zeroPayload(output)
                    throw NativeRefusal(LiveStackProtocolCodec.failure(raw, reason))
                }
                LiveStackProtocolCodec.decodeReceipt(output, process, command)
            }
        } finally {
            Reference.reachabilityFence(retained)
        }
    }

    public companion object {
        init {
            Class.forName(LiveStackProtocolCodec::class.java.name)
        }

        private val noAfterValidated: (Int) -> Unit = {}
        private val identityFailure = LiveFailure(LiveFailureStatus.Stale, LiveFailureReason.IdentityMismatch)

        internal fun bootstrap(
            agentArtifact: Path,
            identity: LiveStackBootstrap.LiveDeploymentIdentity,
        ): NativeStackContexts = bootstrap(agentArtifact, identity, LinuxNative.snapshot())

        internal fun contextsFor(
            checked: BootstrapResult.Checked,
            identity: LiveStackBootstrap.LiveDeploymentIdentity,
            runtime: RuntimeSnapshot,
        ): NativeStackContexts = (checked as CheckedImpl).contextsFor(identity, runtime)

        internal fun revalidate(
            checked: BootstrapResult.Checked,
            identity: LiveStackBootstrap.LiveDeploymentIdentity,
            runtime: RuntimeSnapshot,
        ): BootstrapResult = (checked as CheckedImpl).revalidate(identity, runtime)

        internal fun bootstrap(
            agentArtifact: Path,
            identity: LiveStackBootstrap.LiveDeploymentIdentity,
            runtime: RuntimeSnapshot,
        ): NativeStackContexts =
            when (val result = bootstrapChecked(agentArtifact, identity, runtime)) {
                is BootstrapResult.Checked -> contextsFor(result, identity, runtime)
                is BootstrapResult.Refused -> RefusingContexts(result.failure)
            }

        private class CheckedImpl(
            agentArtifact: Path,
            private val identity: LiveStackBootstrap.LiveDeploymentIdentity,
            private val runtime: RuntimeSnapshot,
        ) : BootstrapResult.Checked {
            private val adapter = checkedAdapter(agentArtifact, identity, runtime)

            fun contextsFor(
                identity: LiveStackBootstrap.LiveDeploymentIdentity,
                runtime: RuntimeSnapshot,
            ): NativeStackContexts {
                require(identity === this.identity && runtime === this.runtime) { "Checked bootstrap association mismatch" }
                return adapter
            }

            fun revalidate(
                identity: LiveStackBootstrap.LiveDeploymentIdentity,
                runtime: RuntimeSnapshot,
            ): BootstrapResult {
                if (identity !== this.identity || runtime !== this.runtime) {
                    return BootstrapResult.Refused(LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.RuntimeMismatch))
                }
                return runBootstrap {
                    val current = deploymentProcess(LiveStackBootstrap.checkDeployment(this.identity))
                    if (current == adapter.process) {
                        this
                    } else {
                        BootstrapResult.Refused(LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.RuntimeMismatch))
                    }
                }
            }
        }

        internal fun bootstrapChecked(
            agentArtifact: Path,
            identity: LiveStackBootstrap.LiveDeploymentIdentity,
            runtime: RuntimeSnapshot,
        ): BootstrapResult = runBootstrap { CheckedImpl(agentArtifact, identity, runtime) }

        // SUPPRESSION-RATIONALE: [host-boundary] Bootstrap boundary translates native/JNI setup failures into typed BootstrapResult.
        @Suppress("TooGenericExceptionCaught")
        private fun runBootstrap(action: () -> BootstrapResult): BootstrapResult =
            try {
                action()
            } catch (missing: UnsatisfiedLinkError) {
                BootstrapResult.Refused(LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.MissingBinding, missing))
            } catch (refused: NativeRefusal) {
                BootstrapResult.Refused(refused.failure)
            } catch (malformed: MalformedResult) {
                BootstrapResult.Refused(LiveFailure(LiveFailureStatus.InternalFailure, LiveFailureReason.Malformed, malformed))
            } catch (failure: Exception) {
                BootstrapResult.Refused(LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.RuntimeMismatch, failure))
            }

        private fun checkedAdapter(
            agentArtifact: Path,
            identity: LiveStackBootstrap.LiveDeploymentIdentity,
            runtime: RuntimeSnapshot,
        ): RealNativeStackContexts {
            if (!runtime.isRealEngine) {
                throw NativeRefusal(LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.RuntimeMismatch))
            }
            // This JNI proof must precede even libraryLookup: lookup can dlopen a new object.
            val process = deploymentProcess(LiveStackBootstrap.checkDeployment(identity))
            val checkedAgent = identity.artifacts().single { artifact -> artifact.role() == "agent" }
            val checkedPath = Path.of(checkedAgent.canonicalPath())
            if (!agentArtifact.isAbsolute || agentArtifact != checkedPath || agentArtifact.toRealPath() != checkedPath) {
                throw NativeRefusal(LiveFailure(LiveFailureStatus.Unsupported, LiveFailureReason.RuntimeMismatch))
            }
            val arena = Arena.global()
            val lookup = SymbolLookup.libraryLookup(agentArtifact, arena)
            val linker = Linker.nativeLinker()
            val info = linker.downcallHandle(lookup.find("mazewall_live_info_v1").orElseThrow(), FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT))
            val descriptor = FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT)
            val lifecycle = linker.downcallHandle(lookup.find("mazewall_live_lifecycle_v1").orElseThrow(), descriptor)
            val copy = linker.downcallHandle(lookup.find("mazewall_live_copy_v1").orElseThrow(), descriptor)
            val matchArguments = resolveOptionalMatchHandle(lookup) { symbol, fnDescriptor -> linker.downcallHandle(symbol, fnDescriptor) }
            val transport = MethodHandleLiveNativeTransport(info, lifecycle, copy, matchArguments)
            val binding = Binding(arena, lookup, transport)
            val routeMask = routeBindingMask(identity.routeSubset())
            val mask = readCheckedInfoMask(binding, process, routeMask)
            return RealNativeStackContexts(binding, runtime, process, JniBridge, mask)
        }

        internal fun routeBindingMask(routeSubset: List<Int>): Int = resolveRouteBindingMask(routeSubset)

        private object JniBridge : LiveStackBridge {
            override fun enroll(
                installation: Long,
                owners: Array<Class<*>>,
                methods: Array<Executable>,
            ): LongArray = LiveStackBootstrap.enroll(installation, owners, methods)

            override fun checkSeal(
                installation: Long,
                generation: Long,
            ) = LiveStackBootstrap.checkSeal(installation, generation)

            override fun prepareWorker() = LiveStackBootstrap.prepareWorker()
        }

        private class RefusingContexts(
            private val failure: LiveFailure,
        ) : NativeStackContexts {
            override fun reserve(capacity: WorkerCapacity): LiveSetup<InstallationOwner> = LiveSetup.Refused(failure)

            override fun enroll(
                owner: InstallationOwner,
                owners: List<Class<*>>,
                methods: List<Executable>,
            ): LiveSetup<Enrollment> = LiveSetup.Refused(failure)

            override fun seal(
                owner: InstallationOwner,
                enrollment: Enrollment,
            ): LiveSetup<InstallationOwner> = LiveSetup.Refused(failure)

            override fun registerCurrent(owner: InstallationOwner): LiveSetup<WorkerOwner> = LiveSetup.Refused(failure)

            override fun beginCurrent(worker: WorkerOwner): LiveSetup<TaskLease> = LiveSetup.Refused(failure)

            override fun endCurrent(task: TaskLease): LiveCompletion = LiveCompletion.Refused(failure)

            override fun invalidate(owner: InstallationOwner): LiveCompletion = LiveCompletion.Refused(failure)

            override fun retireWorker(worker: WorkerOwner): LiveCompletion = LiveCompletion.Refused(failure)

            override fun retireInstallation(owner: InstallationOwner): LiveCompletion = LiveCompletion.Refused(failure)

            override fun copy(
                task: TaskLease,
                expectedInvocation: InvocationId?,
            ): LiveRead = LiveStackProtocolCodec.refusedReadForFailure(failure)
        }

        public fun resolveOptionalMatchHandle(
            lookup: SymbolLookup,
            bind: (MemorySegment, FunctionDescriptor) -> MethodHandle,
        ): MethodHandle? =
            lookup
                .find("mazewall_live_match_arguments_v1")
                .map { symbol -> bind(symbol, FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT)) }
                .orElse(null)

        private fun deploymentProcess(tuple: LongArray): ProcessIdentity = LiveStackProtocolCodec.deploymentProcess(tuple)

        private fun header(
            output: MemorySegment,
            bytes: Int,
            raw: Int,
        ): Int = LiveStackProtocolCodec.header(output, bytes, raw)

        internal fun forHostTransportTesting(
            transport: LiveNativeTransport,
            runtime: RuntimeSnapshot,
            process: ProcessIdentity,
            bridge: LiveStackBridge,
            bindingMask: Int = 3,
            afterValidated: (Int) -> Unit = noAfterValidated,
        ): RealNativeStackContexts =
            RealNativeStackContexts(
                Binding(Arena.global(), SymbolLookup { java.util.Optional.empty() }, transport),
                runtime,
                process,
                bridge,
                bindingMask,
                afterValidated,
            )

        internal fun readInfo(
            binding: Binding,
            process: ProcessIdentity,
            mask: Int,
        ) {
            check(readInfoInternal(binding, process) { reported -> reported == mask } == mask)
        }

        private fun readCheckedInfoMask(
            binding: Binding,
            process: ProcessIdentity,
            routeMask: Int,
        ): Int =
            readInfoInternal(binding, process) { reported ->
                reported == routeMask || (routeMask == (OPEN0_BINDING or OPENAT0_BINDING) && reported == ALL_BINDINGS)
            }

        private fun readInfoInternal(
            binding: Binding,
            process: ProcessIdentity,
            acceptMask: (Int) -> Boolean,
        ): Int =
            try {
                NativeArena.ofConfined().use { nativeArena ->
                    val output = nativeArena.unwrap.allocate(LiveStackLayouts.info)
                    val raw = binding.transport.info(output, LiveStackLayouts.infoBytes)
                    val reason = header(output, LiveStackLayouts.infoBytes, raw)
                    LiveStackProtocolCodec.nativeCheck(LiveStackProtocolCodec.legalInfoPair(raw, reason))
                    if (raw != STATUS_OK) {
                        LiveStackProtocolCodec.zeroPayload(output)
                        throw NativeRefusal(LiveStackProtocolCodec.failure(raw, reason))
                    }
                    val reported = output.get(JAVA_INT, LiveStackLayouts.infoBindings)
                    LiveStackProtocolCodec.nativeCheck(acceptMask(reported))
                    LiveStackProtocolCodec.validateInfoPayload(output, process, reported)
                    reported
                }
            } finally {
                Reference.reachabilityFence(binding)
            }
    }
}
