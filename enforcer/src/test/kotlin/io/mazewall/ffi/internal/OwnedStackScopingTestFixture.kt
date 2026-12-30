@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.ffi.internal

import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.ffi.enforcer.internal.CaptureInputs
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.LiveEnrollmentSpec
import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import io.mazewall.ffi.enforcer.internal.TrustedHelperAdmission
import io.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import io.mazewall.ffi.enforcer.internal.prepareOwnedStackScoping
import io.mazewall.ffi.internal.LiveDeploymentHandle
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveCompletion
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.TaskId
import io.mazewall.platform.engine.TaskLease
import io.mazewall.platform.engine.WorkerId
import io.mazewall.platform.engine.WorkerOwner
import java.lang.reflect.Executable
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal fun unixBoundaryMethod(openat: Boolean): Method {
    val dispatcher = Class.forName("sun.nio.fs.UnixNativeDispatcher")
    return if (openat) {
        dispatcher.getDeclaredMethod("openat0", Int::class.javaPrimitiveType, Long::class.javaPrimitiveType, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
    } else {
        dispatcher.getDeclaredMethod("open0", Long::class.javaPrimitiveType, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
    }
}

internal fun invokeCaptureAdmittedForTest(
    runtime: ManagedRuntime,
    preparation: io.mazewall.enforcer.internal.execution.ScopingPreparation,
    inputs: CaptureInputs,
    contexts: io.mazewall.platform.engine.NativeStackContexts,
    afterReserve: (io.mazewall.platform.engine.InstallationOwner) -> Unit,
    beforePublish: (LiveSetup.Ready<io.mazewall.enforcer.api.execution.PreparedStackScoping>) -> Unit,
): Any? {
    val companion = OwnedStackScopingBootstrap.Companion
    val method = companion.javaClass
        .getDeclaredMethod(
            "captureAdmitted",
            ManagedRuntime::class.java,
            io.mazewall.enforcer.internal.execution.ScopingPreparation::class.java,
            CaptureInputs::class.java,
            io.mazewall.platform.engine.NativeStackContexts::class.java,
            Function1::class.java,
            Function1::class.java,
        ).apply { isAccessible = true }
    return try {
        method.invoke(companion, runtime, preparation, inputs, contexts, afterReserve, beforePublish)
    } catch (failure: InvocationTargetException) {
        throw failure.targetException
    }
}

internal fun captureWithMissingAgent(
    runtime: ManagedRuntime,
    reviewed: ReviewedOperationArtifact,
    resources: PreparedOperationResources,
    omitCorridor: Boolean = false,
    scopingPolicy: io.mazewall.enforcer.api.StacktraceScopingPolicy = io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy,
) = run {
    val entry = resources.implementationClass.getMethod("call")
    val boundary = unixBoundaryMethod(openat = false)
    val identity = LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        "not-qualified",
        emptyList(),
        emptyList(),
        emptyList(),
        "helper",
        listOf(LiveStackBootstrap.BindingTarget(1, "libnio", 0xe950), LiveStackBootstrap.BindingTarget(2, "libnio", 0xe9e0)),
        emptyList(),
        listOf(2),
    )
    prepareOwnedStackScoping(
        runtime,
        reviewed,
        DomainLimits(1, 1),
        resources,
        Path.of("/no-such-live-agent.so"),
        LiveDeploymentHandles.of(identity),
        LiveEnrollmentSpec(
            listOf(entry.declaringClass, boundary.declaringClass),
            listOf(entry, boundary),
            if (omitCorridor) emptyList() else listOf(listOf(boundary, entry)),
        ),
        scopingPolicy,
    )
}

internal class RecordingCapture(
    completeCapture: Boolean = false,
    wrongOwner: Boolean = false,
    wrongCapacity: Boolean = false,
    wrongEnrollment: Boolean = false,
    wrongMembership: Boolean = false,
    wrongSealed: Boolean = false,
    extraClass: Boolean = false,
    missingMethod: Boolean = false,
    wrongSealedProcess: Boolean = false,
    wrongSealedCapacity: Boolean = false,
) {
    var beforeEnroll: () -> Unit = {}
    var beforeSeal: () -> Unit = {}
    var beforeInvalidate: () -> Unit = {}
    val reserved = java.util.concurrent.atomic
        .AtomicReference<io.mazewall.platform.engine.InstallationOwner>()
    val retireCalls = java.util.concurrent.atomic
        .AtomicInteger()
    var beforeRegister: () -> Unit = {}
    val refuseRegister = AtomicBoolean()
    val wrongWorkerTid = AtomicBoolean()
    val afterRegisterFailure = AtomicReference<Throwable?>()
    val registerCalls = AtomicInteger()
    val recoverWorkerCalls = AtomicInteger()
    val workerRetireCalls = AtomicInteger()
    val beginCalls = AtomicInteger()

    @Volatile var afterTaskBegin: () -> Unit = {}

    @Volatile var duringTaskEnd: () -> Unit = {}

    val copyCalls = AtomicInteger()

    @Volatile var copyResult: (io.mazewall.platform.engine.TaskLease, io.mazewall.platform.engine.InvocationId?) -> io.mazewall.platform.engine.LiveRead =
        { task, expected ->
            io.mazewall.platform.engine.UnsupportedNativeStackContexts
                .copy(task, expected)
        }
    val endCalls = AtomicInteger()
    val taskBeginFailure = AtomicReference<Throwable?>()
    val taskBeginRefusal = AtomicReference<io.mazewall.platform.engine.LiveFailure?>()
    val taskRecoveryFailure = AtomicReference<Throwable?>()
    val taskRecoveryCalls = AtomicInteger()
    val taskEndFailure = AtomicReference<Throwable?>()
    val foreignTaskWorker = AtomicBoolean()
    val taskEndResult = AtomicReference<LiveCompletion>(LiveCompletion.Complete)
    val nextTaskId = AtomicLong()
    private val nextWorkerId = AtomicLong(1L)
    private val registeredWorkers = java.util.concurrent.ConcurrentHashMap<WorkerOwner, Thread>()
    val workerRetirement = AtomicReference<io.mazewall.platform.engine.LiveCompletion>(io.mazewall.platform.engine.LiveCompletion.Complete)
    val workerThread = AtomicReference<Thread>()
    val workerOwner = AtomicReference<io.mazewall.platform.engine.WorkerOwner>()
    val lifecycle = java.util.concurrent.CopyOnWriteArrayList<String>()
    val invalidateFailure = java.util.concurrent.atomic
        .AtomicReference<Throwable?>()
    val pendingRetire = java.util.concurrent.atomic
        .AtomicInteger()
    val pendingInvalidate = java.util.concurrent.atomic
        .AtomicInteger()
    val pendingInvalidateOutcome = io.mazewall.platform.engine.LiveCompletion
        .Pending(io.mazewall.platform.engine.LivePendingReason.SlotContended)
    val pendingRetireOutcome = io.mazewall.platform.engine.LiveCompletion
        .Pending(io.mazewall.platform.engine.LivePendingReason.NotPhysicallyRetired)
    val refusedOutcome = io.mazewall.platform.engine.LiveCompletion.Refused(
        io.mazewall.platform.engine
            .LiveFailure(io.mazewall.platform.engine.LiveFailureStatus.Stale, io.mazewall.platform.engine.LiveFailureReason.IdentityMismatch),
    )
    val refuseInvalidate = java.util.concurrent.atomic
        .AtomicBoolean()
    val retiredOwner = java.util.concurrent.atomic
        .AtomicReference<io.mazewall.platform.engine.InstallationOwner>()
    private val otherCapability = object : io.mazewall.platform.engine.NativeStackContexts by io.mazewall.platform.engine.UnsupportedNativeStackContexts {
        override fun invalidate(owner: io.mazewall.platform.engine.InstallationOwner): io.mazewall.platform.engine.LiveCompletion {
            beforeInvalidate()
            retiredOwner.set(owner)
            retireCalls.incrementAndGet()
            return io.mazewall.platform.engine.LiveCompletion.Complete
        }

        override fun retireInstallation(owner: io.mazewall.platform.engine.InstallationOwner): io.mazewall.platform.engine.LiveCompletion {
            retiredOwner.set(owner)
            retireCalls.incrementAndGet()
            return io.mazewall.platform.engine.LiveCompletion.Complete
        }
    }

    @Volatile var matchArgumentsResult: (
        (
            io.mazewall.platform.engine.TaskLease,
            io.mazewall.platform.engine.LiveSnapshot,
            io.mazewall.platform.engine.LiveMatchArguments,
        ) -> io.mazewall.platform.engine.LiveArgumentMatch
    )? = null

    val contexts: io.mazewall.platform.engine.NativeStackContexts = object :
        io.mazewall.platform.engine.NativeStackContexts by io.mazewall.platform.engine.UnsupportedNativeStackContexts,
        io.mazewall.platform.engine.NativeStackArgumentMatcher {
        override fun matchArguments(
            task: io.mazewall.platform.engine.TaskLease,
            snapshot: io.mazewall.platform.engine.LiveSnapshot,
            arguments: io.mazewall.platform.engine.LiveMatchArguments,
        ): io.mazewall.platform.engine.LiveArgumentMatch =
            matchArgumentsResult?.invoke(task, snapshot, arguments)
                ?: io.mazewall.platform.engine.LiveArgumentMatch.Unavailable

        override fun reserve(capacity: io.mazewall.platform.engine.WorkerCapacity): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.InstallationOwner> {
            val actualPid = io.mazewall.platform.lifecycle
                .Pid(Math.toIntExact(ProcessHandle.current().pid()))
            val actualProcess = HelperSecurityObservation()
                .observeAncestry(
                actualPid,
                io.mazewall.platform.lifecycle
                    .Tid(actualPid.value),
                HelperSecurityObservation.Lineage.Bootstrap,
            ).identity
            val owner = io.mazewall.platform.engine.InstallationOwner(
                if (wrongOwner) otherCapability else this,
                io.mazewall.platform.engine
                    .ProcessIdentity(
                        io.mazewall.platform.lifecycle
                        .Pid(actualPid.value),
                            io.mazewall.platform.engine
                            .ProcessCookie(1uL),
                                io.mazewall.platform.engine
                                .ProcessStartTicks(actualProcess.startTimeTicks.toULong()),
                    ),
                io.mazewall.platform.engine
                    .InstallationId(1),
                if (wrongCapacity) {
                    io.mazewall.platform.engine
                    .WorkerCapacity(2)
                } else {
                    capacity
                },
            )
            reserved.set(owner)
            return io.mazewall.platform.engine.LiveSetup
                .Ready(owner)
        }

        override fun enroll(
            owner: io.mazewall.platform.engine.InstallationOwner,
            owners: List<Class<*>>,
            methods: List<Executable>,
        ): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.Enrollment> {
            beforeEnroll()
            if (!completeCapture) {
                return io.mazewall.platform.engine.UnsupportedNativeStackContexts
                .enroll(owner, owners, methods)
            }
            val classes = owners.mapIndexed { index, type ->
                io.mazewall.platform.engine
                .EnrolledClass(
                    io.mazewall.platform.engine
                    .ClassToken(index.toLong() + 1),
                        type,
                )
            }
            val enrolledMethods = methods.mapIndexed { index, method ->
                io.mazewall.platform.engine
                    .EnrolledMethod(
                        io.mazewall.platform.engine
                        .MethodToken(index.toLong() + 1),
                            method,
                        method.name,
                        java.lang.invoke.MethodType
                            .methodType(
                            if (method is Method) method.returnType else Void.TYPE,
                            method.parameterTypes.toList(),
                        ).toMethodDescriptorString(),
                        method.modifiers,
                    )
            }
            val enrolledOwner = if (wrongEnrollment) {
                io.mazewall.platform.engine
                .InstallationOwner(owner.capability, owner.process, owner.installation, owner.capacity)
            } else {
                owner
            }
            return io.mazewall.platform.engine.LiveSetup
                .Ready(
                    io.mazewall.platform.engine
                    .Enrollment(
                        enrolledOwner,
                        io.mazewall.platform.engine
                        .CodeGeneration(1),
                            if (wrongMembership) {
                                classes.take(1)
                            } else if (extraClass) {
                                classes +
                                io.mazewall.platform.engine
                                    .EnrolledClass(
                                        io.mazewall.platform.engine
                                        .ClassToken(999),
                                            String::class.java,
                                    )
                            } else {
                                classes
                            },
                        if (wrongMembership) {
                            enrolledMethods.filter { it.identity.declaringClass === classes.first().identity }
                        } else if (missingMethod) {
                            enrolledMethods.take(1)
                        } else {
                            enrolledMethods
                        },
                    ),
                )
        }

        override fun seal(
            owner: io.mazewall.platform.engine.InstallationOwner,
            enrollment: io.mazewall.platform.engine.Enrollment,
        ): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.InstallationOwner> {
            beforeSeal()
            return if (completeCapture) {
                val sealed = if (wrongSealed || wrongSealedProcess || wrongSealedCapacity) {
                    val constructor = io.mazewall.platform.engine.InstallationOwner::class.java
                        .getDeclaredConstructor(
                        io.mazewall.platform.engine.NativeStackContexts::class.java,
                        io.mazewall.platform.engine.ProcessIdentity::class.java,
                        Long::class.javaPrimitiveType,
                        Int::class.javaPrimitiveType,
                        io.mazewall.platform.engine.InstallationState::class.java,
                    ).apply { isAccessible = true }
                    constructor.newInstance(
                        owner.capability,
                        if (wrongSealedProcess) {
                            io.mazewall.platform.engine.ProcessIdentity(
                                io.mazewall.platform.lifecycle
                                    .Pid(42),
                                io.mazewall.platform.engine
                                    .ProcessCookie(1uL),
                                io.mazewall.platform.engine
                                    .ProcessStartTicks(1uL),
                            )
                        } else {
                            owner.process
                        },
                        if (wrongSealed) 2L else owner.installation.value,
                        if (wrongSealedCapacity) 2 else owner.capacity.value,
                        io.mazewall.platform.engine.InstallationState
                        .Sealed(enrollment),
                    )
                } else {
                    owner.sealed(enrollment)
                }
                io.mazewall.platform.engine.LiveSetup
                    .Ready(sealed)
            } else {
                io.mazewall.platform.engine.UnsupportedNativeStackContexts
                    .seal(owner, enrollment)
            }
        }

        override fun prepareWorkerReceipt(owner: io.mazewall.platform.engine.InstallationOwner): io.mazewall.platform.engine.WorkerRegistrationReceipt =
            RecordingWorkerReceipt(owner, Thread.currentThread())

        override fun registerCurrent(
            owner: io.mazewall.platform.engine.InstallationOwner,
            receipt: io.mazewall.platform.engine.WorkerRegistrationReceipt,
        ): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.WorkerOwner> {
            val original = receipt as RecordingWorkerReceipt
            check(original.owner === owner && original.thread === Thread.currentThread() && original.worker == null)
            registerCalls.incrementAndGet()
            workerThread.set(Thread.currentThread())
            lifecycle.add("register")
            beforeRegister()
            if (refuseRegister.get()) return LiveSetup.Refused(refusedOutcome.failure)
            val tid = LinuxNative
                .snapshot()
                .process
                .gettid()
            val worker = io.mazewall.platform.engine.WorkerOwner(
                owner,
                WorkerId(nextWorkerId.getAndIncrement()),
                if (wrongWorkerTid.get()) {
                    io.mazewall.platform.lifecycle
                        .Tid(Math.addExact(tid.value, 1))
                } else {
                    tid
                },
            )
            original.worker = worker
            registeredWorkers[worker] = Thread.currentThread()
            workerOwner.set(worker)
            afterRegisterFailure.getAndSet(null)?.let { throw it }
            return LiveSetup.Ready(worker)
        }

        override fun recoverWorker(receipt: io.mazewall.platform.engine.WorkerRegistrationReceipt): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.WorkerOwner> {
            recoverWorkerCalls.incrementAndGet()
            return LiveSetup.Ready(checkNotNull((receipt as RecordingWorkerReceipt).worker))
        }

        override fun beginCurrent(worker: io.mazewall.platform.engine.WorkerOwner): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.TaskLease> {
            beginCalls.incrementAndGet()
            return io.mazewall.platform.engine.UnsupportedNativeStackContexts
                .beginCurrent(worker)
        }

        override fun prepareTaskReceipt(worker: io.mazewall.platform.engine.WorkerOwner): io.mazewall.platform.engine.TaskBeginReceipt = RecordingTaskReceipt(worker, Thread.currentThread())

        override fun beginCurrent(
            worker: io.mazewall.platform.engine.WorkerOwner,
            receipt: io.mazewall.platform.engine.TaskBeginReceipt,
        ): LiveSetup<io.mazewall.platform.engine.TaskLease> {
            val original = receipt as RecordingTaskReceipt
            check(original.worker === worker && original.thread === Thread.currentThread() && original.task == null)
            beginCalls.incrementAndGet()
            taskBeginRefusal.get()?.let { return LiveSetup.Refused(it) }
            val taskWorker = if (foreignTaskWorker.get()) {
                WorkerOwner(worker.owner, WorkerId(2), worker.tid)
            } else {
                worker
            }
            val task = TaskLease(taskWorker, TaskId(nextTaskId.incrementAndGet()))
            original.task = task
            taskBeginFailure.getAndSet(null)?.let { throw it }
            afterTaskBegin()
            return LiveSetup.Ready(task)
        }

        override fun recoverTask(receipt: io.mazewall.platform.engine.TaskBeginReceipt): LiveSetup<io.mazewall.platform.engine.TaskLease> {
            val original = receipt as RecordingTaskReceipt
            check(original.thread === Thread.currentThread())
            taskRecoveryCalls.incrementAndGet()
            taskRecoveryFailure.getAndSet(null)?.let { throw it }
            return LiveSetup.Ready(checkNotNull(original.task))
        }

        override fun endCurrent(task: io.mazewall.platform.engine.TaskLease): io.mazewall.platform.engine.LiveCompletion {
            check(registeredWorkers[task.worker] === Thread.currentThread())
            endCalls.incrementAndGet()
            duringTaskEnd()
            taskEndFailure.getAndSet(null)?.let { throw it }
            return taskEndResult.get()
        }

        override fun copy(
            task: io.mazewall.platform.engine.TaskLease,
            expectedInvocation: io.mazewall.platform.engine.InvocationId?,
        ): io.mazewall.platform.engine.LiveRead {
            copyCalls.incrementAndGet()
            return copyResult(task, expectedInvocation)
        }

        override fun retireWorker(worker: io.mazewall.platform.engine.WorkerOwner): io.mazewall.platform.engine.LiveCompletion {
            val thread = checkNotNull(registeredWorkers[worker])
            check(!thread.isAlive)
            workerRetireCalls.incrementAndGet()
            lifecycle.add("worker")
            return workerRetirement.get()
        }

        override fun invalidate(owner: io.mazewall.platform.engine.InstallationOwner): io.mazewall.platform.engine.LiveCompletion {
            beforeInvalidate()
            retiredOwner.set(owner)
            retireCalls.incrementAndGet()
            invalidateFailure.getAndSet(null)?.let { throw it }
            if (refuseInvalidate.get()) return refusedOutcome
            if (pendingInvalidate.getAndUpdate { value -> if (value > 0) value - 1 else 0 } > 0) return pendingInvalidateOutcome
            return io.mazewall.platform.engine.LiveCompletion.Complete
        }

        override fun retireInstallation(owner: io.mazewall.platform.engine.InstallationOwner): io.mazewall.platform.engine.LiveCompletion {
            lifecycle.add("installation")
            retiredOwner.set(owner)
            retireCalls.incrementAndGet()
            return if (pendingRetire.getAndUpdate { value -> if (value > 0) value - 1 else 0 } > 0) {
                pendingRetireOutcome
            } else {
                io.mazewall.platform.engine.LiveCompletion.Complete
            }
        }
    }
}

private class RecordingWorkerReceipt(
    val owner: io.mazewall.platform.engine.InstallationOwner,
    val thread: Thread,
) : io.mazewall.platform.engine.WorkerRegistrationReceipt {
    var worker: io.mazewall.platform.engine.WorkerOwner? = null
}

private class RecordingTaskReceipt(
    val worker: io.mazewall.platform.engine.WorkerOwner,
    val thread: Thread,
) : io.mazewall.platform.engine.TaskBeginReceipt {
    var task: io.mazewall.platform.engine.TaskLease? = null
}

internal data class SyntheticCaptureResult(
    val preparation: io.mazewall.enforcer.internal.execution.ScopingPreparation,
    val result: Any,
    val boundary: Any,
    val entry: Any,
)

internal fun captureSynthetic(
    runtime: ManagedRuntime,
    reviewed: ReviewedOperationArtifact,
    resources: PreparedOperationResources,
    recording: RecordingCapture,
    beforePublish: (Any) -> Unit = {},
    afterReserve: (io.mazewall.platform.engine.InstallationOwner) -> Unit,
): Any = captureSyntheticWithSupport(runtime, reviewed, resources, recording, beforePublish, afterReserve = afterReserve)

internal fun captureSyntheticWithSupport(
    runtime: ManagedRuntime,
    reviewed: ReviewedOperationArtifact,
    resources: PreparedOperationResources,
    recording: RecordingCapture,
    beforePublish: (Any) -> Unit = {},
    omitHelperAuthority: Boolean = false,
    helperSupport: List<io.mazewall.enforcer.internal.execution.ReviewedHelperSupport>? = null,
    helperContext: io.mazewall.enforcer.internal.supervisor.SupervisorContext? = null,
    afterReserve: (io.mazewall.platform.engine.InstallationOwner) -> Unit,
): Any =
    captureSyntheticWithPreparation(
        runtime,
        reviewed,
        resources,
        recording,
        beforePublish,
        omitHelperAuthority,
        helperSupport,
        helperContext,
        afterReserve,
    ).result

internal fun captureSyntheticWithPreparation(
    runtime: ManagedRuntime,
    reviewed: ReviewedOperationArtifact,
    resources: PreparedOperationResources,
    recording: RecordingCapture,
    beforePublish: (Any) -> Unit = {},
    omitHelperAuthority: Boolean = false,
    helperSupport: List<io.mazewall.enforcer.internal.execution.ReviewedHelperSupport>? = null,
    helperContext: io.mazewall.enforcer.internal.supervisor.SupervisorContext? = null,
    afterReserve: (io.mazewall.platform.engine.InstallationOwner) -> Unit,
): SyntheticCaptureResult {
    val entry = resources.implementationClass.getMethod("call")
    val boundary = unixBoundaryMethod(openat = false)
    val identity = LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        "not-qualified",
        emptyList(),
        emptyList(),
        emptyList(),
        "helper",
        emptyList(),
        emptyList(),
        listOf(2),
    )
    val inputs = CaptureInputs(
        LiveDeploymentHandles.of(identity),
        reviewed,
        DomainLimits(1, 1),
        resources,
        listOf(entry.declaringClass, boundary.declaringClass),
        listOf(entry, boundary),
        listOf(listOf(boundary, entry)),
        emptyMap(),
    )
    if (!omitHelperAuthority) {
        val support = resources.resources.grants
            .single {
                it.path.requested.fileName
                    .toString() == "support.jar"
            }.path.requested
        val expected = java.util.HexFormat
            .of()
            .formatHex(
                java.security.MessageDigest
                    .getInstance("SHA-256")
                    .digest("reviewed".toByteArray()),
            )
        val authority = TrustedHelperSupport.reviewed(
            helperSupport ?: listOf(
                io.mazewall.enforcer.internal.execution
                    .ReviewedHelperSupport(support, expected),
            ),
            io.mazewall.enforcer.internal.execution.HelperSupportLifetime.NoWriters,
        )
        val pid = io.mazewall.platform.lifecycle
            .Pid(Math.toIntExact(ProcessHandle.current().pid()))
        val baseline = HelperSecurityObservation().observeAncestry(
            pid,
            io.mazewall.platform.lifecycle
                .Tid(pid.value),
            HelperSecurityObservation.Lineage.Bootstrap,
        )
        // Synthetic native contexts do not install Tier1; simulate only that observation effect.
        val observations = HelperSecurityObservation(readBounded = { path, limit ->
            val original = java.nio.file.Files
                .newInputStream(path)
                .use { it.readNBytes(limit + 1) }
            if (path.fileName.toString() != "status" || path.parent.fileName.toString() == pid.value.toString()) {
                original
            } else {
                original
                    .toString(Charsets.UTF_8)
                    .lineSequence()
                    .joinToString("\n") { line ->
                        when (line.substringBefore(':')) {
                            "NoNewPrivs" -> "NoNewPrivs:\t1"
                            "Seccomp" -> "Seccomp:\t2"
                            "Seccomp_filters" -> "Seccomp_filters:\t${line.substringAfter(':').trim().toLong() + 1}"
                            else -> line
                        }
                    }.toByteArray()
            }
        })
        inputs.helperAdmission = TrustedHelperAdmission.forTest(authority, baseline, observations)
    }
    if (helperContext != null) {
        inputs.helperContext = helperContext
    }
    val preparation = runtime.admitScopingPreparation()
    val result = checkNotNull(invokeCaptureAdmittedForTest(runtime, preparation, inputs, recording.contexts, afterReserve, beforePublish))
    return SyntheticCaptureResult(preparation, result, boundary, entry)
}

internal fun assertActualCaptureFreezesInputs(
    reviewed: ReviewedOperationArtifact,
    resources: PreparedOperationResources,
) {
    val entry = resources.implementationClass.getMethod("call")
    val boundary = unixBoundaryMethod(openat = false)
    val identity = LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        "not-qualified",
        emptyList(),
        emptyList(),
        emptyList(),
        "helper",
        listOf(LiveStackBootstrap.BindingTarget(1, "libnio", 0xe950), LiveStackBootstrap.BindingTarget(2, "libnio", 0xe9e0)),
        emptyList(),
        listOf(2),
    )
    val owners = mutableListOf(entry.declaringClass, boundary.declaringClass)
    val methods = mutableListOf<Executable>(boundary, entry)
    val corridor = mutableListOf<Executable>(boundary, entry)
    val corridors = mutableListOf<List<Executable>>(corridor)
    val handlerMap = mutableMapOf<io.mazewall.platform.syscall.Syscall, io.mazewall.enforcer.api.ScopingHandler>(
        io.mazewall.platform.syscall.Syscall.OPEN to { _, _, _ -> true },
    )
    val calls = java.util.concurrent.atomic
        .AtomicInteger()
    val thread = Thread.currentThread()
    val policy = object : io.mazewall.enforcer.api.StacktraceScopingPolicy {
        override val handlers: Map<io.mazewall.platform.syscall.Syscall, io.mazewall.enforcer.api.ScopingHandler>
            get() {
                kotlin.test.assertSame(thread, Thread.currentThread())
                calls.incrementAndGet()
                return handlerMap
            }
    }
    val captured = OwnedStackScopingBootstrap.captureInputs(
        LiveDeploymentHandles.of(identity),
        reviewed,
        DomainLimits(1, 1),
        resources,
        owners,
        methods,
        corridors,
        policy,
    )
    owners.clear()
    methods.clear()
    corridor.clear()
    corridors.clear()
    handlerMap.clear()

    kotlin.test.assertTrue(
        captured.identity.isSameRawIdentity(LiveDeploymentHandles.of(identity)),
    )
    kotlin.test.assertEquals(listOf(entry.declaringClass, boundary.declaringClass), captured.owners)
    kotlin.test.assertEquals(listOf(boundary, entry), captured.methods)
    kotlin.test.assertEquals(listOf(listOf(boundary, entry)), captured.corridors)
    kotlin.test.assertEquals(setOf(io.mazewall.platform.syscall.Syscall.OPEN), captured.handlers.keys)
    kotlin.test.assertEquals(setOf(io.mazewall.platform.syscall.Syscall.OPEN), captured.routes)
    kotlin.test.assertEquals(1, calls.get())
}

internal data class Stage2Capture(
    val frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
    val entry: Method,
    val boundary: Method,
)

internal fun captureSyntheticStage2(
    runtime: ManagedRuntime,
    reviewed: ReviewedOperationArtifact,
    resources: PreparedOperationResources,
    contexts: io.mazewall.platform.engine.NativeStackContexts,
    useOpenatBinding: Boolean,
    handlers: Map<io.mazewall.platform.syscall.Syscall, io.mazewall.enforcer.api.ScopingHandler>,
    helperSupport: List<io.mazewall.enforcer.internal.execution.ReviewedHelperSupport>,
    helperContext: io.mazewall.enforcer.internal.supervisor.SupervisorContext,
    limits: DomainLimits = DomainLimits(1, 1),
    customObservations: HelperSecurityObservation? = null,
): Stage2Capture {
    val entry = resources.implementationClass.getMethod("call")
    val boundary = unixBoundaryMethod(openat = useOpenatBinding)
    val identity = LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        "not-qualified",
        emptyList(),
        emptyList(),
        emptyList(),
        "helper",
        emptyList(),
        emptyList(),
        listOf(2, 257),
    )
    val inputs = CaptureInputs(
        LiveDeploymentHandles.of(identity),
        reviewed,
        limits,
        resources,
        listOf(entry.declaringClass, boundary.declaringClass),
        listOf(entry, boundary),
        listOf(listOf(boundary, entry)),
        handlers,
    )
    val authority = TrustedHelperSupport.reviewed(
        helperSupport,
        io.mazewall.enforcer.internal.execution.HelperSupportLifetime.NoWriters,
    )
    val pid = io.mazewall.platform.lifecycle
        .Pid(Math.toIntExact(ProcessHandle.current().pid()))
    val baseline = HelperSecurityObservation().observeAncestry(
        pid,
        io.mazewall.platform.lifecycle
            .Tid(pid.value),
        HelperSecurityObservation.Lineage.Bootstrap,
    )
    val observations = customObservations ?: HelperSecurityObservation(readBounded = { path, limit ->
        val original = java.nio.file.Files
            .newInputStream(path)
            .use { it.readNBytes(limit + 1) }
        if (path.fileName.toString() != "status" || path.parent.fileName.toString() == pid.value.toString()) {
            original
        } else {
            original
                .toString(Charsets.UTF_8)
                .lineSequence()
                .joinToString("\n") { line ->
                    when (line.substringBefore(':')) {
                        "NoNewPrivs" -> "NoNewPrivs:\t1"
                        "Seccomp" -> "Seccomp:\t2"
                        "Seccomp_filters" -> "Seccomp_filters:\t${line.substringAfter(':').trim().toLong() + 1}"
                        else -> line
                    }
                }.toByteArray()
        }
    })
    inputs.helperAdmission = TrustedHelperAdmission.forTest(authority, baseline, observations)
    inputs.helperContext = helperContext
    val preparation = runtime.admitScopingPreparation()
    invokeCaptureAdmittedForTest(runtime, preparation, inputs, contexts, { _ -> }, { _ -> })
    val ready = preparation.state as io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready
    return Stage2Capture(ready.frozen, entry, boundary)
}
