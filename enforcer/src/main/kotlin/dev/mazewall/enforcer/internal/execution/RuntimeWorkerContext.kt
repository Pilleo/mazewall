package dev.mazewall.enforcer.internal.execution

import dev.mazewall.platform.engine.TaskLease
import dev.mazewall.platform.engine.WorkerOwner

/** Observational worker identity only; never overrides native authority or copies caller locals. */
internal object RuntimeWorkerContext {
    private sealed interface WorkerBinding {
        val owner: OwnedDomain
        val scoping: FrozenStackScoping

        val liveWorkerOrNull: WorkerOwner? get() = null

        class Static(
            override val owner: OwnedDomain,
            override val scoping: FrozenStackScoping.Legacy,
        ) : WorkerBinding

        class LiveUnbound(
            override val owner: OwnedDomain,
            override val scoping: FrozenStackScoping.Live,
        ) : WorkerBinding

        class LiveBound(
            override val owner: OwnedDomain,
            override val scoping: FrozenStackScoping.Live,
            val worker: WorkerOwner,
        ) : WorkerBinding {
            override val liveWorkerOrNull: WorkerOwner get() = worker
        }
    }

    private val domain = ThreadLocal<WorkerBinding>()
    private val operation = ThreadLocal<OwnedInvocation<*>>()
    private val task = ThreadLocal<TaskLease>()
    val current: OwnedDomain? get() = domain.get()?.owner
    val invocation: OwnedInvocation<*>? get() = operation.get()
    val scoping: FrozenStackScoping? get() = domain.get()?.scoping
    val liveWorker: WorkerOwner? get() = domain.get()?.liveWorkerOrNull
    val liveTask: TaskLease? get() = task.get()

    fun bindLiveWorker(worker: WorkerOwner) {
        val binding = checkNotNull(domain.get())
        check(binding is WorkerBinding.LiveUnbound) { "Live worker already bound or worker is not Live" }
        domain.set(WorkerBinding.LiveBound(binding.owner, binding.scoping, worker))
    }

    fun enterLiveTask(lease: TaskLease) {
        check(liveWorker === lease.worker && liveTask == null)
        task.set(lease)
    }

    fun exitLiveTask() {
        task.remove()
    }

    fun <T> withLiveTask(
        lease: TaskLease,
        action: () -> T,
    ): T {
        enterLiveTask(lease)
        return try {
            action()
        } finally {
            exitLiveTask()
        }
    }

    fun enterInvocation(owner: OwnedInvocation<*>) {
        check(invocation == null) { "Physical invocation already active" }
        operation.set(owner)
    }

    fun exitInvocation() {
        operation.remove()
    }

    fun <T> withInvocation(
        owner: OwnedInvocation<*>,
        action: () -> T,
    ): T {
        enterInvocation(owner)
        return try {
            action()
        } finally {
            exitInvocation()
        }
    }

    fun enter(
        owner: OwnedDomain,
        scoping: FrozenStackScoping,
    ) {
        check(current == null) { "Worker already belongs to a domain" }
        val binding = when (scoping) {
            is FrozenStackScoping.Live -> WorkerBinding.LiveUnbound(owner, scoping)
            is FrozenStackScoping.Legacy -> WorkerBinding.Static(owner, scoping)
        }
        domain.set(binding)
    }

    fun exit() {
        domain.remove()
    }
}
