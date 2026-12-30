@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.ffi.enforcer.internal

import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.LiveCorridorAccess
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.api.frozenCopy
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.internal.LiveDeploymentHandle
import io.mazewall.ffi.internal.RealNativeStackContexts
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.WorkerCapacity
import io.mazewall.platform.fd.ResourceRetirement
import java.nio.file.Path

internal fun prepareOwnedStackScoping(
    runtime: ManagedRuntime,
    artifact: ReviewedOperationArtifact,
    limits: DomainLimits,
    resources: PreparedOperationResources,
    agentArtifact: Path,
    identity: LiveDeploymentHandle,
    owners: List<Class<*>>,
    methods: List<java.lang.reflect.Executable>,
    corridors: List<List<java.lang.reflect.Executable>>,
    scopingPolicy: StacktraceScopingPolicy = DefaultStacktraceScopingPolicy,
    corridorAccesses: List<LiveCorridorAccess> = corridors.map { LiveCorridorAccess.READ },
): LiveSetup<io.mazewall.enforcer.api.execution.PreparedStackScoping> =
    OwnedStackScopingBootstrap.prepare(
        runtime,
        artifact,
        limits,
        resources,
        agentArtifact,
        identity,
        owners,
        methods,
        corridors,
        scopingPolicy,
        corridorAccesses,
    )

internal fun requireSupportedLiveArchitecture(
    arch: io.mazewall.platform.syscall.Arch = io.mazewall.platform.syscall.Arch
    .current(),
) {
    if (arch != io.mazewall.platform.syscall.Arch.AMD64) {
        throw UnsupportedOperationException(
            "Live stack scoping currently supports Linux x86_64 (AMD64) only; got ${arch.name}",
        )
    }
}

internal fun openRouteFor(arch: io.mazewall.platform.syscall.Arch): Int? =
    when (arch) {
        io.mazewall.platform.syscall.Arch.AMD64 ->
            io.mazewall.platform.syscall.Syscall.OPEN
                .numberFor(arch)
        io.mazewall.platform.syscall.Arch.AARCH64 -> null
    }

internal fun openatRouteFor(arch: io.mazewall.platform.syscall.Arch): Int =
    io.mazewall.platform.syscall.Syscall.OPENAT
        .numberFor(arch)

internal fun expectedRouteSubsetFor(arch: io.mazewall.platform.syscall.Arch): List<Int> = listOfNotNull(openRouteFor(arch), openatRouteFor(arch))

internal fun resolveCheckedRoute(
    route: Int,
    arch: io.mazewall.platform.syscall.Arch,
): io.mazewall.platform.syscall.Syscall =
    when (route) {
        openRouteFor(arch) -> io.mazewall.platform.syscall.Syscall.OPEN
        openatRouteFor(arch) -> io.mazewall.platform.syscall.Syscall.OPENAT
        else -> error("Unsupported route $route for ${arch.name}")
    }

internal class CheckedObservations(
    val beforeClaim: () -> Unit,
    val afterClaim: () -> Unit,
    val afterReserve: () -> Unit,
    val beforeNotification: () -> Unit,
)

/** Independently reviewed support and trusted-host custody premise; neither is OS proof. */
internal class TrustedHelperSupport private constructor(
    val recipe: io.mazewall.enforcer.internal.execution.ReviewedHelperSupportRecipe,
) {
    companion object {
        fun reviewed(
            support: List<io.mazewall.enforcer.internal.execution.ReviewedHelperSupport>,
            lifetime: io.mazewall.enforcer.internal.execution.HelperSupportLifetime,
        ): TrustedHelperSupport {
            require(lifetime == io.mazewall.enforcer.internal.execution.HelperSupportLifetime.NoWriters)
            return TrustedHelperSupport(
                io.mazewall.enforcer.internal.execution.ReviewedHelperSupportRecipe
                .capture(support),
            )
        }
    }
}

internal class CheckedBootstrapRequest(
    internal val path: Path,
    internal val identity: LiveDeploymentHandle,
    internal val helperSupport: TrustedHelperSupport?,
) {
    constructor(path: Path, identity: LiveDeploymentHandle) : this(path, identity, null)

    init {
        requireSupportedLiveArchitecture()
        require(identity.isClosedOnlyNoRetransform)
        require(
            identity.routeSubset ==
                expectedRouteSubsetFor(
                    io.mazewall.platform.syscall.Arch
                        .current(),
                ),
        )
        val agents = identity.artifacts.filter { it.role == "agent" }
        require(agents.size == 1 && identity.artifacts.count { it.role == "enforcer" } == 1)
        val agent = agents.single()
        require(
            path.fileSystem === java.nio.file.FileSystems
            .getDefault() &&
            path.isAbsolute &&
            path == Path.of(agent.canonicalPath),
        )
    }

    fun check(snapshot: io.mazewall.platform.engine.RuntimeSnapshot): CheckedBootstrapAssociation {
        return when (val result = identity.bootstrapChecked(path, snapshot)) {
            is RealNativeStackContexts.BootstrapResult.Refused -> throw CheckedBootstrapRefusal(result.failure)
            is RealNativeStackContexts.BootstrapResult.Checked -> {
            val baseline = helperSupport?.let {
                val observations = HelperSecurityObservation()
                val pid = io.mazewall.platform.lifecycle
                    .Pid(Math.toIntExact(ProcessHandle.current().pid()))
                val leader = observations.observeAncestry(
                    pid,
                    io.mazewall.platform.lifecycle
                    .Tid(pid.value),
                        HelperSecurityObservation.Lineage.Bootstrap,
                )
                observations.observeAncestry(pid, snapshot.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap).also { current ->
                    check(current.identity == leader.identity) { "Checked bootstrap process changed" }
                    current.requireLineage(leader, HelperSecurityObservation.Lineage.Bootstrap)
                }
            }
                CheckedBootstrapAssociation(this, result, snapshot, baseline)
            }
        }
    }
}

internal class TrustedHelperAdmission private constructor(
    val support: TrustedHelperSupport,
    val baseline: HelperSecurityObservation.Observation,
    val observations: HelperSecurityObservation,
) {
    companion object {
        fun fromChecked(
            support: TrustedHelperSupport,
            baseline: HelperSecurityObservation.Observation,
        ): TrustedHelperAdmission = TrustedHelperAdmission(support, baseline, HelperSecurityObservation())

        internal fun forTest(
            support: TrustedHelperSupport,
            baseline: HelperSecurityObservation.Observation,
            observations: HelperSecurityObservation,
        ): TrustedHelperAdmission = TrustedHelperAdmission(support, baseline, observations)
    }
}

internal class CheckedBootstrapRefusal(
    val failure: io.mazewall.platform.engine.LiveFailure,
) : IllegalStateException("Checked runtime bootstrap refused: ${failure.reason}", failure.cause)

internal class CheckedBootstrapAssociation(
    private val request: CheckedBootstrapRequest,
    private val checked: RealNativeStackContexts.BootstrapResult.Checked,
    private val snapshot: io.mazewall.platform.engine.RuntimeSnapshot,
    internal val helperBaseline: HelperSecurityObservation.Observation?,
) {
    internal var helperContext: io.mazewall.enforcer.internal.supervisor.SupervisorContext? = null
        private set

    internal fun bindHelperContext(context: io.mazewall.enforcer.internal.supervisor.SupervisorContext) {
        check(request.helperSupport != null && helperContext == null)
        helperContext = context
    }

    internal val helperAdmission: TrustedHelperAdmission? = request.helperSupport?.let { support ->
        TrustedHelperAdmission.fromChecked(support, checkNotNull(helperBaseline))
    }
    private val adapter = request.identity.contextsFor(checked, snapshot)

    fun revalidate(
        candidate: CheckedBootstrapRequest,
        candidateSnapshot: io.mazewall.platform.engine.RuntimeSnapshot,
    ): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.NativeStackContexts> {
        if (!candidate.identity.isSameRawIdentity(request.identity) ||
            candidateSnapshot !== snapshot ||
            candidate.path.fileSystem !== java.nio.file.FileSystems
            .getDefault() ||
            candidate.path != request.path
        ) {
            return io.mazewall.platform.engine.LiveSetup.Refused(
                io.mazewall.platform.engine
                    .LiveFailure(io.mazewall.platform.engine.LiveFailureStatus.Unsupported, io.mazewall.platform.engine.LiveFailureReason.RuntimeMismatch),
            )
        }
        return when (val result = request.identity.revalidate(checked, snapshot)) {
            is RealNativeStackContexts.BootstrapResult.Checked -> {
                check(result === checked)
                io.mazewall.platform.engine.LiveSetup
                    .Ready(adapter)
            }
            is RealNativeStackContexts.BootstrapResult.Refused ->
                io.mazewall.platform.engine.LiveSetup
                .Refused(result.failure)
        }
    }
}

internal fun newCheckedRuntimeOwner(
    path: Path,
    identity: LiveDeploymentHandle,
): io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner =
    io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner
    .createChecked(CheckedBootstrapRequest(path, identity))

internal fun newCheckedRuntimeOwner(
    path: Path,
    identity: LiveDeploymentHandle,
    support: TrustedHelperSupport,
): io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner =
    io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner
        .createChecked(CheckedBootstrapRequest(path, identity, support))

private const val MAX_CAPTURE_OWNERS = 512
private const val MAX_CAPTURE_METHODS = 4096
private const val MAX_CAPTURE_CORRIDORS = 128
private const val MAX_CAPTURE_CORRIDOR_LENGTH = 128

private val noAfterReserve: (io.mazewall.platform.engine.InstallationOwner) -> Unit = {}
private val noBeforePublish: (LiveSetup.Ready<io.mazewall.enforcer.api.execution.PreparedStackScoping>) -> Unit = {}

internal class CaptureInputs(
    val identity: LiveDeploymentHandle,
    val artifact: ReviewedOperationArtifact,
    val limits: DomainLimits,
    val resources: PreparedOperationResources,
    val owners: List<Class<*>>,
    val methods: List<java.lang.reflect.Executable>,
    val corridors: List<List<java.lang.reflect.Executable>>,
    val handlers: Map<io.mazewall.platform.syscall.Syscall, io.mazewall.enforcer.api.ScopingHandler>,
    val corridorAccesses: List<LiveCorridorAccess> = corridors.map { LiveCorridorAccess.READ },
) {
    private val worker = artifact.document.policy as? io.mazewall.enforcer.api.CanonicalPolicyArtifact.Worker
        ?: throw IllegalArgumentException("Live capture requires a worker policy")
    val definition = worker.policy.definition.frozenCopy()
    val canonicalJson = worker.toJson()
    var helperAdmission: TrustedHelperAdmission? = null
    var helperContext: io.mazewall.enforcer.internal.supervisor.SupervisorContext? = null
    val routes: Set<io.mazewall.platform.syscall.Syscall> = identity
        .routeSubset
        .map { route ->
            resolveCheckedRoute(
                route,
                io.mazewall.platform.syscall.Arch
                    .current(),
            )
        }.toSet()
}

internal class OwnedStackScopingBootstrap private constructor(
    private val runtime: ManagedRuntime,
    private val preparation: io.mazewall.enforcer.internal.execution.ScopingPreparation,
    private val inputs: CaptureInputs,
    internal val staging: io.mazewall.platform.engine.InstallationOwner,
    internal val enrollment: io.mazewall.platform.engine.Enrollment,
    internal val sealed: io.mazewall.platform.engine.InstallationOwner,
) {
    private val enrolledMethodsByToken: Map<io.mazewall.platform.engine.MethodToken, io.mazewall.platform.engine.EnrolledMethod> =
        buildMap(enrollment.methods.size) {
            val duplicates = HashSet<io.mazewall.platform.engine.MethodToken>()
            for (method in enrollment.methods) {
                if (method.token in duplicates) continue
                val previous = put(method.token, method)
                if (previous != null) {
                    remove(method.token)
                    duplicates.add(method.token)
                }
            }
        }

    internal val artifact: ReviewedOperationArtifact get() = inputs.artifact
    internal val limits: DomainLimits get() = inputs.limits
    internal val resources: PreparedOperationResources get() = inputs.resources
    internal val runtimeForTest: ManagedRuntime get() = runtime
    internal val inputsForTest: CaptureInputs get() = inputs
    internal val helperAdmission: TrustedHelperAdmission? = inputs.helperAdmission
    internal val helperContext: io.mazewall.enforcer.internal.supervisor.SupervisorContext? = inputs.helperContext
    internal val canonicalJson: String get() = inputs.canonicalJson
    internal val routes: Set<io.mazewall.platform.syscall.Syscall> get() = inputs.routes

    internal fun narrowWithHandler(
        syscall: io.mazewall.platform.syscall.Syscall,
        tid: io.mazewall.platform.lifecycle.Tid,
        rawPath: String,
        openFlags: Int,
        snapshot: io.mazewall.platform.engine.LiveSnapshot,
    ): Boolean {
        val handler = inputs.handlers[syscall] ?: return true
        val stack = if (snapshot.task.worker.owner === sealed && snapshot.task.worker.enrollment === enrollment) {
            projectStack(snapshot.frames)
        } else {
            null
        }
        if (stack == null) return false
        val args: List<Any> = if (syscall == io.mazewall.platform.syscall.Syscall.OPEN) {
            listOf(rawPath, openFlags.toLong())
        } else {
            listOf(NativeConstants.AT_FDCWD.toLong(), rawPath, openFlags.toLong())
        }
        return try {
            handler(tid.value, args, stack)
        } catch (_: IllegalStateException) {
            false
        } catch (_: IllegalArgumentException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    private fun projectStack(frames: List<io.mazewall.platform.engine.LiveFrame>): List<StackTraceElement>? {
        val stack = ArrayList<StackTraceElement>(frames.size)
        for (frame in frames) {
            val enrolled = enrolledMethodsByToken[frame.method] ?: return null
            stack.add(StackTraceElement(enrolled.identity.declaringClass.name, enrolled.name, null, -1))
        }
        return java.util.List.copyOf(stack)
    }

    internal fun matchesObservation(snapshot: io.mazewall.platform.engine.LiveSnapshot): Boolean = corridorAccessesFor(snapshot).isNotEmpty()

    internal fun corridorAccessesFor(snapshot: io.mazewall.platform.engine.LiveSnapshot): Set<LiveCorridorAccess> {
        if (snapshot.task.worker.owner !== sealed || snapshot.task.worker.enrollment !== enrollment) return emptySet()
        val (expectedOwner, expectedName) = when (snapshot.binding) {
            io.mazewall.platform.engine.LiveBinding.Open0 -> "sun.nio.fs.UnixNativeDispatcher" to "open0"
            io.mazewall.platform.engine.LiveBinding.Openat0 -> "sun.nio.fs.UnixNativeDispatcher" to "openat0"
            io.mazewall.platform.engine.LiveBinding.FisOpen0 -> "java.io.FileInputStream" to "open0"
            io.mazewall.platform.engine.LiveBinding.FosOpen0 -> "java.io.FileOutputStream" to "open0"
            io.mazewall.platform.engine.LiveBinding.RafOpen0 -> "java.io.RandomAccessFile" to "open0"
        }
        val identities = snapshot.frames.map { frame -> enrolledMethodsByToken[frame.method]?.identity ?: return emptySet() }
        val accesses = LinkedHashSet<LiveCorridorAccess>(2)
        inputs.corridors.forEachIndexed { index, corridor ->
            val first = corridor.first()
            if (first.declaringClass.name == expectedOwner &&
                first.name == expectedName &&
                identities.size >= corridor.size &&
                identities.take(corridor.size) == corridor
            ) {
                accesses.add(inputs.corridorAccesses[index])
            }
        }
        return accesses
    }

    internal fun matchesClaim(
        runtime: ManagedRuntime,
        policy: io.mazewall.enforcer.api.PolicyDefinition<*>,
        limits: DomainLimits,
        native: io.mazewall.platform.engine.RuntimeSnapshot,
    ): Boolean =
        this.runtime === runtime &&
        inputs.definition == policy &&
        inputs.limits == limits &&
        inputs.resources.native.engineIdentity === native.engineIdentity

    internal fun planScoping(policy: io.mazewall.enforcer.api.PolicyDefinition<*>): io.mazewall.enforcer.api.PolicyDefinition<*> {
        require(policy == inputs.definition) { "Live policy differs from captured policy" }
        require(inputs.routes.all { policy.isSyscallAllowed(it) }) { "Static policy denies reviewed route" }
        require(
            policy.defaultAction != io.mazewall.platform.syscall.SeccompAction.ACT_NOTIFY &&
            policy.syscallActions.all { (syscall, action) -> action != io.mazewall.platform.syscall.SeccompAction.ACT_NOTIFY || syscall in inputs.routes },
        ) { "Unrelated notification is not supported" }
        val denied =
            setOf(
                io.mazewall.platform.syscall.Syscall.OPEN,
                io.mazewall.platform.syscall.Syscall.OPENAT,
                io.mazewall.platform.syscall.Syscall.OPENAT2,
                io.mazewall.platform.syscall.Syscall.CREAT,
            ) - inputs.routes
        val actions = policy.syscallActions.toMutableMap()
        for (route in denied) {
            val existing = actions[route] ?: policy.defaultAction
            actions[route] = existing.stricter(
                io.mazewall.platform.syscall.SeccompAction
                .ACT_ERRNO(),
            )
        }
        for (route in inputs.routes) actions[route] = io.mazewall.platform.syscall.SeccompAction.ACT_NOTIFY
        return policy.copy(syscallActions = java.util.Map.copyOf(actions))
    }

    internal fun ownsRetainedShell(shell: io.mazewall.landlock.PreparedLandlock): Boolean = shell.matchesRetained(inputs.resources.resources, preparation.environment)

    internal fun reserveLiveWorker(
        domain: io.mazewall.enforcer.internal.execution.OwnedDomain,
        slot: io.mazewall.enforcer.internal.execution.LiveWorkerSlot,
    ) = runtime.liveWorkerAdmission.reserve(preparation, this, domain, slot)

    internal fun close() = runtime.closeScopingPreparation(preparation)

    companion object {
        internal fun prepare(
            runtime: ManagedRuntime,
            artifact: ReviewedOperationArtifact,
            limits: DomainLimits,
            resources: PreparedOperationResources,
            agentArtifact: Path,
            identity: LiveDeploymentHandle,
            owners: List<Class<*>>,
            methods: List<java.lang.reflect.Executable>,
            corridors: List<List<java.lang.reflect.Executable>>,
            scopingPolicy: StacktraceScopingPolicy = DefaultStacktraceScopingPolicy,
            corridorAccesses: List<LiveCorridorAccess> = corridors.map { LiveCorridorAccess.READ },
        ): LiveSetup<io.mazewall.enforcer.api.execution.PreparedStackScoping> {
            requireSupportedLiveArchitecture()
            val checked = runtime.checkedOperations
            if (checked != null) {
                val request = CheckedBootstrapRequest(agentArtifact, identity)
                return prepareChecked(
                    runtime,
                    artifact,
                    limits,
                    resources,
                    request,
                    owners,
                    methods,
                    corridors,
                    scopingPolicy,
                    CheckedObservations({}, {}, {}, {}),
                    corridorAccesses,
                )
            }
            val preparation = runtime.admitScopingPreparation()
            var delegated = false
            val (inputs, contexts) = ResourceRetirement.runWithCleanup(
                action = {
                    val captured = captureInputs(identity, artifact, limits, resources, owners, methods, corridors, scopingPolicy, corridorAccesses)
                    require(resources.allowExecutableMappings == runtime.allowExecutableMappings) { "Resource executableMappings differs from owner" }
                    require(resources.native.engineIdentity === preparation.environment.native.engineIdentity) { "Resources belong to a different native runtime" }
                    captured to identity.bootstrap(agentArtifact, preparation.environment.native).also { delegated = true }
                },
                cleanup = {
                    if (!delegated) attempt { runtime.abandonScopingPreparation(preparation, failure) }
                },
            )
            return captureAdmitted(runtime, preparation, inputs, contexts, noAfterReserve, noBeforePublish)
        }

        internal fun prepareCheckedForTest(
            runtime: ManagedRuntime,
            artifact: ReviewedOperationArtifact,
            limits: DomainLimits,
            resources: PreparedOperationResources,
            request: CheckedBootstrapRequest,
            owners: List<Class<*>>,
            methods: List<java.lang.reflect.Executable>,
            corridors: List<List<java.lang.reflect.Executable>>,
            scopingPolicy: StacktraceScopingPolicy,
            observations: CheckedObservations,
        ): LiveSetup<io.mazewall.enforcer.api.execution.PreparedStackScoping> = prepareChecked(runtime, artifact, limits, resources, request, owners, methods, corridors, scopingPolicy, observations)

        private fun prepareChecked(
            runtime: ManagedRuntime,
            artifact: ReviewedOperationArtifact,
            limits: DomainLimits,
            resources: PreparedOperationResources,
            request: CheckedBootstrapRequest,
            owners: List<Class<*>>,
            methods: List<java.lang.reflect.Executable>,
            corridors: List<List<java.lang.reflect.Executable>>,
            scopingPolicy: StacktraceScopingPolicy,
            observations: CheckedObservations,
            corridorAccesses: List<LiveCorridorAccess> = corridors.map { LiveCorridorAccess.READ },
        ): LiveSetup<io.mazewall.enforcer.api.execution.PreparedStackScoping> {
            val preparation = runtime.admitScopingPreparation()
            var reservedReady = false
            var capturedInputs: CaptureInputs? = null
            val reserved = ResourceRetirement.runWithCleanup(
                action = {
                    val inputs = captureInputs(request.identity, artifact, limits, resources, owners, methods, corridors, scopingPolicy, corridorAccesses)
                    capturedInputs = inputs
                    require(resources.allowExecutableMappings == runtime.allowExecutableMappings) { "Resource executableMappings differs from owner" }
                    require(resources.native.engineIdentity === preparation.environment.native.engineIdentity) { "Resources belong to a different native runtime" }
                    inputs.helperAdmission = checkNotNull(runtime.checkedOperations).helperAdmission()
                    inputs.helperContext = checkNotNull(runtime.checkedOperations).helperContext()
                    checkNotNull(
                        runtime.checkedOperations,
                    ).reserve(preparation, request, WorkerCapacity(inputs.limits.workers), observations.beforeClaim, observations.afterClaim).also {
                        reservedReady = it is LiveSetup.Ready
                    }
                },
                cleanup = {
                    if (!reservedReady) {
                        attempt { checkNotNull(runtime.checkedOperations).abandon(preparation, failure, observations.beforeNotification) }
                    }
                },
            )
            return when (reserved) {
                is LiveSetup.Refused -> reserved
                is LiveSetup.Ready ->
                    captureCheckedAdmitted(runtime, preparation, checkNotNull(capturedInputs), reserved, observations.afterReserve, observations.beforeNotification)
            }
        }

        internal fun captureInputs(
            identity: LiveDeploymentHandle,
            artifact: ReviewedOperationArtifact,
            limits: DomainLimits,
            resources: PreparedOperationResources,
            owners: List<Class<*>>,
            methods: List<java.lang.reflect.Executable>,
            corridors: List<List<java.lang.reflect.Executable>>,
            scopingPolicy: StacktraceScopingPolicy,
            corridorAccesses: List<LiveCorridorAccess> = corridors.map { LiveCorridorAccess.READ },
        ): CaptureInputs {
            require(corridorAccesses.size == corridors.size) { "corridorAccesses length must match corridors length" }
            val captured = CaptureInputs(
                identity,
                artifact,
                limits,
                resources,
                java.util.List.copyOf(owners),
                java.util.List.copyOf(methods),
                java.util.List.copyOf(corridors.map { java.util.List.copyOf(it) }),
                java.util.Map.copyOf(scopingPolicy.handlers),
                java.util.List.copyOf(corridorAccesses),
            )
            validateCaptureMembership(captured)
            validateCaptureRoutes(captured)
            validateCapturePolicy(captured)
            return captured
        }

        private fun validateCaptureRoutes(captured: CaptureInputs) {
            val entry = resolveCaptureEntry(captured)
            val dispatcher = Class.forName("sun.nio.fs.UnixNativeDispatcher", false, null)
            val boundaries = captured.routes.associateWith { route ->
                val name = if (route == io.mazewall.platform.syscall.Syscall.OPEN) "open0" else "openat0"
                val desc = if (route == io.mazewall.platform.syscall.Syscall.OPEN) "(JII)I" else "(IJII)I"
                captured.methods.filterIsInstance<java.lang.reflect.Method>().singleOrNull { method ->
                    method.declaringClass === dispatcher &&
                        method.name == name &&
                        java.lang.reflect.Modifier
                            .isNative(method.modifiers) &&
                        java.lang.reflect.Modifier
                            .isStatic(method.modifiers) &&
                        java.lang.invoke.MethodType
                            .methodType(method.returnType, method.parameterTypes.toList())
                            .toMethodDescriptorString() == desc
                } ?: throw IllegalArgumentException("Reviewed route boundary is not uniquely enrolled")
            }
            val javaIoBoundaries =
                listOf(
                    Triple(java.io.FileInputStream::class.java, "open0", "(Ljava/lang/String;)V"),
                    Triple(java.io.FileOutputStream::class.java, "open0", "(Ljava/lang/String;Z)V"),
                    Triple(java.io.RandomAccessFile::class.java, "open0", "(Ljava/lang/String;I)V"),
                ).mapNotNull { (cls, name, desc) ->
                    captured.methods.filterIsInstance<java.lang.reflect.Method>().singleOrNull { method ->
                        method.declaringClass === cls &&
                            method.name == name &&
                            java.lang.reflect.Modifier
                                .isNative(method.modifiers) &&
                            !java.lang.reflect.Modifier
                                .isStatic(method.modifiers) &&
                            java.lang.invoke.MethodType
                                .methodType(method.returnType, method.parameterTypes.toList())
                                .toMethodDescriptorString() == desc
                    }
                }
            val allAllowedBoundaries = boundaries.values + javaIoBoundaries
            require(captured.corridors.all { corridor -> corridor.last() == entry && allAllowedBoundaries.any { it == corridor.first() } }) {
                "Corridor endpoints do not match reviewed binding"
            }
            require(boundaries.values.all { boundary -> captured.corridors.any { it.first() == boundary } }) { "Reviewed route has no corridor" }
            val expectedBindings = captured.routes.map { if (it == io.mazewall.platform.syscall.Syscall.OPEN) 1 else 2 }.toSet()
            val selectedBindings = captured.identity.bindingIndices
            require(selectedBindings.size == selectedBindings.distinct().size && selectedBindings.toSet().containsAll(expectedBindings)) { "Identity bindings do not match reviewed routes" }
            require(captured.handlers.keys.all { it in captured.routes }) { "Handlers must be limited to reviewed routes" }
        }

        private fun resolveCaptureEntry(captured: CaptureInputs): java.lang.reflect.Method {
            val descriptor = when (captured.artifact.binding.adapter) {
                io.mazewall.enforcer.api.OperationAdapter.CALLABLE ->
                    captured.artifact.binding.adapterIdentity
                    .getValue("entryPoint")
                io.mazewall.enforcer.api.OperationAdapter.SPRING_METHOD ->
                    captured.artifact.binding.adapterIdentity
                    .getValue("methodDescriptor")
            }
            return captured.methods.filterIsInstance<java.lang.reflect.Method>().singleOrNull { method ->
                method.declaringClass.isAssignableFrom(captured.resources.implementationClass) &&
                    method.name +
                        java.lang.invoke.MethodType
                        .methodType(method.returnType, method.parameterTypes.toList())
                        .toMethodDescriptorString() == descriptor
            } ?: throw IllegalArgumentException("Reviewed entry is not uniquely enrolled")
        }

        private fun validateCapturePolicy(captured: CaptureInputs) {
            val worker = captured.artifact.document.policy as? io.mazewall.enforcer.api.CanonicalPolicyArtifact.Worker
                ?: throw IllegalArgumentException("Live capture requires a worker policy")
            for (route in captured.routes) {
                val definition = worker.policy.definition
                val action = definition.syscallActions[route] ?: definition.defaultAction
                require(action == io.mazewall.platform.syscall.SeccompAction.ACT_ALLOW) { "Static policy denies reviewed route: $route" }
            }
        }

        private fun validateCaptureMembership(captured: CaptureInputs) {
            val worker = captured.artifact.document.policy as? io.mazewall.enforcer.api.CanonicalPolicyArtifact.Worker
                ?: throw IllegalArgumentException("Live capture requires a worker policy")
            require(worker.allowExecutableMappings == captured.resources.allowExecutableMappings) { "Reviewed executableMappings differs from resources" }
            require(captured.routes.isNotEmpty()) { "Live capture requires a route" }
            require(captured.owners.isNotEmpty() && captured.owners.size <= MAX_CAPTURE_OWNERS && captured.owners.distinct().size == captured.owners.size) { "Invalid class membership" }
            require(captured.methods.isNotEmpty() && captured.methods.size <= MAX_CAPTURE_METHODS && captured.methods.distinct().size == captured.methods.size) { "Invalid method membership" }
            require(captured.methods.all { method -> captured.owners.any { it === method.declaringClass } }) { "Method class is not enrolled" }
            require(
                captured.corridors.isNotEmpty() &&
                captured.corridors.size <= MAX_CAPTURE_CORRIDORS &&
                captured.corridors.all {
                it.isNotEmpty() && it.size <= MAX_CAPTURE_CORRIDOR_LENGTH
            },
            ) { "Invalid capture corridors" }
            require(captured.corridors.flatten().all { member -> member in captured.methods }) { "Corridor member is not enrolled" }
        }

        private fun validateEnrollment(
            enrollment: io.mazewall.platform.engine.Enrollment,
            staging: io.mazewall.platform.engine.InstallationOwner,
            inputs: CaptureInputs,
        ) {
                require(enrollment.owner === staging)
                require(
                    enrollment.classes.size == inputs.owners.size &&
                    enrollment.classes.indices.all {
                    enrollment.classes[it].identity === inputs.owners[it]
                },
                ) { "Enrollment classes differ from captured identities" }
                require(
                    enrollment.methods.size == inputs.methods.size &&
                    enrollment.methods.indices.all { index ->
                    val enrolled = enrollment.methods[index]
                    val actual = inputs.methods[index]
                    val returnType = if (actual is java.lang.reflect.Method) actual.returnType else Void.TYPE
                    val name = if (actual is java.lang.reflect.Method) actual.name else "<init>"
                    enrolled.identity === actual &&
                        enrolled.name == name &&
                        enrolled.modifiers == actual.modifiers &&
                        enrolled.descriptor == java.lang.invoke.MethodType
                            .methodType(returnType, actual.parameterTypes.toList())
                            .toMethodDescriptorString()
                },
                ) { "Enrollment methods differ from captured identities" }
        }

        private fun validateStaging(
            staging: io.mazewall.platform.engine.InstallationOwner,
            contexts: io.mazewall.platform.engine.NativeStackContexts,
            inputs: CaptureInputs,
        ) {
            require(
                staging.capability === contexts &&
                    staging.capacity == WorkerCapacity(inputs.limits.workers) &&
                    staging.state === io.mazewall.platform.engine.InstallationState.Staging,
            ) { "Reserve owner does not match the captured capability and capacity" }
        }

        private fun validateSealed(
            staging: io.mazewall.platform.engine.InstallationOwner,
            enrollment: io.mazewall.platform.engine.Enrollment,
            sealed: io.mazewall.platform.engine.InstallationOwner,
        ) {
            require(
                (sealed.state as? io.mazewall.platform.engine.InstallationState.Sealed)?.enrollment === enrollment &&
                    sealed.capability === staging.capability &&
                    sealed.process == staging.process &&
                    sealed.installation == staging.installation &&
                    sealed.capacity == staging.capacity,
            ) { "Sealed owner differs from the original installation" }
        }

        private fun captureAdmitted(
            runtime: ManagedRuntime,
            preparation: io.mazewall.enforcer.internal.execution.ScopingPreparation,
            inputs: CaptureInputs,
            contexts: io.mazewall.platform.engine.NativeStackContexts,
            afterReserve: (io.mazewall.platform.engine.InstallationOwner) -> Unit,
            beforePublish: (LiveSetup.Ready<io.mazewall.enforcer.api.execution.PreparedStackScoping>) -> Unit,
        ): LiveSetup<io.mazewall.enforcer.api.execution.PreparedStackScoping> {
            var owner: io.mazewall.platform.engine.InstallationOwner? = null
            var published = false
            return ResourceRetirement.runWithCleanup(
                action = {
                    val reserved = contexts.reserve(WorkerCapacity(inputs.limits.workers))
                    when (reserved) {
                        is LiveSetup.Refused -> reserved
                        is LiveSetup.Ready -> {
                            val staging = reserved.value.also { owner = it }
                            captureAdmittedReady(runtime, preparation, inputs, contexts, staging, afterReserve, beforePublish).also {
                                published = it is LiveSetup.Ready
                            }
                        }
                    }
                },
                cleanup = {
                    if (!published) {
                        owner?.let { attached -> attempt { runtime.attachScopingOwner(preparation, attached) } }
                        attempt { runtime.abandonScopingPreparation(preparation, failure) }
                    }
                },
            )
        }

        private fun captureAdmittedReady(
            runtime: ManagedRuntime,
            preparation: io.mazewall.enforcer.internal.execution.ScopingPreparation,
            inputs: CaptureInputs,
            contexts: io.mazewall.platform.engine.NativeStackContexts,
            staging: io.mazewall.platform.engine.InstallationOwner,
            afterReserve: (io.mazewall.platform.engine.InstallationOwner) -> Unit,
            beforePublish: (LiveSetup.Ready<io.mazewall.enforcer.api.execution.PreparedStackScoping>) -> Unit,
        ): LiveSetup<io.mazewall.enforcer.api.execution.PreparedStackScoping> {
            validateStaging(staging, contexts, inputs)
            afterReserve(staging)
            runtime.attachScopingOwner(preparation, staging)
            return enrollSealAndPublish(runtime, preparation, inputs, staging, beforePublish)
        }

        private fun enrollSealAndPublish(
            runtime: ManagedRuntime,
            preparation: io.mazewall.enforcer.internal.execution.ScopingPreparation,
            inputs: CaptureInputs,
            staging: io.mazewall.platform.engine.InstallationOwner,
            beforePublish: (LiveSetup.Ready<io.mazewall.enforcer.api.execution.PreparedStackScoping>) -> Unit,
        ): LiveSetup<io.mazewall.enforcer.api.execution.PreparedStackScoping> {
            val enrollment = when (val result = staging.capability.enroll(staging, inputs.owners, inputs.methods)) {
                is LiveSetup.Ready -> result.value
                is LiveSetup.Refused -> return result
            }
            validateEnrollment(enrollment, staging, inputs)
            val _ = runtime.attachScopingEnrollment(preparation, enrollment)
            val sealed = when (val result = staging.capability.seal(staging, enrollment)) {
                is LiveSetup.Ready -> result.value
                is LiveSetup.Refused -> return result
            }
            validateSealed(staging, enrollment, sealed)
            val _ = runtime.attachSealedScopingOwner(preparation, sealed)
            val bootstrap = OwnedStackScopingBootstrap(runtime, preparation, inputs, staging, enrollment, sealed)

            @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] PreparedStackScoping ownership transfers via LiveSetup.Ready to the caller/ManagedRuntime.
            val ready = LiveSetup.Ready(
                io.mazewall.enforcer.api.execution
                    .PreparedStackScoping(bootstrap),
            )
            val frozen = io.mazewall.enforcer.internal.execution.FrozenStackScoping
                .Live(bootstrap)
            val _ = runtime.attachScopingCapture(preparation, sealed, frozen, ready)
            val readyState = io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready(
                owner = staging,
                enrollment = enrollment,
                sealed = sealed,
                resources = inputs.resources,
                frozen = frozen,
                result = ready,
            )
            beforePublish(ready)
            return if (runtime.publishScopingPreparation(preparation, readyState)) {
                ready
            } else {
                LiveSetup.Refused(
                    io.mazewall.platform.engine.LiveFailure(
                        io.mazewall.platform.engine.LiveFailureStatus.Stale,
                        io.mazewall.platform.engine.LiveFailureReason.Shutdown,
                    ),
                )
            }
        }

        private fun captureCheckedAdmitted(
            runtime: ManagedRuntime,
            preparation: io.mazewall.enforcer.internal.execution.ScopingPreparation,
            inputs: CaptureInputs,
            reserved: LiveSetup<io.mazewall.platform.engine.InstallationOwner>,
            afterReserve: () -> Unit,
            beforeConstructionNotification: () -> Unit,
        ): LiveSetup<io.mazewall.enforcer.api.execution.PreparedStackScoping> {
            var owner: io.mazewall.platform.engine.InstallationOwner? = null
            var attached = false
            var attachmentAttempted = false
            var published = false
            return ResourceRetirement.runWithCleanup(
                action = {
                    val staging = when (reserved) {
                        is LiveSetup.Refused -> return@runWithCleanup reserved
                        is LiveSetup.Ready -> reserved.value
                    }
                    owner = staging
                    validateStaging(staging, staging.capability, inputs)
                    afterReserve()
                    attachmentAttempted = true
                    runtime.attachScopingOwner(preparation, staging)
                    attached = true
                    enrollSealAndPublish(runtime, preparation, inputs, staging, noBeforePublish).also {
                        published = it is LiveSetup.Ready
                    }
                },
                cleanup = {
                    if (!published) {
                        val primaryFailure = failure
                        if (!attached && !attachmentAttempted) {
                            owner?.let { attempt { runtime.attachScopingOwner(preparation, it) } }
                        }
                        attempt {
                            checkNotNull(runtime.checkedOperations).abandon(preparation, primaryFailure ?: failure, beforeConstructionNotification)
                        }
                    }
                },
            )
        }
    }
}
