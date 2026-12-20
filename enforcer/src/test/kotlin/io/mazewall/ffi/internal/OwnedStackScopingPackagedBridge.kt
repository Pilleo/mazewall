package io.mazewall.ffi.internal

import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.DrainReport
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.api.execution.PreparedStackScoping
import io.mazewall.enforcer.internal.execution.CanonicalAcquisition
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapRequest
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import io.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import io.mazewall.ffi.enforcer.internal.newCheckedRuntimeOwner
import io.mazewall.ffi.enforcer.internal.prepareOwnedStackScoping
import io.mazewall.platform.engine.LiveCompletion
import io.mazewall.platform.engine.LiveFailureStatus
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.LiveSetup.Refused
import io.mazewall.platform.engine.WorkerCapacity
import io.mazewall.platform.engine.WorkerOwner
import io.mazewall.platform.process.ProcessLauncher
import java.io.File
import java.lang.reflect.Executable
import java.lang.reflect.InvocationTargetException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal object OwnedStackScopingPackagedBridge {
    internal data class HelperArguments(
        val manifest: Path,
        val applicationRoot: Path,
    )

    internal fun parseHelperArguments(args: Array<String>): HelperArguments {
        val mode = args.firstOrNull()
        require(args.size == 3 && (mode == "protected-canonical-helper" || mode == "t4-history-helper")) {
            "Expected helper mode, manifest and application root"
        }
        val manifest = Path.of(args[1])
        val applicationRoot = Path.of(args[2])
        require(manifest.isAbsolute && manifest == manifest.normalize() && Files.isRegularFile(manifest) && manifest.toRealPath() == manifest) {
            "Helper support manifest must be an exact regular file"
        }
        require(applicationRoot.isAbsolute && applicationRoot == applicationRoot.normalize() && Files.isDirectory(applicationRoot) && applicationRoot.toRealPath() == applicationRoot) {
            "Helper application root must be an exact directory"
        }
        return HelperArguments(manifest, applicationRoot)
    }

    private data class OriginalHelperObservation(
        val protocol: CanonicalAcquisition,
        val manager: SupervisorDaemonManager,
        val context: SupervisorContext,
        val view: HelperSecurityObservation.RetirementView,
    )

    private class PackagedRunState {
        var transferred: Boolean = false
        var producerEntered: Boolean = false
        var drainAttempted: Boolean = false
        var settled: Boolean = false
        var completedHistoryCheck: Boolean = false
        var runtime: ManagedRuntime? = null
        var originalHelper: OriginalHelperObservation? = null
        var b6Failure: Throwable? = null
        var stopper: Thread? = null
        var primary: Throwable? = null
    }

    private data class FrontierRequest(
        val mode: String,
        val token: String,
        val owner: ManagedRuntimeAcquisitionOwner,
        val runtime: ManagedRuntime,
        val artifact: ReviewedOperationArtifact,
        val limits: DomainLimits,
        val resources: PreparedOperationResources,
        val agent: Path,
        val identity: LiveStackBootstrap.LiveDeploymentIdentity,
        val owners: List<Class<*>>,
        val methods: List<Executable>,
        val corridors: List<List<Executable>>,
    )

    private class FrontierSync(
        private val mode: String,
        private val runtime: ManagedRuntime,
    ) {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val afterReserveCalls = AtomicInteger()
        val outcome = AtomicReference<Any>()
        val failure = AtomicReference<Throwable>()
        val observedRawOwner = AtomicReference<Any>()
        val fatal = LinkageError("controlled observer failure")
        val earlier = IllegalStateException("controlled construction failure")

        fun pause() {
            entered.countDown()
            check(release.await(10, TimeUnit.SECONDS)) { "frontier release timed out" }
        }

        fun preparation(): Any = checkNotNull((observedField(runtime, "shared") as ManagedRuntime.RuntimeState).scoping.preparation)

        val beforeClaim: () -> Unit = { if (mode == "before-claim") pause() }

        val afterClaim: () -> Unit = {
            if (mode == "after-claim") pause()
            if (mode == "reenter-abandon") {
                runtime.abandonScopingPreparation(preparation() as ScopingPreparation, null)
            }
        }

        val afterReserve: () -> Unit = {
            afterReserveCalls.incrementAndGet()
            observedRawOwner.set(checkNotNull((observedField(runtime, "shared") as ManagedRuntime.RuntimeState).scoping.checkedRawOwner))
            if (mode == "after-reserve-fatal") throw fatal
            if (mode == "notification-fatal") throw earlier
            if (mode == "old-abandon-after-reserve") {
                runtime.abandonScopingPreparation(preparation() as ScopingPreparation, null)
            }
        }

        val beforeNotification: () -> Unit = { if (mode == "notification-fatal") throw fatal }
    }

    internal fun parseHelperSupport(lines: List<String>): List<ReviewedHelperSupport> {
        require(lines.size in 1..64) { "Expected 1..64 reviewed support entries" }
        val entries = lines.map { line ->
            val fields = line.split('\t')
            require(fields.size == 2 && fields[0].matches(Regex("[a-f0-9]{64}"))) { "Malformed support entry" }
            val path = Path.of(fields[1])
            require(path.isAbsolute && path == path.normalize() && Files.isRegularFile(path) && path.toRealPath() == path) {
                "Support must be an exact regular file"
            }
            ReviewedHelperSupport(path, fields[0])
        }
        require(entries.map { it.path }.distinct().size == entries.size) { "Duplicate support entry" }
        return java.util.List.copyOf(entries)
    }

    @JvmStatic
    fun run(args: Array<String>) {
        val requestedMode = args.firstOrNull()
        val helperArguments =
            if (requestedMode == "protected-canonical-helper" || requestedMode == "t4-history-helper") {
                parseHelperArguments(args)
            } else {
                null
            }
        val mode = if (helperArguments != null) checkNotNull(requestedMode) else args.singleOrNull() ?: "valid"
        when {
            mode == "canonical-request-validation" -> canonicalRequestValidation()
            isProtectedOwnerMode(mode) -> protectedOwner(mode) { prepareOpenatFixture() }
            mode == "t4-history-helper" -> t4HistoryHelper(checkNotNull(helperArguments))
            mode == "t4" || mode.startsWith("t4-reject-") -> checkedFixture(mode)
            mode == "protected-producer" || mode == "protected-producer-measure" || mode.startsWith("protected-canonical") ->
                protectedProducer(
                    mode == "protected-producer-measure" || mode == "protected-canonical-measure",
                    mode.startsWith("protected-canonical"),
                    mode,
                    helperArguments,
                )
            mode == "producer" -> producerRefusal()
            else -> runManagedLayoutCheck(mode)
        }
    }

    private fun isProtectedOwnerMode(mode: String): Boolean =
        mode == "protected-owner" ||
            mode == "protected-checked" ||
            mode == "protected-no-setup" ||
            mode == "protected-measure" ||
            mode == "protected-absent" ||
            mode.startsWith("protected-reject-")

    private fun runManagedLayoutCheck(mode: String) {
        val (identity, classpath) = buildManagedLayoutIdentity(mode)
        val type = LiveStackBootstrap::class.java
        val method = if (mode == "production") {
            type.getDeclaredMethod("deploymentInputs", LiveStackBootstrap.LiveDeploymentIdentity::class.java, Int::class.javaPrimitiveType)
        } else {
            type.getDeclaredMethod("checkManagedLayout", LiveStackBootstrap.LiveDeploymentIdentity::class.java, Map::class.java, List::class.java)
        }.apply { isAccessible = true }
        try {
            if (mode == "production") {
                method.invoke(null, identity, 0)
            } else {
                method.invoke(null, identity, identity.artifacts().associateBy { it.role() }, classpath)
            }
            check(mode == "valid") { "expected a managed component refusal" }
            println("MANAGED_COMPONENT_VALID")
        } catch (failure: InvocationTargetException) {
            if (mode == "valid" || failure.cause !is UnsupportedOperationException) throw failure
            println("MANAGED_REJECTED:" + failure.cause?.message)
        }
    }

    private fun prepareOpenatFixture() {
        val fixture = Files.createTempFile("managed-t4-openat-", ".txt")
        var primary: Throwable? = null
        try {
            Files.writeString(fixture, "actual JNI enrollment fixture")
            check(Files.readString(fixture) == "actual JNI enrollment fixture")
            val dispatcher = Class.forName("sun.nio.fs.UnixNativeDispatcher")
            val openat = dispatcher.getDeclaredMethod("openat", Int::class.javaPrimitiveType, ByteArray::class.java, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
            val close = dispatcher.getDeclaredMethod("close", Int::class.javaPrimitiveType)
            openat.isAccessible = true
            close.isAccessible = true
            val fd = openat.invoke(null, -100, fixture.toAbsolutePath().toString().toByteArray(Charsets.UTF_8), 0, 0) as Int
            check(fd >= 0)
            close.invoke(null, fd)
            println("MANAGED_T4_OPENAT_PREPARED")
        } catch (failure: Throwable) {
            primary = failure
        }
        primary = deleteOpenatFixtureSafely(fixture, primary)
        primary?.let { throw it }
    }

    private fun deleteOpenatFixtureSafely(
        fixture: Path,
        primary: Throwable?,
    ): Throwable? {
        try {
            Files.delete(fixture)
        } catch (cleanup: Throwable) {
            if (primary == null) throw cleanup
            if (primary !== cleanup) runCatching { primary.addSuppressed(cleanup) }
        }
        return primary
    }

    private fun t4HistoryHelper(helperArguments: HelperArguments) {
        val support = parseHelperSupport(Files.readAllLines(helperArguments.manifest))
        val appRoot = helperArguments.applicationRoot
        require(Files.isDirectory(appRoot))
        println("MANAGED_T4_CHILD_READY")
        check(System.`in`.read() == 71) { "missing parent handoff" }
        val agent = verifyHistoryHelperEnvironment()
        val identity = buildCheckedFixtureIdentity(listOf(2, 257), "t4-history-helper")
        val identityAgent = Path.of(checkNotNull(identity.artifacts().associateBy { it.role() }["agent"]).canonicalPath()).toRealPath()
        check(identityAgent == agent) { "manifest agent does not match -agentpath: $identityAgent vs $agent" }
        val owner = newCheckedRuntimeOwner(
            agent,
            LiveDeploymentHandle.fromRaw(identity),
            TrustedHelperSupport.reviewed(support, HelperSupportLifetime.NoWriters),
        )
        prepareOpenatFixture()
        val setup = buildPackagedWorkloadSetup(appRoot, support)
        val runState = PackagedRunState()
        val stopSync = OwnedStackScopingPackagedBridgeHistoryStopSync()
        val timeout = Duration.ofSeconds(10)
        try {
            runT4HistoryHelperWorkload(owner, identity, agent, setup, runState, stopSync, timeout)
        } catch (failure: Throwable) {
            runState.primary = failure
        }
        runState.primary = teardownT4HistoryHelper(owner, setup.resources, runState, stopSync, timeout)
        runState.primary?.let { throw it }
    }

    private fun verifyHistoryHelperEnvironment(): Path {
        val agent = resolveVmAgentPath()
        val actualClasspath = System.getProperty("java.class.path").split(File.pathSeparator)
        check(actualClasspath.size == 7)
        val identity = buildCheckedFixtureIdentity(listOf(2, 257), "t4-history-helper")
        val producer = Class.forName("io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt", false, ClassLoader.getSystemClassLoader())
        val producerCodeSource = producer.protectionDomain.codeSource.location
        check(Path.of(producerCodeSource.toURI()).toRealPath() == Path.of(actualClasspath[1]).toRealPath())
        val expectedClasspath = identity.orderedClasspath().map { Path.of(it).toRealPath() }
        val actualPaths = actualClasspath.map { Path.of(it).toRealPath() }
        check(expectedClasspath == actualPaths)
        return agent
    }

    private fun runT4HistoryHelperWorkload(
        owner: ManagedRuntimeAcquisitionOwner,
        identity: LiveStackBootstrap.LiveDeploymentIdentity,
        agent: Path,
        setup: OwnedStackScopingPackagedBridgeWorkloadSetup,
        runState: PackagedRunState,
        stopSync: OwnedStackScopingPackagedBridgeHistoryStopSync,
        timeout: Duration,
    ) {
        val actualRuntime = owner.start(timeout, timeout)
        runState.runtime = actualRuntime
        check(owner.ownsRuntime(actualRuntime))
        val helper = captureOriginalHelper(owner)
        runState.originalHelper = helper
        installForwardingHelperLauncher(helper, stopSync)
        val (owners, methods, corridors) = loadOpenAndOpenatCorridors()
        val limits = DomainLimits(1, 1)
        runState.producerEntered = true
        val wrapper = requireReady(
            "history helper producer",
            prepareOwnedStackScoping(
                actualRuntime,
                setup.reviewed,
                limits,
                setup.resources,
                agent,
                LiveDeploymentHandle.fromRaw(identity),
                owners,
                methods,
                corridors,
            ),
        )
        runState.transferred = true
        val bootstrap = observedField(wrapper, "bootstrap")
        check(observedField(bootstrap, "helperContext") === helper.context)
        runState.drainAttempted = true
        val refusal = verifyLiveRefusalAndDrain(actualRuntime, setup.policy, limits, wrapper, setup.resources, helper, timeout)
        runState.settled = true
        println("PROTECTED_MAIN_PRODUCER_B6_REFUSED_ORIGINAL_RETIRED")
        verifyHistoryHelperStopRace(owner, refusal, timeout, stopSync) { runState.stopper = it }
        reportOriginalHelper(helper)
        check(!helper.protocol.helperStarted)
        check(!helper.context.daemonProcess.isAlive)
        runState.completedHistoryCheck = true
        println("T4_HISTORY_HELPER_RETIRED_OK")
    }

    private fun installForwardingHelperLauncher(
        helper: OriginalHelperObservation,
        stopSync: OwnedStackScopingPackagedBridgeHistoryStopSync,
    ) {
        val managerLauncherField = helper.manager.javaClass
            .getDeclaredField("processLauncher")
            .apply { isAccessible = true }
        val originalLauncher = managerLauncherField.get(helper.manager) as ProcessLauncher
        val ownedResources = observedField(helper.manager, "ownedResources")
        val resourcesLauncherField = ownedResources.javaClass.getDeclaredField("launcher").apply { isAccessible = true }
        check(resourcesLauncherField.get(ownedResources) === originalLauncher)
        val forwardingLauncher = object : ProcessLauncher by originalLauncher {
            override fun removeShutdownHook(hook: Thread) {
                val call = stopSync.stops.incrementAndGet()
                if (call == 1) {
                    stopSync.entered.countDown()
                    if (!stopSync.release.await(10, TimeUnit.SECONDS)) {
                        val timeoutFailure = AssertionError("history helper stop release timed out")
                        stopSync.gateFailure.compareAndSet(null, timeoutFailure)
                        throw timeoutFailure
                    }
                }
                originalLauncher.removeShutdownHook(hook)
            }
        }
        managerLauncherField.set(helper.manager, forwardingLauncher)
        resourcesLauncherField.set(ownedResources, forwardingLauncher)
        check(managerLauncherField.get(helper.manager) === forwardingLauncher)
        check(resourcesLauncherField.get(ownedResources) === forwardingLauncher)
    }

    private fun teardownT4HistoryHelper(
        owner: ManagedRuntimeAcquisitionOwner,
        resources: PreparedOperationResources,
        runState: PackagedRunState,
        stopSync: OwnedStackScopingPackagedBridgeHistoryStopSync,
        timeout: Duration,
    ): Throwable? {
        stopSync.entered.countDown()
        stopSync.release.countDown()
        var retirementFailure: Throwable? = null
        var outcome: ManagedRuntimeAcquisitionStatus? = null
        try {
            runState.stopper?.let { thread ->
                if (thread.isAlive) {
                    thread.join(5000)
                    check(!thread.isAlive) { "history helper stopper thread still alive in teardown" }
                }
            }
            if (!runState.completedHistoryCheck) {
                check(!runState.drainAttempted || runState.settled) { "Original drain outcome remains unresolved; no retirement replay" }
                outcome = owner.retire(timeout)
            }
        } catch (failure: Throwable) {
            retirementFailure = failure
        }
        val resourceFailure = cleanupUntransferredResources(runState, outcome, resources)
        return mergePackagedTeardownFailures(runState.primary, retirementFailure, resourceFailure)
    }

    private fun checkedFixture(mode: String) {
        println("MANAGED_T4_CHILD_READY")
        check(System.`in`.read() == 71) { "missing parent handoff" }
        val identity = buildCheckedFixtureIdentity(listOf(2), mode)
        val byRole = identity.artifacts().associateBy { it.role() }
        if (mode != "t4-reject-absent-binding") prepareOpenatFixture()
        val agentPath = Path.of(checkNotNull(byRole["agent"]).canonicalPath())
        val contexts = LiveDeploymentHandle.fromRaw(identity).bootstrap(
            agentPath,
            io.mazewall.platform.engine.LinuxNative
            .snapshot(),
        )
        val reservation = contexts.reserve(WorkerCapacity(1))
        if (mode.startsWith("t4-reject-")) {
            verifyCheckedFixtureRejection(mode, reservation)
            return
        }
        val owner = requireReady("reserve", reservation)
        verifyCheckedFixtureForeignRejections(agentPath, identity, owner)
        val workload = OwnedStackScopingPackagedWorkload::class.java
        val boundary = Class.forName("sun.nio.fs.UnixNativeDispatcher").getDeclaredMethod("open0", Long::class.javaPrimitiveType, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
        val enrollment = requireReady("enroll", contexts.enroll(owner, listOf(workload, boundary.declaringClass), listOf(workload.getMethod("call"), boundary)))
        val sealed = requireReady("seal", contexts.seal(owner, enrollment))
        verifyCheckedFixtureLiveLease(contexts, sealed)
    }

    private fun protectedProducer(
        measureOnly: Boolean,
        checkedOwner: Boolean,
        mode: String,
        helperArguments: HelperArguments?,
    ) {
        val helperMode = mode == "protected-canonical-helper"
        val frontier = if (mode.startsWith("protected-canonical-") && mode != "protected-canonical-measure" && !helperMode) mode.removePrefix("protected-canonical-") else ""
        val support = if (helperMode) parseHelperSupport(Files.readAllLines(checkNotNull(helperArguments).manifest)) else null
        val isolatedUnknown = frontier == "notification-fatal" || frontier == "old-abandon-after-reserve"
        val agent = verifyProtectedProducerAgentAndClasspath()
        val classpath = System.getProperty("java.class.path").split(File.pathSeparator)
        val identity = buildProtectedProducerIdentity(agent, classpath[1])
        val owner = createProtectedProducerOwner(checkedOwner, agent, identity, support)
        prepareOpenatFixture()
        val appRoot = if (support != null) checkNotNull(helperArguments).applicationRoot else null
        val setup = buildPackagedWorkloadSetup(appRoot, support)
        val runState = PackagedRunState()
        var frontierHandled = false
        val timeout = Duration.ofSeconds(10)
        try {
            val actualRuntime = owner.start(timeout, timeout)
            runState.runtime = actualRuntime
            check(owner.ownsRuntime(actualRuntime))
            if (helperMode) runState.originalHelper = captureOriginalHelper(owner)
            frontierHandled = runProtectedProducerWorkload(
                measureOnly = measureOnly,
                frontier = frontier,
                owner = owner,
                actualRuntime = actualRuntime,
                identity = identity,
                agent = agent,
                setup = setup,
                runState = runState,
                timeout = timeout,
            )
        } catch (failure: Throwable) {
            runState.primary = failure
        }
        if (!isolatedUnknown && !frontierHandled) {
            runState.primary = teardownProtectedProducer(owner, helperMode, setup.resources, runState, timeout)
        }
        runState.primary?.let { throw it }
    }

    private fun verifyProtectedProducerAgentAndClasspath(): Path {
        val agent = resolveVmAgentPath()
        val classpath = System.getProperty("java.class.path").split(File.pathSeparator)
        check(classpath.size == 7)
        val producer = Class.forName("io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt", false, ClassLoader.getSystemClassLoader())
        check(
            Path
                .of(
                    producer.protectionDomain.codeSource.location
            .toURI(),
                ).toRealPath() == Path.of(classpath[1]).toRealPath(),
        )
        return agent
    }

    private fun runProtectedProducerWorkload(
        measureOnly: Boolean,
        frontier: String,
        owner: ManagedRuntimeAcquisitionOwner,
        actualRuntime: ManagedRuntime,
        identity: LiveStackBootstrap.LiveDeploymentIdentity,
        agent: Path,
        setup: OwnedStackScopingPackagedBridgeWorkloadSetup,
        runState: PackagedRunState,
        timeout: Duration,
    ): Boolean {
        ProductionDeploymentVerifier.observe(identity)
        println("PROTECTED_PRODUCER_READY_FOR_PARENT")
        check(System.`in`.read() == 71) { "missing protected parent handoff" }
        if (measureOnly) return false
        val (owners, methods, corridors) = loadOpenAndOpenatCorridors()
        val limits = DomainLimits(1, 1)
        runState.producerEntered = true
        if (frontier.isNotEmpty()) {
            val tokenBytes = System.`in`.readNBytes(33)
            val token = tokenBytes.toString(Charsets.US_ASCII).removeSuffix("\n")
            check(tokenBytes.size == 33 && token.matches(Regex("[0-9a-f]{32}")))
            val request = FrontierRequest(frontier, token, owner, actualRuntime, setup.reviewed, limits, setup.resources, agent, identity, owners, methods, corridors)
            exerciseCanonicalFrontier(request)
            return true
        }
        val wrapper = requireReady(
            "main producer",
            prepareOwnedStackScoping(
                actualRuntime,
                setup.reviewed,
                limits,
                setup.resources,
                agent,
                LiveDeploymentHandle.fromRaw(identity),
                owners,
                methods,
                corridors,
            ),
        )
        runState.transferred = true
        runState.drainAttempted = true
        runState.b6Failure = verifyLiveRefusalAndDrain(actualRuntime, setup.policy, limits, wrapper, setup.resources, runState.originalHelper, timeout)
        runState.settled = true
        println("PROTECTED_MAIN_PRODUCER_B6_REFUSED_ORIGINAL_RETIRED")
        return false
    }

    private fun teardownProtectedProducer(
        owner: ManagedRuntimeAcquisitionOwner,
        helperMode: Boolean,
        resources: PreparedOperationResources,
        runState: PackagedRunState,
        timeout: Duration,
    ): Throwable? {
        var retirementFailure: Throwable? = null
        var outcome: ManagedRuntimeAcquisitionStatus? = null
        try {
            check(!runState.drainAttempted || runState.settled) { "Original drain outcome remains unresolved; no retirement replay" }
            val retired = owner.retire(timeout)
            outcome = retired
            println("PROTECTED_PRODUCER_ACQUISITION_RETIRE:$retired")
            if (helperMode && runState.settled && retired is ManagedRuntimeAcquisitionStatus.Unknown) {
                check(containsOriginalFailure(retired.history, checkNotNull(runState.b6Failure)))
                val later = owner.retire(timeout)
                println("PROTECTED_HELPER_ACQUISITION_OBSERVATION:$later")
                if (later is ManagedRuntimeAcquisitionStatus.Unknown) {
                    check(containsOriginalFailure(later.history, checkNotNull(runState.b6Failure)))
                    reportOriginalHelper(checkNotNull(runState.originalHelper))
                } else {
                    println("PROTECTED_ORIGINAL_HELPER_PHYSICAL_UNKNOWN:acquisition-not-unknown")
                }
            }
        } catch (failure: Throwable) {
            retirementFailure = failure
        }
        val resourceFailure = cleanupUntransferredResources(runState, outcome, resources)
        return mergePackagedTeardownFailures(runState.primary, retirementFailure, resourceFailure)
    }

    private fun loadOpenAndOpenatCorridors(): Triple<List<Class<*>>, List<Executable>, List<List<Executable>>> {
        val entry = OwnedStackScopingPackagedWorkload::class.java.getMethod("call")
        val dispatcher = Class.forName("sun.nio.fs.UnixNativeDispatcher")
        val open = dispatcher.getDeclaredMethod("open0", Long::class.javaPrimitiveType, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
        val openat = dispatcher.getDeclaredMethod("openat0", Int::class.javaPrimitiveType, Long::class.javaPrimitiveType, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
        return Triple(listOf(entry.declaringClass, dispatcher), listOf(entry, open, openat), listOf(listOf(open, entry), listOf(openat, entry)))
    }

    private fun verifyLiveRefusalAndDrain(
        actualRuntime: ManagedRuntime,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        limits: DomainLimits,
        wrapper: PreparedStackScoping,
        resources: PreparedOperationResources,
        helper: OriginalHelperObservation?,
        timeout: Duration,
    ): UnsupportedOperationException {
        val bootstrap = observedField(wrapper, "bootstrap")
        val staging = observedField(bootstrap, "staging")
        val enrollment = observedField(bootstrap, "enrollment")
        val sealed = observedField(bootstrap, "sealed")
        check(observedField(bootstrap, "runtime") === actualRuntime)
        check(observedField(bootstrap, "inputs").let { observedField(it, "resources") } === resources)
        println("PROTECTED_MAIN_PRODUCER_COUNTED_READY")
        val refusal = try {
            actualRuntime.prepare(policy, limits, wrapper)
            error("Live dispatcher unexpectedly accepted")
        } catch (failure: UnsupportedOperationException) {
            check(failure.message == "Live stack scoping dispatcher is not available")
            check(failure.stackTrace.any { it.className == "io.mazewall.enforcer.internal.execution.OwnedDomainKt" && it.methodName == "requireSupportedScopingStart" })
            failure
        }
        val report = actualRuntime.drain(timeout)
        check(report is DrainReport.Incomplete)
        check(report.unfinishedInvocations == 0 && report.liveWorkers == 0)
        check(containsOriginalFailure(report.cleanupFailure, refusal))
        val shared = observedField(actualRuntime, "shared") as ManagedRuntime.RuntimeState
        val preparation = checkNotNull(shared.scoping.preparation)
        val state = observedField(preparation, "state")
        check(state.javaClass.simpleName == "TransferredSettled")
        val domain = observedField(state, "domain")
        check(observedField(domain, "preparedOperation") === resources)
        val scoping = observedField(domain, "scoping")
        check(observedField(scoping, "bootstrap") === bootstrap)
        check(observedField(bootstrap, "staging") === staging && observedField(bootstrap, "enrollment") === enrollment && observedField(bootstrap, "sealed") === sealed)
        if (helper != null) verifyHelperSessionRetiredAndWorkerJoined(domain, helper)
        val liveRelease = observedField(domain, "liveRelease")
        check(observedField(liveRelease, "pass").toString() == "Retained")
        listOf("invalidate", "installation", "landlock", "resources").forEach { check(observedField(liveRelease, it).toString() == "Complete") }
        check(observedNullableField(liveRelease, "nativeOutcome") == null && observedNullableField(liveRelease, "failure") == null)
        return refusal
    }

    private fun verifyHelperSessionRetiredAndWorkerJoined(
        domain: Any,
        helper: OriginalHelperObservation,
    ) {
        val session = observedField(domain, "helperSession")
        check(observedField(domain, "liveHelperContext") === helper.context)
        check(observedField(session, "context") === helper.context)
        check(observedField(session, "plan") === observedField(domain, "helperPlan"))
        check(observedField(session, "phase").toString() == "Retired") { "Original helper session did not retire" }
        val receipt = observedField(session, "receipt") as ConfinedHelperProtocol.Frame.Retired
        val helperIdentity = checkNotNull(helper.context.confinedHelper).identity
        check(receipt.helperPid == helperIdentity.pid && receipt.helperStartTicks == helperIdentity.startTimeTicks)
        val workers = observedField(domain, "liveWorkers")
        val slots = observedField(workers, "slots") as List<*>
        val slot = checkNotNull(slots.single())
        val workerThread = observedField(slot, "thread") as Thread
        check(!workerThread.isAlive) { "Original worker is still alive" }
        check(observedField(slot, "registrationReserved") == true && observedField(slot, "registrationAttempted") == true)
        check(observedField(slot, "receipt") is io.mazewall.platform.engine.WorkerRegistrationReceipt)
        check(observedField(slot, "worker") is WorkerOwner)
        check(observedField(slot, "retirementAttempted") == true)
        check(observedField(slot, "retirement") is LiveCompletion.Complete)
        check((observedField(domain, "admitted") as AtomicLong).get() == 0L)
        println("PROTECTED_HELPER_SESSION_RETIRED_WORKER_JOINED")
        println("PROTECTED_HELPER_READY_AND_NO_BEGIN_SOURCE_CONTROL_FLOW_INFERENCE")
    }

    private fun cleanupUntransferredResources(
        runState: PackagedRunState,
        outcome: ManagedRuntimeAcquisitionStatus?,
        resources: PreparedOperationResources,
    ): Throwable? =
        try {
            if (!runState.transferred) {
                val callerOwned = if (!runState.producerEntered) {
                    true
                } else {
                    val state = runState.runtime
                        ?.let { (observedField(it, "shared") as ManagedRuntime.RuntimeState).scoping.preparation }
                        ?.let { observedField(it, "state") }
                    outcome is ManagedRuntimeAcquisitionStatus.Complete &&
                        (state == null || state.javaClass.simpleName == "PreparedSettled")
                }
                check(callerOwned) { "Resource ownership remains unresolved: $outcome" }
                val phase = observedField(resources, "phase").toString()
                if (phase == "AVAILABLE") resources.close() else check(phase == "CLOSED")
            }
            null
        } catch (failure: Throwable) {
            failure
        }

    private fun captureOriginalHelper(owner: ManagedRuntimeAcquisitionOwner): OriginalHelperObservation {
        val protocol = observedField(owner, "protocol") as CanonicalAcquisition
        val manager = checkNotNull(protocol.helperManager)
        val context = checkNotNull(protocol.startedHelperContext)
        val association = checkNotNull(protocol.originalAssociation)
        check(association.helperContext === context)
        check(observedField(manager, "confinedOriginalContext") === context)
        check(protocol.helperStarted)
        val view = observedField(manager, "confinedRetirementView") as HelperSecurityObservation.RetirementView
        val daemon = checkNotNull(context.confinedBootstrap).child.identity
        val helper = checkNotNull(context.confinedHelper).identity
        check(context.daemonProcess.pid() == daemon.pid.value.toLong())
        println("PROTECTED_ORIGINAL_DAEMON pid=${daemon.pid.value} start=${daemon.startTimeTicks}")
        println("PROTECTED_ORIGINAL_HELPER pid=${helper.pid.value} start=${helper.startTimeTicks}")
        println("PROTECTED_ORIGINAL_PROC owner=${view.owner} pidns=${view.pidNamespace} proc=${view.procKey}")
        return OriginalHelperObservation(protocol, manager, context, view)
    }

    private fun reportOriginalHelper(original: OriginalHelperObservation) {
        check(observedField(original.manager, "confinedOriginalContext") === original.context)
        check(observedField(original.manager, "confinedRetirementView") === original.view)
        val attempted = !original.protocol.helperStarted
        println("PROTECTED_ORIGINAL_HELPER_STOP_ATTEMPTED:$attempted")
        if (!attempted) return
        try {
            original.manager.requireConfinedHelperRetired()
            check(!original.context.daemonProcess.isAlive)
            val helper = checkNotNull(original.context.confinedHelper).identity
            println("PROTECTED_ORIGINAL_HELPER_PHYSICALLY_RETIRED pid=${helper.pid.value} start=${helper.startTimeTicks}")
            println("PROTECTED_ORIGINAL_PROC_VERIFIED owner=${original.view.owner} pidns=${original.view.pidNamespace} proc=${original.view.procKey}")
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            println("PROTECTED_ORIGINAL_HELPER_PHYSICAL_UNKNOWN:${failure.javaClass.name}")
        } catch (failure: Exception) {
            println("PROTECTED_ORIGINAL_HELPER_PHYSICAL_UNKNOWN:${failure.javaClass.name}")
        }
    }

    private fun exerciseCanonicalFrontier(request: FrontierRequest) {
        val sync = FrontierSync(request.mode, request.runtime)
        val target: Any = OwnedStackScopingBootstrap.Companion
        val method = target.javaClass.declaredMethods
            .single { it.name == "prepareChecked" }
            .apply { isAccessible = true }
        val observations = Class
            .forName("io.mazewall.ffi.enforcer.internal.CheckedObservations")
            .declaredConstructors
            .single()
            .apply { isAccessible = true }
            .newInstance(sync.beforeClaim, sync.afterClaim, sync.afterReserve, sync.beforeNotification)
        val checkedRequest = CheckedBootstrapRequest(request.agent, LiveDeploymentHandle.fromRaw(request.identity))
        val actor = Thread.ofPlatform().unstarted {
            try {
                sync.outcome.set(
                    method.invoke(
                        target,
                        request.runtime,
                        request.artifact,
                        request.limits,
                        request.resources,
                        checkedRequest,
                        request.owners,
                        request.methods,
                        request.corridors,
                        DefaultStacktraceScopingPolicy,
                        observations,
                    ),
                )
            } catch (problem: InvocationTargetException) {
                sync.failure.set(checkNotNull(problem.cause))
            } catch (problem: Throwable) {
                sync.failure.set(problem)
            }
        }
        actor.start()
        try {
            if (request.mode == "before-claim" || request.mode == "after-claim") {
                check(sync.entered.await(10, TimeUnit.SECONDS)) { "actual original actor did not reach frontier" }
                val retirement = request.owner.retire(Duration.ofMillis(250))
                check(retirement is ManagedRuntimeAcquisitionStatus.Pending) { "unexpected early retirement: $retirement" }
            }
        } finally {
            sync.release.countDown()
        }
        actor.join(10000)
        check(!actor.isAlive) { "original producer still in flight" }
        verifyFrontierActorOutcome(request.mode, sync)
        verifyFrontierPostState(request, sync)
        println("CANONICAL_FRONTIER_OK:${request.mode}:${request.token}")
    }

    private fun verifyFrontierActorOutcome(
        mode: String,
        sync: FrontierSync,
    ) {
        when (mode) {
            "before-claim", "reenter-abandon" -> {
                check(sync.failure.get() == null && sync.outcome.get() is LiveSetup.Refused)
                check(sync.afterReserveCalls.get() == 0) // callback observation, not independent kernel count
            }
            "after-claim" -> {
                check(sync.failure.get() == null && sync.outcome.get() is LiveSetup.Refused)
                if (sync.observedRawOwner.get() == null) {
                    println("CANONICAL_RESERVE_REFUSED_WITHOUT_OBSERVED_OWNER")
                    error("No actual owner observed; retirement proof is unavailable")
                }
                check(sync.afterReserveCalls.get() == 1)
            }
            "after-reserve-fatal", "notification-fatal" -> check(sync.failure.get() === sync.fatal)
            "old-abandon-after-reserve" -> check(sync.failure.get() != null)
            else -> error("unsupported frontier")
        }
    }

    private fun verifyFrontierPostState(
        request: FrontierRequest,
        sync: FrontierSync,
    ) {
        val shared = observedField(request.runtime, "shared") as ManagedRuntime.RuntimeState
        val runtimeScoping = shared.scoping
        val prep = checkNotNull(runtimeScoping.preparation)
        val state = observedField(prep, "state")
        val future = observedField(prep, "constructionFinished") as CompletableFuture<*>
        val count = shared.preparations
        val unknown = runtimeScoping.checkedUnknown
        val raw = runtimeScoping.checkedRawOwner
        val storage = observedField(request.resources, "storage")
        val resourcePhase = observedField(storage, "phase").toString()
        check(resourcePhase == "AVAILABLE") { "resource unexpectedly transferred: $resourcePhase" }
        when (request.mode) {
            "before-claim", "reenter-abandon" -> {
                check(state.javaClass.simpleName == "PreparedSettled" && count == 0 && future.isDone && !unknown && raw == null)
                check(request.owner.retire(Duration.ofSeconds(10)) is ManagedRuntimeAcquisitionStatus.Complete)
                request.resources.close() // actual admission never transferred this still-AVAILABLE resource
            }
            "after-claim", "after-reserve-fatal" -> verifyRetiringFrontierState(request, sync, prep, state, future, count, unknown, raw)
            "notification-fatal" -> {
                check(state.javaClass.simpleName == "Retiring" && count == 0 && !future.isDone && unknown && raw == null)
                val retained = observedField(state, "retained")
                check(observedField(retained, "owner") === sync.observedRawOwner.get() && observedNullableField(retained, "resources") == null)
                check(runtimeScoping.checkedRawFailure === sync.earlier)
                check(runtimeScoping.checkedNotificationFailure === sync.fatal)
                println("CANONICAL_NOTIFICATION_UNKNOWN_ORIGINAL_RETAINED")
                writeCanonicalUnknownReceipt(request.mode, request.token, checkNotNull(sync.observedRawOwner.get()), sync.earlier, sync.fatal)
                Runtime.getRuntime().halt(0) // Test process containment only; never runtime completion.
            }
            "old-abandon-after-reserve" -> {
                check(state.javaClass.simpleName == "Constructing" && count == 1 && !future.isDone && unknown)
                check(raw === sync.observedRawOwner.get())
                check(runtimeScoping.checkedAttachmentFailure === sync.failure.get())
                println("CANONICAL_OLD_ABANDON_UNKNOWN_ORIGINAL_RETAINED")
                writeCanonicalUnknownReceipt(request.mode, request.token, checkNotNull(sync.observedRawOwner.get()), checkNotNull(sync.failure.get()), null)
                Runtime.getRuntime().halt(0) // Test process containment only; never runtime completion.
            }
        }
    }

    private fun verifyRetiringFrontierState(
        request: FrontierRequest,
        sync: FrontierSync,
        prep: Any,
        state: Any,
        future: CompletableFuture<*>,
        count: Int,
        unknown: Boolean,
        raw: Any?,
    ) {
        check(state.javaClass.simpleName == "Retiring" && count == 0 && future.isDone && !unknown && raw == null)
        val retained = observedField(state, "retained")
        check(observedField(retained, "owner") === sync.observedRawOwner.get())
        check(observedNullableField(retained, "resources") == null)
        val observation = observedNullableField(retained, "observationIdentity") // legitimately null on construction failure
        val retirement = request.owner.retire(Duration.ofSeconds(10)) // one authorized retirement after actor return
        val settled = observedField(prep, "state")
        check(settled.javaClass.simpleName == "PreparedSettled")
        check(observedNullableField(settled, "observationIdentity") === observation)
        if (request.mode == "after-claim") check(retirement is ManagedRuntimeAcquisitionStatus.Complete)
        if (request.mode == "after-reserve-fatal") {
            check(retirement is ManagedRuntimeAcquisitionStatus.Unknown && containsOriginalFailure(retirement.history, sync.fatal))
        }
        // Fatal history may keep acquisition Unknown; never reclassify that as Complete.
        request.resources.close() // retained.resources was null and phase was AVAILABLE
    }

    private fun observedNullableField(
        owner: Any,
        name: String,
    ): Any? =
        owner.javaClass
            .getDeclaredField(name)
            .let { field ->
                field.isAccessible = true
                field.get(owner)
            }

    private fun observedField(
        owner: Any,
        name: String,
    ): Any =
        checkNotNull(observedNullableField(owner, name)) {
            "Missing observed $name"
        }

    private fun producerRefusal() {
        val producer = Class.forName("io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt", false, ClassLoader.getSystemClassLoader())
        val producerPath = Path
            .of(
                producer.protectionDomain.codeSource.location
            .toURI(),
            ).toRealPath()
        val expectedProducer = Path.of(System.getProperty("java.class.path").split(File.pathSeparator)[1]).toRealPath()
        check(producerPath == expectedProducer) { "producer did not resolve from the final enforcer JAR" }
        val setup = buildPackagedWorkloadSetup(null, null)
        val timeout = Duration.ofSeconds(10)
        val runtime = ManagedRuntime.open(setup.profile, Policy.NO_EXEC_HOTSPOT, timeout, timeout)
        try {
            val entry = OwnedStackScopingPackagedWorkload::class.java.getMethod("call")
            val boundary = Class.forName("sun.nio.fs.UnixNativeDispatcher").getDeclaredMethod("open0", Long::class.javaPrimitiveType, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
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
                Optional.empty(),
            )
            val result = prepareOwnedStackScoping(
                runtime,
                setup.reviewed,
                DomainLimits(1, 1),
                setup.resources,
                Path.of("/no-such-live-agent.so"),
                LiveDeploymentHandle.fromRaw(identity),
                listOf(entry.declaringClass, boundary.declaringClass),
                listOf(entry, boundary),
                listOf(listOf(boundary, entry)),
                DefaultStacktraceScopingPolicy,
            )
            check(result is Refused && result.failure.status == LiveFailureStatus.Unsupported)
            check(result.failure.cause is UnsatisfiedLinkError) { "expected missing deployment JNI binding: ${result.failure.cause}" }
            println("MANAGED_PRODUCER_ORIGIN $producerPath")
            println("MANAGED_PRODUCER_UNSUPPORTED reason=${result.failure.reason} cause=${checkNotNull(result.failure.cause)::class.java.name}")
        } finally {
            try {
                val report = runtime.drain(timeout)
                check(report is DrainReport.Complete) { "runtime drain incomplete: $report" }
                println("MANAGED_PRODUCER_DRAIN_COMPLETE")
            } finally {
                setup.resources.close()
            }
        }
    }
}
