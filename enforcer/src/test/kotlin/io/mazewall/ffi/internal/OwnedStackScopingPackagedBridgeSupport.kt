package io.mazewall.ffi.internal

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.OperationPolicyDocument
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.TrustedPolicyReview
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import io.mazewall.ffi.enforcer.internal.newCheckedRuntimeOwner
import io.mazewall.platform.engine.InstallationOwner
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveCompletion
import io.mazewall.platform.engine.LiveFailureReason
import io.mazewall.platform.engine.LiveFailureStatus
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.NativeStackContexts
import io.mazewall.platform.engine.WorkerCapacity
import io.mazewall.platform.engine.WorkerOwner
import io.mazewall.platform.fd.CleanupFailures
import java.io.File
import java.lang.management.ManagementFactory
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.time.Duration
import java.util.ArrayDeque
import java.util.Collections
import java.util.HexFormat
import java.util.IdentityHashMap
import java.util.Optional
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

internal data class OwnedStackScopingPackagedBridgeWorkloadSetup(
    val profile: RuntimeProfile,
    val policy: io.mazewall.enforcer.api.Policy<io.mazewall.enforcer.api.PolicyScope.ThreadLocalOnly, io.mazewall.enforcer.api.Uncompiled>,
    val resources: PreparedOperationResources,
    val reviewed: ReviewedOperationArtifact,
)

internal class OwnedStackScopingPackagedBridgeHistoryStopSync {
    val entered = CountDownLatch(1)
    val release = CountDownLatch(1)
    val stops = AtomicInteger()
    val gateFailure = AtomicReference<Throwable?>()
}

internal fun resolveVmAgentPath(): Path {
    val argument = ManagementFactory
        .getRuntimeMXBean()
        .inputArguments
        .single { it.startsWith("-agentpath:") && it.endsWith("=live-stack=only") }
    return Path
        .of(argument.removePrefix("-agentpath:").removeSuffix("=live-stack=only"))
        .toRealPath()
}

internal fun <T> requireReady(
    stage: String,
    result: LiveSetup<T>,
): T =
    when (result) {
        is LiveSetup.Ready -> result.value
        is LiveSetup.Refused ->
            throw IllegalStateException("fixture $stage refused: ${result.failure}", result.failure.cause)
    }

internal fun containsOriginalFailure(
    failure: Throwable?,
    original: Throwable,
): Boolean {
    val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
    val pending = ArrayDeque<Throwable>()
    if (failure != null) pending.add(failure)
    while (pending.isNotEmpty() && seen.size < 32) {
        val current = pending.removeFirst()
        if (!seen.add(current)) continue
        if (current === original) return true
        current.cause?.let(pending::addLast)
        current.suppressed.forEach(pending::addLast)
    }
    return false
}

internal fun mergePackagedTeardownFailures(
    primary: Throwable?,
    retirementFailure: Throwable?,
    resourceFailure: Throwable?,
): Throwable? {
    val failures = listOfNotNull(primary, retirementFailure, resourceFailure)
    if (failures.any { it is InterruptedException }) Thread.currentThread().interrupt()
    val fatal = failures.firstOrNull { it is Error }
    var selected = fatal ?: failures.firstOrNull()
    for (failure in failures) {
        if (failure === selected) continue
        try {
            selected?.addSuppressed(failure)
        } catch (metadata: Throwable) {
            if (selected !is Error && metadata is Error) selected = metadata
        }
    }
    return selected
}

internal fun writeCanonicalUnknownReceipt(
    mode: String,
    token: String,
    owner: Any,
    first: Throwable,
    second: Throwable?,
) {
    val receipt =
        "version=1\nmode=$mode\ntoken=$token\nowner=${System.identityHashCode(owner)}\n" +
            "first=${System.identityHashCode(first)}\nfirstClass=${first.javaClass.name}\n" +
            "second=${second?.let(System::identityHashCode) ?: 0}\nsecondClass=${second?.javaClass?.name ?: "none"}\n" +
            "disposition=UNKNOWN\n"
    val bytes = receipt.toByteArray(Charsets.US_ASCII)
    check(bytes.size <= 1024)
    FileChannel
        .open(
            Path.of("/evidence/canonical-unknown-receipt.txt"),
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE,
        ).use { channel ->
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) check(channel.write(buffer) > 0)
            channel.force(true)
        }
    println("CANONICAL_UNKNOWN_RECEIPT_READY:$mode:$token")
    System.out.flush()
}

internal fun canonicalRequestValidation() {
    val path = Path.of("/not-opened/agent.so")
    val agent = LiveStackBootstrap.ArtifactIdentity("agent", path.toString(), "0".repeat(64), "00", "request")
    val enforcer = LiveStackBootstrap.ArtifactIdentity("enforcer", "/not-opened/enforcer.jar", "0".repeat(64), "00", "request")

    fun identity(
        artifacts: List<LiveStackBootstrap.ArtifactIdentity>,
        routes: List<Int>,
        variant: LiveStackBootstrap.Variant,
    ) = LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        variant,
        "request",
        artifacts,
        emptyList(),
        emptyList(),
        "helper",
        emptyList(),
        emptyList(),
        routes,
        Optional.empty(),
    )
    val valid = identity(listOf(agent, enforcer), listOf(2, 257), LiveStackBootstrap.Variant.ONLY)
    val equivalentPath = Path.of(path.toString())
    val owner = newCheckedRuntimeOwner(equivalentPath, LiveDeploymentHandles.of(valid))
    check(owner.status() === ManagedRuntimeAcquisitionStatus.NotStarted)
    check(owner.retire(Duration.ofSeconds(1)) is ManagedRuntimeAcquisitionStatus.Complete)
    val invalid = listOf(
        identity(listOf(agent), listOf(2, 257), LiveStackBootstrap.Variant.ONLY),
        identity(listOf(agent, agent, enforcer), listOf(2, 257), LiveStackBootstrap.Variant.ONLY),
        identity(listOf(agent, enforcer, enforcer), listOf(2, 257), LiveStackBootstrap.Variant.ONLY),
        identity(listOf(agent, enforcer), listOf(257, 2), LiveStackBootstrap.Variant.ONLY),
        identity(listOf(agent, enforcer), listOf(2, 257), LiveStackBootstrap.Variant.SHARED),
    )
    for (candidate in invalid) check(runCatching { newCheckedRuntimeOwner(path, LiveDeploymentHandles.of(candidate)) }.exceptionOrNull() is IllegalArgumentException)
    check(runCatching { newCheckedRuntimeOwner(path.resolveSibling("different.so"), LiveDeploymentHandles.of(valid)) }.exceptionOrNull() is IllegalArgumentException)
}

internal fun buildManagedLayoutIdentity(mode: String): Pair<LiveStackBootstrap.LiveDeploymentIdentity, List<String>> {
    val managed = listOf("helper", "enforcer", "kotlin_stdlib", "jetbrains_annotations", "managed_fixture")
    val native = listOf("agent", "helper", "java", "release", "modules", "libjvm", "libjava", "libnio", "libc", "loader")
    val actualClasspath = System.getProperty("java.class.path").split(File.pathSeparator)
    require(actualClasspath.size >= managed.size)
    val classpath = actualClasspath.take(managed.size)
    val paths = managed.zip(classpath).toMap()
    val baseRoles = (native + managed).distinct()
    val roles = when (mode) {
        "missing" -> baseRoles - "enforcer"
        "extra" -> baseRoles + "extra"
        "duplicate" -> baseRoles + "helper"
        else -> baseRoles
    }
    val artifacts = roles.map { role -> buildManagedLayoutArtifact(role, paths[role], mode) }
    val declaredClasspath = if (mode == "one-sided") classpath.reversed() else classpath
    val identity = LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        "test",
        artifacts,
        emptyList(),
        declaredClasspath,
        "helper",
        emptyList(),
        emptyList(),
        listOf(2),
        Optional.empty(),
    )
    return identity to classpath
}

private fun buildManagedLayoutArtifact(
    role: String,
    path: String?,
    mode: String,
): LiveStackBootstrap.ArtifactIdentity {
    val hash = path?.let { file ->
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(Path.of(file))))
    } ?: "0".repeat(64)
    val source = when {
        mode == "repo-source" && role == "enforcer" -> "wrong-source"
        mode == "external-source" && role == "kotlin_stdlib" -> ""
        else -> "test"
    }
    val digest = if (mode == "bad-digest" && role == "enforcer") "0".repeat(64) else hash
    return LiveStackBootstrap.ArtifactIdentity(role, path ?: "/not-inspected/$role", digest, "sha256:$hash", source)
}

internal fun protectedOwner(
    mode: String,
    prepareOpenat: () -> Unit,
) {
    val agent = resolveVmAgentPath()
    val classpath = System.getProperty("java.class.path").split(File.pathSeparator)
    check(classpath.size == 5)
    val requestedAgent = if (mode == "protected-reject-agent") agent.resolveSibling("not-the-agent.so") else agent
    val artifacts = mutableListOf(
        LiveStackBootstrap.ArtifactIdentity("agent", requestedAgent.toString(), "0".repeat(64), "00", "test-request"),
    )
    if (mode != "protected-reject-legacy") {
        artifacts.add(LiveStackBootstrap.ArtifactIdentity("enforcer", classpath[1], "0".repeat(64), "sha256:" + "0".repeat(64), "test-request"))
    }
    val routes = when (mode) {
        "protected-reject-routes" -> listOf(2)
        "protected-reject-order" -> listOf(257, 2)
        else -> listOf(2, 257)
    }
    val identity = LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        "test-request",
        artifacts,
        emptyList(),
        emptyList(),
        "helper",
        emptyList(),
        emptyList(),
        routes,
        Optional.empty(),
    )
    if (mode != "protected-no-setup") prepareOpenat()
    if (mode == "protected-measure") {
        ProductionDeploymentVerifier.observeV2(
            identity,
            arrayOf(
                "io.mazewall.ffi.internal.LiveStackBootstrap",
                "io.mazewall.ffi.internal.ProductionDeploymentVerifier",
                "io.mazewall.ffi.internal.RealNativeStackContexts",
                "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap",
                "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt",
            ),
        )
    }
    println("PROTECTED_OWNER_READY")
    check(System.`in`.read() == 71) { "missing protected parent handoff" }
    if (mode == "protected-measure") return
    val contexts = if (mode == "protected-checked") {
        verifyProtectedCheckedBootstrap(agent, identity)
    } else {
        LiveDeploymentHandles.of(identity).bootstrap(agent, LinuxNative.snapshot())
    }
    val result = contexts.reserve(WorkerCapacity(1))
    when {
        mode == "protected-no-setup" -> handleProtectedNoSetupResult(contexts, result)
        mode.startsWith("protected-reject-") || mode == "protected-absent" -> verifyProtectedOwnerRefusal(mode, result)
        else -> {
            val owner = requireReady("protected reserve", result)
            check(contexts.retireInstallation(owner) is LiveCompletion.Complete)
            println("PROTECTED_ORIGINAL_OWNER_RETIRED")
        }
    }
}

private fun verifyProtectedCheckedBootstrap(
    agent: Path,
    identity: LiveStackBootstrap.LiveDeploymentIdentity,
): NativeStackContexts {
    val captured = LinuxNative.snapshot()
    val handle = LiveDeploymentHandles.of(identity)
    val typed = handle.bootstrapChecked(agent, captured)
    check(typed is RealNativeStackContexts.BootstrapResult.Checked) { "Actual checked bootstrap refused: $typed" }
    val original = handle.contextsFor(typed, captured)
    check(handle.contextsFor(typed, captured) === original)
    val equalIdentity = LiveStackBootstrap.LiveDeploymentIdentity(
        identity.profile(),
        identity.variant(),
        identity.sourceEvidenceId(),
        identity.artifacts(),
        identity.effectiveVmArguments(),
        identity.orderedClasspath(),
        identity.helperArtifactId(),
        identity.bindingTargets(),
        identity.dependencyTargets(),
        identity.routeSubset(),
        identity.retransformFixture(),
    )
    check(equalIdentity == identity && equalIdentity !== identity)
    val equalHandle = LiveDeploymentHandles.of(equalIdentity)
    val otherSnapshot = LinuxNative.snapshot()
    check(otherSnapshot !== captured && otherSnapshot.engineIdentity === captured.engineIdentity)
    check(handle.revalidate(typed, captured) === typed)
    val wrongIdentity = equalHandle.revalidate(typed, captured) as RealNativeStackContexts.BootstrapResult.Refused
    check(wrongIdentity.failure.status == LiveFailureStatus.Unsupported)
    check(wrongIdentity.failure.reason == LiveFailureReason.RuntimeMismatch)
    val wrongSnapshot = handle.revalidate(typed, otherSnapshot) as RealNativeStackContexts.BootstrapResult.Refused
    check(wrongSnapshot.failure.status == LiveFailureStatus.Unsupported)
    check(wrongSnapshot.failure.reason == LiveFailureReason.RuntimeMismatch)
    check(runCatching { equalHandle.contextsFor(typed, captured) }.exceptionOrNull() is IllegalArgumentException)
    check(runCatching { handle.contextsFor(typed, otherSnapshot) }.exceptionOrNull() is IllegalArgumentException)
    println("PROTECTED_CHECKED_ORIGINAL_REFERENCES_ONLY")
    return original
}

private fun handleProtectedNoSetupResult(
    contexts: NativeStackContexts,
    result: LiveSetup<InstallationOwner>,
) {
    when (result) {
        is LiveSetup.Ready -> {
            check(contexts.retireInstallation(result.value) is LiveCompletion.Complete)
            println("PROTECTED_NO_SETUP_READY_AND_RETIRED")
        }
        is LiveSetup.Refused -> println("PROTECTED_NO_SETUP_REFUSED:${result.failure}")
    }
}

private fun verifyProtectedOwnerRefusal(
    mode: String,
    result: LiveSetup<InstallationOwner>,
) {
    check(result is LiveSetup.Refused)
    val expected = when (mode) {
        "protected-reject-agent" -> "requested agent path"
        "protected-reject-legacy", "protected-absent" -> "identity kind does not match startup binding"
        else -> "requested routes"
    }
    check(result.failure.status == LiveFailureStatus.Unsupported)
    check(result.failure.reason == LiveFailureReason.RuntimeMismatch)
    val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
    val causes = mutableListOf<Throwable>()
    var cause = result.failure.cause
    while (cause != null && causes.size < 8 && seen.add(cause)) {
        causes.add(cause)
        cause = cause.cause
    }
    check(cause == null && causes.any { it.message?.contains(expected) == true }) { "unexpected protected refusal: $result" }
    println("PROTECTED_REQUEST_REFUSED:$mode")
}

internal fun buildCheckedFixtureIdentity(
    routeSubset: List<Int>,
    mode: String,
): LiveStackBootstrap.LiveDeploymentIdentity {
    val expectedPath = Path.of(requireNotNull(System.getProperty("mazewall.fixture.expected"))).toRealPath()
    val artifacts = Files.readAllLines(expectedPath).map { line ->
        val parts = line.split('\t')
        require(parts.size == 5)
        LiveStackBootstrap.ArtifactIdentity(parts[0], parts[1], parts[2], parts[3], parts[4])
    }
    val byRole = artifacts.associateBy { it.role() }
    val managedRoles = listOf("helper", "enforcer", "kotlin_stdlib", "jetbrains_annotations", "managed_fixture")
    val classpath = managedRoles.map { checkNotNull(byRole[it]).canonicalPath() }
    val argumentsPath = Path.of(requireNotNull(System.getProperty("mazewall.fixture.vmArguments"))).toRealPath()
    val frozenArguments = Files.readAllLines(argumentsPath)
    return LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        checkNotNull(byRole["helper"]).sourceBuildEvidenceId(),
        artifacts,
        frozenArguments,
        classpath,
        "helper",
        listOf(LiveStackBootstrap.BindingTarget(1, "libnio", if (mode == "t4-reject-binding") 0xe951 else 0xe950), LiveStackBootstrap.BindingTarget(2, "libnio", 0xe9e0)),
        listOf(
            LiveStackBootstrap.DependencyTarget("libnio", 0x15ee0, "libc", if (mode == "t4-reject-dependency") 0x127991 else 0x127990),
            LiveStackBootstrap.DependencyTarget("libnio", 0x16100, "libc", 0x127a90),
            LiveStackBootstrap.DependencyTarget("libnio", 0x15c18, "libc", 0x2a980),
            LiveStackBootstrap.DependencyTarget("libnio", 0x15f40, "libjava", 0x1a0a0),
            LiveStackBootstrap.DependencyTarget("libjvm", 0x178cad0, "libjvm", 0xb03f90),
            LiveStackBootstrap.DependencyTarget("libjvm", 0x178cb08, "libjvm", 0xb01220),
            LiveStackBootstrap.DependencyTarget("libjvm", 0x178cb58, "libjvm", 0xaf7300),
            LiveStackBootstrap.DependencyTarget("libjvm", 0x178cb70, "libjvm", 0xaf6980),
            LiveStackBootstrap.DependencyTarget("libjvm", 0x178cb88, "libjvm", 0xb0f040),
            LiveStackBootstrap.DependencyTarget("libjvm", 0x178cba8, "libjvm", 0xb05e90),
        ),
        routeSubset,
        Optional.empty(),
    )
}

internal fun verifyCheckedFixtureRejection(
    mode: String,
    reservation: LiveSetup<*>,
) {
    check(reservation is LiveSetup.Refused)
    if (mode == "t4-reject-foreign-loader") {
        check(reservation.failure.reason == LiveFailureReason.MissingBinding) {
            "foreign loader did not refuse native registration: $reservation"
        }
        println("MANAGED_T4_REJECTED:$mode")
        return
    }
    val expected = when (mode) {
        "t4-reject-absent-binding" -> "missing actual binding"
        "t4-reject-bad-build", "t4-reject-sys-build" -> "loader build ID mismatch"
        "t4-reject-missing", "t4-reject-extra", "t4-reject-sys-missing" -> "managed role set"
        "t4-reject-duplicate" -> "duplicate fixture role"
        "t4-reject-alias" -> "duplicate native identity"
        "t4-reject-swapped" -> "native identity mismatch"
        "t4-reject-bad-digest" -> "role 'helper' digest"
        "t4-reject-missing-zip" -> "required native identity missing"
        "t4-reject-binding" -> "target symbol address mismatch"
        "t4-reject-dependency" -> "target import reference mismatch"
        else -> error("unexpected t4 negative mode: $mode")
    }
    check(
        reservation.failure.cause
        ?.message
        ?.contains(expected) == true,
    ) {
        "fixture rejection did not reach $expected: $reservation"
    }
    println("MANAGED_T4_REJECTED:$mode")
}

internal fun verifyCheckedFixtureForeignRejections(
    agentPath: Path,
    identity: LiveStackBootstrap.LiveDeploymentIdentity,
    owner: InstallationOwner,
) {
    val changedIdentity = LiveStackBootstrap.LiveDeploymentIdentity(
        identity.profile(),
        identity.variant(),
        identity.sourceEvidenceId() + "-foreign",
        identity.artifacts(),
        identity.effectiveVmArguments(),
        identity.orderedClasspath(),
        identity.helperArtifactId(),
        identity.bindingTargets(),
        identity.dependencyTargets(),
        identity.routeSubset(),
        identity.retransformFixture(),
    )
    val mismatchedContexts = LiveDeploymentHandles.of(changedIdentity).bootstrap(agentPath, LinuxNative.snapshot())
    val mismatch = mismatchedContexts.reserve(WorkerCapacity(1))
    check(
        mismatch is LiveSetup.Refused && mismatch.failure.cause
        ?.message
        ?.contains("checked association mismatch") == true,
    ) {
        "different original identity did not refuse: $mismatch"
    }
    println("MANAGED_T4_FOREIGN_IDENTITY_REJECTED")
    val foreignContexts = LiveDeploymentHandles.of(identity).bootstrap(agentPath, LinuxNative.snapshot())
    val foreignRetirement = foreignContexts.retireInstallation(owner)
    check(foreignRetirement is LiveCompletion.Refused && foreignRetirement.failure.reason == LiveFailureReason.IdentityMismatch) {
        "foreign adapter accepted original owner: $foreignRetirement"
    }
}

internal fun verifyCheckedFixtureLiveLease(
    contexts: NativeStackContexts,
    sealed: InstallationOwner,
) {
    val ready = CountDownLatch(1)
    val release = CountDownLatch(1)
    val workerOwner = AtomicReference<WorkerOwner>()
    val workerFailure = AtomicReference<Throwable>()
    val thread = Thread.ofPlatform().unstarted {
        try {
            val worker = requireReady("register", contexts.registerCurrent(sealed))
            workerOwner.set(worker)
            val lease = requireReady("begin", contexts.beginCurrent(worker))
            ready.countDown()
            check(release.await(10, TimeUnit.SECONDS)) { "worker handoff timed out" }
            check(contexts.endCurrent(lease) is LiveCompletion.Complete)
        } catch (problem: Throwable) {
            workerFailure.set(problem)
        } finally {
            ready.countDown()
        }
    }
    thread.start()
    try {
        check(ready.await(10, TimeUnit.SECONDS)) { "worker lease did not start" }
        workerFailure.get()?.let { throw it }
        check(thread.isAlive) { "worker exited before the live-lease observation" }
        val pending = contexts.retireInstallation(sealed)
        check(pending == LiveCompletion.Pending(io.mazewall.platform.engine.LivePendingReason.CleanupPending)) {
            "expected actual cleanup pending while worker lease is live: $pending"
        }
    } finally {
        release.countDown()
        thread.join(5000)
    }
    check(!thread.isAlive) { "registered platform worker did not physically exit" }
    workerFailure.get()?.let { throw it }
    check(contexts.retireWorker(checkNotNull(workerOwner.get())) is LiveCompletion.Complete)
    check(contexts.invalidate(sealed) is LiveCompletion.Complete)
    check(contexts.retireInstallation(sealed) is LiveCompletion.Complete)
    println("MANAGED_T4_ACTUAL_LEASE_RETIRED")
}

internal fun buildPackagedWorkloadSetup(
    appRoot: Path?,
    support: List<ReviewedHelperSupport>?,
): OwnedStackScopingPackagedBridgeWorkloadSetup {
    val profile = RuntimeProfile.HOTSPOT_JIT
    val artifactPath = Path
        .of(
            OwnedStackScopingPackagedWorkload::class.java.protectionDomain.codeSource.location
        .toURI(),
        ).toRealPath()
    val policyBuilder = WorkerPolicyBuilder.denyList(profile).allowFsRead(artifactPath)
    if (appRoot != null) {
        require(Files.isDirectory(appRoot))
        policyBuilder.allowFsRead(appRoot)
    }
    support?.forEach { policyBuilder.allowFsRead(it.path) }
    val policy = policyBuilder.build()
    val resources = PreparedOperationResources.resolve(profile, policy, OwnedStackScopingPackagedWorkload::class.java, emptySet())
    val binding = OperationBinding(
        "packaged",
        OperationAdapter.CALLABLE,
        resources.implementationSha256,
        resources.resourceGeneration,
        mapOf("entryPoint" to "call()I"),
    )
    val document = OperationPolicyDocument(binding, CanonicalPolicyArtifact.worker(profile, policy), emptySet(), emptyMap())
    val reviewed = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("test", document.sha256(), emptySet()), binding)
    return OwnedStackScopingPackagedBridgeWorkloadSetup(profile, policy, resources, reviewed)
}

internal fun buildProtectedProducerIdentity(
    agent: Path,
    enforcerJar: String,
): LiveStackBootstrap.LiveDeploymentIdentity =
    LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        "test-request",
        listOf(
            LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "0".repeat(64), "00", "test-request"),
            LiveStackBootstrap.ArtifactIdentity("enforcer", enforcerJar, "0".repeat(64), "sha256:" + "0".repeat(64), "test-request"),
        ),
        emptyList(),
        emptyList(),
        "helper",
        listOf(LiveStackBootstrap.BindingTarget(1, "libnio", 0xe950), LiveStackBootstrap.BindingTarget(2, "libnio", 0xe9e0)),
        emptyList(),
        listOf(2, 257),
        Optional.empty(),
    )

internal fun createProtectedProducerOwner(
    checkedOwner: Boolean,
    agent: Path,
    identity: LiveStackBootstrap.LiveDeploymentIdentity,
    support: List<ReviewedHelperSupport>?,
): ManagedRuntimeAcquisitionOwner {
    if (!checkedOwner) return ManagedRuntimeAcquisitionOwner.create()
    val missingEnforcer = LiveStackBootstrap.LiveDeploymentIdentity(
        identity.profile(),
        identity.variant(),
        identity.sourceEvidenceId(),
        identity.artifacts().filter { it.role() != "enforcer" },
        identity.effectiveVmArguments(),
        identity.orderedClasspath(),
        identity.helperArtifactId(),
        identity.bindingTargets(),
        identity.dependencyTargets(),
        identity.routeSubset(),
        identity.retransformFixture(),
    )
    check(runCatching { newCheckedRuntimeOwner(agent, LiveDeploymentHandles.of(missingEnforcer)) }.exceptionOrNull() is IllegalArgumentException)
    return if (support == null) {
        newCheckedRuntimeOwner(agent, LiveDeploymentHandles.of(identity))
    } else {
        newCheckedRuntimeOwner(agent, LiveDeploymentHandles.of(identity), TrustedHelperSupport.reviewed(support, HelperSupportLifetime.NoWriters))
    }
}

internal fun verifyHistoryHelperStopRace(
    owner: ManagedRuntimeAcquisitionOwner,
    refusal: Throwable,
    timeout: Duration,
    sync: OwnedStackScopingPackagedBridgeHistoryStopSync,
    assignStopper: (Thread) -> Unit,
) {
    val firstHistory = owner.retire(timeout) as ManagedRuntimeAcquisitionStatus.Unknown
    check(containsOriginalFailure(firstHistory.history, refusal))
    check(sync.stops.get() == 0)
    println("T4_HISTORY_FIRST_UNKNOWN")
    val stopped = AtomicReference<ManagedRuntimeAcquisitionStatus?>()
    val stopperFailure = AtomicReference<Throwable?>()
    val stopThread = Thread.ofPlatform().unstarted {
        try {
            stopped.set(owner.retire(timeout))
        } catch (failure: Throwable) {
            stopperFailure.set(failure)
        } finally {
            sync.entered.countDown()
        }
    }
    assignStopper(stopThread)
    stopThread.start()
    var raceFailure = awaitBlockedHistoryStopper(owner, timeout, sync, firstHistory, stopThread, stopped, stopperFailure)
    sync.release.countDown()
    try {
        stopThread.join(10_000)
        if (stopThread.isAlive) throw AssertionError("history helper stopper thread still alive")
    } catch (teardown: Throwable) {
        if (teardown is InterruptedException) Thread.currentThread().interrupt()
        raceFailure = CleanupFailures.merge(raceFailure, teardown)
    }
    raceFailure?.let { throw it }
    sync.gateFailure.get()?.let { throw it }
    stopperFailure.get()?.let { throw it }
    val stoppedStatus = (stopped.get() ?: throw AssertionError("history helper stopper returned null")) as ManagedRuntimeAcquisitionStatus.Unknown
    check(stoppedStatus.history === firstHistory.history)
    check(sync.stops.get() == 1)
    val repeated = owner.retire(timeout) as ManagedRuntimeAcquisitionStatus.Unknown
    check(repeated.history === firstHistory.history)
    check(sync.stops.get() == 1)
}

private fun awaitBlockedHistoryStopper(
    owner: ManagedRuntimeAcquisitionOwner,
    timeout: Duration,
    sync: OwnedStackScopingPackagedBridgeHistoryStopSync,
    firstHistory: ManagedRuntimeAcquisitionStatus.Unknown,
    stopThread: Thread,
    stopped: AtomicReference<ManagedRuntimeAcquisitionStatus?>,
    stopperFailure: AtomicReference<Throwable?>,
): Throwable? =
    try {
        if (!sync.entered.await(10, TimeUnit.SECONDS)) throw AssertionError("history helper stop did not enter")
        sync.gateFailure.get()?.let { throw it }
        stopperFailure.get()?.let { throw it }
        if (!stopThread.isAlive || stopped.get() != null) {
            throw AssertionError("history helper stopper did not remain blocked before concurrent check (alive=${stopThread.isAlive}, stopped=${stopped.get()})")
        }
        val concurrent = owner.retire(timeout) as ManagedRuntimeAcquisitionStatus.Unknown
        check(concurrent.history === firstHistory.history)
        check(sync.stops.get() == 1)
        sync.gateFailure.get()?.let { throw it }
        stopperFailure.get()?.let { throw it }
        if (!stopThread.isAlive || stopped.get() != null) {
            throw AssertionError("history helper stopper completed before gate release (alive=${stopThread.isAlive}, stopped=${stopped.get()})")
        }
        println("T4_HISTORY_CONCURRENT_UNKNOWN_OK")
        null
    } catch (failure: Throwable) {
        failure
    }
