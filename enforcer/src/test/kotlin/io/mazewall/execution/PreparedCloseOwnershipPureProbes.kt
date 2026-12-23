package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.internal.execution.DirectClaimAction
import io.mazewall.enforcer.internal.execution.DirectClaimPermit
import io.mazewall.enforcer.internal.execution.HelperBinding
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.LegacyAcquisition
import io.mazewall.enforcer.internal.execution.LegacyAcquisitionEffects
import io.mazewall.enforcer.internal.execution.LegacyControlOps
import io.mazewall.enforcer.internal.execution.LegacyDrainPermit
import io.mazewall.enforcer.internal.execution.LegacyOwnershipKey
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.landlock.Landlock
import io.mazewall.landlock.LandlockFdOutcome
import io.mazewall.landlock.LandlockRuleset
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.landlock.RulesetState
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.Pid
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.HexFormat

internal fun probePath(dir: Path) {
    val path = Files.writeString(dir.resolve("resource"), "resource")
    val real = LinuxNative.snapshot()
    val failure = IllegalStateException("before dispatch")
    var target = -1
    var armed = false
    var syntheticError = false
    val attempts = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
    val native = object : NativeEngine by real {
        override val fileSystem = object : NativeFileSystem by real.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                attempts.add(fd)
                if (fd.value == target && armed) {
                    armed = false
                    throw failure
                }
                val result = real.fileSystem.close(fd)
                return if (fd.value == target && syntheticError) LinuxNative.SyscallResult.Error(5, -1) else result
            }
        }
    }
    val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(path).build()
    val resources = PreparedResourceSet.capture(policy.definition, native)
    val selected = resources.grants.single { it.path.requested == path }.path
    target = selected.descriptor.value
    val identity = Files.readAttributes(selected.descriptorPath(), BasicFileAttributes::class.java).fileKey()
    armed = true
    check(runCatching { resources.retire() }.exceptionOrNull() === failure)
    check(attempts.size == resources.grants.size) { "independent owners must all be attempted" }
    check(selected.descriptor.isLiveForIo()) { "predispatch failure must retain the original typed owner" }
    check(Files.readAttributes(selected.descriptorPath(), BasicFileAttributes::class.java).fileKey() == identity)
    resources.retire()
    check(!selected.descriptor.isLiveForIo())
    val selectedAttempts = attempts.filter { it.value == target }
    check(selectedAttempts.size == 2)
    check(selectedAttempts.all { it === selected.descriptor }) { "retry must use the exact acquired owner" }

    val terminal = PreparedPath.open(path, native)
    target = terminal.descriptor.value
    val before = attempts.size
    syntheticError = true
    val closeFailure = checkNotNull(runCatching { terminal.retire() }.exceptionOrNull())
    check(!terminal.descriptor.isLiveForIo())
    check(runCatching { terminal.retire() }.exceptionOrNull() === closeFailure)
    check(attempts.size == before + 1) { "dispatched generation must not be closed twice" }
    check(attempts.last() === terminal.descriptor)
}

internal fun probeLegacyClaimed338(directory: Path) {
    val jar = compileFixtureJar(directory, "ClaimedOperation", "claimed.jar", publicClass = false)
    URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar).build()
        val operation = PreparedOperationResources.resolve(RuntimeProfile.HOTSPOT_JIT, policy, loader.loadClass("fixture.ClaimedOperation"), emptySet())
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        check(operation.native !== environment.native && operation.native.engineIdentity === environment.native.engineIdentity)
        val binding = OperationBinding(
            "operation",
            OperationAdapter.CALLABLE,
            operation.implementationSha256,
            operation.resourceGeneration,
            mapOf("entryPoint" to "call()I"),
        )
        val worker = CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy)
        operation.claim(binding, worker, environment.native, environment.platform.capabilities.matrix.landlockAbiVersion)
        val shell = PreparedLandlock.allocateOwnedAcquisition(operation, environment)
        var rulesetClosed = false
        var retirementAttempted = false
        try {
            check(PreparedLandlock.prepareOwnedAcquisitionWithPostStore(policy.definition, environment, shell) {} === shell)
            shell.retire()
            rulesetClosed = true
            check(operation.resources.grants.all { it.path.descriptor.isLiveForIo() }) { "shell must not retire claimed aggregate" }
            retirementAttempted = true
            operation.retire()
            check(operation.resources.grants.all { !it.path.descriptor.isLiveForIo() })
        } finally {
            if (rulesetClosed && !retirementAttempted) operation.retire()
        }
    }
}

internal fun probeLegacyProvenance338(directory: Path) {
    val path = Files.writeString(directory.resolve("source"), "source")
    val other = Files.writeString(directory.resolve("other"), "other")
    val original = LinuxNative.snapshot()
    val different = object : NativeEngine by original {}
    val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(path).build()
    val wrongPolicy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(other).build()
    val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
    val local = PreparedResourceSet.capture(policy.definition, environment.native)
    val foreign = PreparedResourceSet.capture(policy.definition, different)
    try {
        var stores = 0
        val afterStore: () -> Unit = { stores++ }
        val wrongPolicyShell = PreparedLandlock.allocateOwnedAcquisition(local, environment)
        check(runCatching { PreparedLandlock.prepareOwnedAcquisitionWithPostStore(wrongPolicy.definition, environment, wrongPolicyShell, afterStore) }.isFailure)
        val wrongEngineShell = PreparedLandlock.allocateOwnedAcquisition(foreign, environment)
        check(runCatching { PreparedLandlock.prepareOwnedAcquisitionWithPostStore(policy.definition, environment, wrongEngineShell, afterStore) }.isFailure)
        check(stores == 0 && local.grants.all { it.path.descriptor.isLiveForIo() } && foreign.grants.all { it.path.descriptor.isLiveForIo() })
    } finally {
        local.retire()
        foreign.retire()
    }
}

internal fun probePlan(directory: Path) {
    val application = Files.createDirectory(directory.resolve("application"))
    val support = Files.writeString(directory.resolve("runtime.jar"), "reviewed-runtime")
    val real = LinuxNative.snapshot()
    val failure = IllegalStateException("before support close")
    var armed = false
    var selected: FileDescriptor<*, FdState.Open, FdOwnership.Owned>? = null
    val attempts = mutableListOf<Int>()
    val native = object : NativeEngine by real {
        override val fileSystem = object : NativeFileSystem by real.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                attempts.add(fd.value)
                if (armed) {
                    armed = false
                    selected = fd
                    throw failure
                }
                return real.fileSystem.close(fd)
            }
        }
    }
    val policy = CanonicalPolicyArtifact.worker(
        RuntimeProfile.HOTSPOT_JIT,
        WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(application)
            .allowFsRead(support)
            .build(),
    )
    val observation = HelperSecurityObservation().observeAncestry(Pid(ProcessHandle.current().pid().toInt()), native.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
    val resources = PreparedResourceSet.capture(policy.definition, native)
    val borrowed = resources.grants.map { it.path.descriptor }

    fun sha(bytes: ByteArray) = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    val binding = HelperBinding(observation.identity.pid, observation.identity.startTimeTicks, 1, resources.generation, sha(policy.toJson().toByteArray()))
    val plan = PreparedHelperReadPlan.capture(
        policy,
        resources,
        binding,
        listOf(ReviewedHelperSupport(support, sha("reviewed-runtime".toByteArray()))),
        HelperSupportLifetime.NoWriters,
        native,
        observation.ancestry,
    )
    armed = true
    check(runCatching { plan.retire() }.exceptionOrNull() === failure)
    val retained = checkNotNull(selected)
    check(retained.isLiveForIo())
    check(borrowed.all { it.isLiveForIo() })
    plan.retire()
    check(!retained.isLiveForIo()) { "plan must retry the retained support owner" }
    check(attempts.count { it == retained.value } == 2)
    check(borrowed.all { it.isLiveForIo() })
    resources.retire()
}

internal fun probeOperation(
    directory: Path,
    unknown: Boolean,
) {
    val jar = compileFixtureJar(directory, "Operation", "operation.jar")
    val real = LinuxNative.snapshot()
    val failure = IllegalStateException(if (unknown) "grant close returned no result" else "before grant close")
    var armed = false
    var selected: FileDescriptor<*, FdState.Open, FdOwnership.Owned>? = null
    val attempts = mutableListOf<Int>()
    val native = object : NativeEngine by real {
        override val fileSystem = object : NativeFileSystem by real.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                attempts.add(fd.value)
                if (armed) {
                    armed = false
                    selected = fd
                    if (unknown) real.fileSystem.close(fd).getOrThrow("fixture grant close")
                    throw failure
                }
                return real.fileSystem.close(fd)
            }
        }
    }
    LinuxNative.setEngine(native)
    try {
        URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
            val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar).build()
            val owner = PreparedOperationResources.resolve(RuntimeProfile.HOTSPOT_JIT, policy, loader.loadClass("fixture.Operation"), emptySet())
            armed = true
            check(runCatching { owner.retire() }.exceptionOrNull() === failure)
            val retained = checkNotNull(selected)
            check(attempts.size > 1) { "independent grants and artifact must be attempted" }
            if (unknown) {
                check(!retained.isLiveForIo())
                check(runCatching { owner.retire() }.exceptionOrNull() === failure) { "second retirement must retain the original close failure" }
                check(runCatching { owner.close() }.exceptionOrNull() === failure) { "public close must retain the original close failure" }
                check(attempts.count { it == retained.value } == 1) { "the dispatched grant close must never replay" }
            } else {
                check(retained.isLiveForIo())
                owner.retire()
                check(!retained.isLiveForIo()) { "operation owner must retry the retained grant" }
                check(attempts.count { it == retained.value } == 2)
            }
        }
    } finally {
        LinuxNative.resetToDefault()
    }
}

internal fun probeLandlock(
    directory: Path,
    newPreparedLandlock: (PreparedResourceSet, LandlockRuleset<RulesetState.Building>) -> PreparedLandlock,
) {
    val path = Files.writeString(directory.resolve("grant"), "grant")
    val real = LinuxNative.snapshot()
    val failure = IllegalStateException("before ruleset close")
    var target = -1
    var armed = false
    val attempts = mutableListOf<Int>()
    val native = object : NativeEngine by real {
        override val fileSystem = object : NativeFileSystem by real.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                attempts.add(fd.value)
                if (armed && fd.value == target) {
                    armed = false
                    throw failure
                }
                return real.fileSystem.close(fd)
            }
        }
    }
    val outcome = NativeArena.ofConfined().use { arena ->
        with(arena) { Landlock.tryCreateRuleset(Landlock.LANDLOCK_ACCESS_FS_READ_FILE, 0L, 1, native) }
    }
    check(outcome is LandlockFdOutcome.Ok) { "Landlock ruleset unavailable: $outcome" }
    val ruleset = LandlockRuleset<RulesetState.Building>(outcome.fd, native)
    target = outcome.fd.value
    val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(path).build()
    val resources = PreparedResourceSet.capture(policy.definition, native)
    val owner = newPreparedLandlock(resources, ruleset)
    armed = true
    check(runCatching { owner.retire() }.exceptionOrNull() === failure)
    check(outcome.fd.isLiveForIo()) { "predispatch ruleset close must retain its owner" }
    check(resources.grants.all { !it.path.descriptor.isLiveForIo() })
    owner.retire()
    check(!outcome.fd.isLiveForIo())
    check(attempts.count { it == target } == 2)
}

internal fun forgedLegacyControlOps(): LegacyControlOps =
    object : LegacyControlOps {
        private fun reject(): Nothing = error("forged control must not be invoked")

        override fun contextMatches(
            key: LegacyOwnershipKey,
            candidateGate: Any,
            candidateManager: java.util.concurrent.ThreadPoolExecutor,
            candidateEnvironment: InstallationEnvironment,
            candidateEffects: LegacyAcquisitionEffects,
        ) = reject()

        override fun isCurrent(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
        ) = reject()

        override fun isOnManager(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
        ) = reject()

        override fun matchesDirectCommitted(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
            permit: DirectClaimPermit,
            domain: OwnedDomain,
            action: DirectClaimAction,
        ) = reject()

        override fun boundaryQuiescent(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
            permit: LegacyDrainPermit,
        ) = reject()

        override fun drainEpoch(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
            permit: LegacyDrainPermit,
        ) = reject()

        override fun canReserve(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
            expectedEpoch: Long,
            permit: LegacyDrainPermit,
        ) = reject()

        override fun releaseClean(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
        ) = reject()

        override fun acknowledgeClean(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
        ) = reject()

        override fun commitDomain(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
            domain: OwnedDomain,
            ref: java.util.concurrent.atomic.AtomicReference<OwnedDomain?>,
        ) = reject()

        override fun nextGeneration(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
        ) = reject()

        override fun retireStopped(
            candidate: LegacyAcquisition,
            key: LegacyOwnershipKey,
        ) = reject()
    }
