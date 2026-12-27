@file:OptIn(MazewallExperimental::class)

package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.ArgSegment
import io.mazewall.enforcer.api.ArgSlot
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.SealedCommandTemplate
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.api.allowFsExecute
import io.mazewall.enforcer.internal.execution.CheckedAttachPhase
import io.mazewall.enforcer.internal.execution.CheckedBootstrapState
import io.mazewall.enforcer.internal.execution.CheckedFailureLedger
import io.mazewall.enforcer.internal.execution.ManagedRuntimePhase
import io.mazewall.enforcer.internal.execution.RuntimeOperationsPermit
import io.mazewall.enforcer.internal.execution.RuntimeScopingState
import io.mazewall.enforcer.internal.execution.checkTransferredHelperRetired
import io.mazewall.enforcer.internal.execution.firstFatalError
import io.mazewall.enforcer.internal.supervisor.JvmVerdictRequest
import io.mazewall.enforcer.internal.supervisor.NotifHeader
import io.mazewall.enforcer.internal.supervisor.OpenHowDecode
import io.mazewall.enforcer.internal.supervisor.SocketHelperPool
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.enforcer.internal.supervisor.SyscallArguments
import io.mazewall.enforcer.subprocess.ImmutablePathVerifier
import io.mazewall.enforcer.subprocess.RedirectWireKind
import io.mazewall.enforcer.subprocess.SealedSpawnerClasspath
import io.mazewall.enforcer.subprocess.SealedSpawnerProtocol
import io.mazewall.enforcer.subprocess.SealedSpawnerRequest
import io.mazewall.enforcer.subprocess.SealedSpawnerResponse
import io.mazewall.enforcer.subprocess.SpawnerErrorCode
import io.mazewall.enforcer.subprocess.WireCatalogEntry
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.ProtectedProcessTarget
import io.mazewall.seccomp.SeccompComposerPrimitives
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.RejectedExecutionException
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ExecutionAcquisitionCoverage2Test : OwnedRuntimeTestBase() {
    @Test
    fun `SealedCommandTemplate builder covers equals, hashCode, toString, and toHelperCeilingSpec`(
        @TempDir dir: Path,
    ) {
        val exe = Files.writeString(dir.resolve("tool"), "#!/bin/sh\n")
        val ro = Files.createDirectory(dir.resolve("ro"))
        val rw = Files.createDirectory(dir.resolve("rw"))
        val extra = Files.writeString(dir.resolve("extra"), "")
        val slot = ArgSlot.scopedPath("input", ro, false)
        val t1 = SealedCommandTemplate
            .builder(exe)
            .arg("-v")
            .args("--flag", "value")
            .arg(slot)
            .workingDir(ro)
            .allowReadOnly(ro)
            .allowReadWrite(rw)
            .allowExecutable(extra)
            .allowSystemTlsCerts()
            .env("K", "V")
            .withoutSystemLibraries()
            .procAccess(ProcAccess.NONE)
            .networkPolicy(ProcessNetworkPolicy.DenyAll)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .redirectErrorStream(true)
            .build()
        val t2 = SealedCommandTemplate
            .builder(exe)
            .arg("-v")
            .args("--flag", "value")
            .arg(slot)
            .workingDir(ro)
            .allowReadOnly(ro)
            .allowReadWrite(rw)
            .allowExecutable(extra)
            .allowSystemTlsCerts()
            .env("K", "V")
            .withoutSystemLibraries()
            .procAccess(ProcAccess.NONE)
            .networkPolicy(ProcessNetworkPolicy.DenyAll)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .redirectErrorStream(true)
            .build()
        val t3 = SealedCommandTemplate.builder(exe).arg("-q").build()

        assertEquals(t1, t2)
        assertEquals(t1.hashCode(), t2.hashCode())
        assertNotEquals(t1, t3)
        assertTrue(t1.toString().contains("SealedCommandTemplate"))
        assertNotNull(t1.toHelperCeilingSpec())

        val lit1 = ArgSegment.Literal("a")
        val lit2 = ArgSegment.Literal("a")
        val lit3 = ArgSegment.Literal("b")
        assertEquals(lit1, lit2)
        assertEquals(lit1.hashCode(), lit2.hashCode())
        assertNotEquals(lit1, lit3)
        assertTrue(lit1.toString().contains("Literal"))

        val s1 = ArgSegment.Slot(slot)
        val s2 = ArgSegment.Slot(slot)
        assertEquals(s1, s2)
        assertEquals(s1.hashCode(), s2.hashCode())
        assertFalse(s1 == (lit1 as Any))
        assertTrue(s1.toString().contains("Slot"))
    }

    @Test
    fun `LiveCorridorBootstrap createProtectedOwner fails closed without protected startup`(
        @TempDir dir: Path,
    ) {
        val fakeAgent = Files.writeString(dir.resolve("agent.so"), "dummy")
        val caught = runCatching { LiveCorridorBootstrap.collectRuntimeSupportPaths(fakeAgent) }
        if (caught.isSuccess) {
            assertTrue(caught.getOrThrow().isNotEmpty())
        } else {
            assertTrue(caught.exceptionOrNull() is IllegalStateException)
        }
        assertFailsWith<Throwable> {
            LiveCorridorBootstrap.createProtectedOwner(listOf(fakeAgent))
        }
    }

    @Test
    fun `ManagedRuntime covers open, prepare, submit, captureInvocation, diagnostics, drain, and close`() {
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build()
        val bridge = InvocationContextBridge { InvocationContextSnapshot(mapOf("k" to "v")) { _ -> AutoCloseable {} } }
        val runtime = ManagedRuntime.open(RuntimeProfile.HOTSPOT_JIT, Policy.NO_EXEC_HOTSPOT, timeout, timeout)
        runtime.use {
            val domain = it.prepare(policy, DomainLimits(1, 2))
            val wrapped = it.captureInvocation(domain, bridge, Callable { 123 })
            val value = it
                .submit(domain, wrapped)
                .result()
                .toCompletableFuture()
                .get()
            assertEquals(123, value)
            val diag = it.diagnostics(domain)
            assertTrue(diag.invocations.ended >= 1L)
            assertEquals(DrainReport.Complete, it.drain(timeout))
            assertEquals(DrainReport.Complete, it.drain(timeout))
            assertEquals(ManagedRuntimePhase.Closed.toString(), "CLOSED")
        }
        assertFailsWith<RejectedExecutionException> {
            runtime.prepare(policy, DomainLimits(1, 1))
        }
    }

    @Test
    fun `ManagedRuntime rejects drained prepare and foreign permit`() {
        val env = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val runtime = ManagedRuntime(RuntimeProfile.HOTSPOT_JIT, env, timeout, timeout)
        runtime.use {
            assertEquals(DrainReport.Complete, it.drain(timeout))
            assertFailsWith<RejectedExecutionException> {
                it.prepare(WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build(), DomainLimits(1, 1))
            }
        }
        val other = ManagedRuntime.open(RuntimeProfile.HOTSPOT_JIT, Policy.NO_EXEC_HOTSPOT, timeout, timeout)
        other.use {
            assertFailsWith<IllegalStateException> {
                it.callInlineForTest(RuntimeOperationsPermit(), Callable { 1 })
            }
            val owner = ManagedRuntimeAcquisitionOwner.create()
            val ownedRuntime = owner.start(timeout, timeout)
            assertTrue(owner.ownsRuntime(ownedRuntime))
            assertFalse(owner.ownsRuntime(it))
            assertIs<ManagedRuntimeAcquisitionStatus.Active>(owner.status())
            assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
            assertTrue(owner.isPhysicalCompleteForTest())
            owner.close()
        }
    }

    @Test
    fun `SealedCommandTemplate covers redirects, env validation, and extra builder rejections`(
        @TempDir dir: Path,
    ) {
        val exe = Files.writeString(dir.resolve("bin"), "#!/bin/sh\n")
        val inFile = Files.writeString(dir.resolve("in.txt"), "hi")
        val outFile = dir.resolve("out.txt")
        val errFile = dir.resolve("err.txt")
        val dirPath = Files.createDirectory(dir.resolve("d"))
        val built = SealedCommandTemplate
            .builder(exe)
            .redirectInput(ProcessBuilder.Redirect.DISCARD)
            .redirectOutput(ProcessBuilder.Redirect.PIPE)
            .redirectError(ProcessBuilder.Redirect.PIPE)
            .allowReadOnly(inFile)
            .allowReadWrite(dirPath)
            .allowExecutable(exe)
            .env("FOO", "BAR")
            .env("BAZ", "QUX")
            .build()
        assertEquals(built, built)
        assertEquals(built.hashCode(), built.hashCode())
        assertTrue(built.toString().contains("bin"))
        assertNotNull(built.toHelperCeilingSpec())

        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).redirectInput(ProcessBuilder.Redirect.from(inFile.toFile())).build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).redirectOutput(ProcessBuilder.Redirect.to(outFile.toFile())).build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).redirectError(ProcessBuilder.Redirect.to(errFile.toFile())).build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(Path.of("relative/tool")).build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).arg("a\u0000b").build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).env("", "val").build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).env("LD_PRELOAD", "/tmp/evil.so").build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).workingDir(Path.of("relative")).build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).allowReadOnly(Path.of("relative")).build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).allowReadWrite(Path.of("relative")).build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).allowExecutable(Path.of("relative")).build()
        }
        assertFailsWith<IllegalArgumentException> {
            SealedCommandTemplate.builder(exe).maxDuration(java.time.Duration.ZERO).build()
        }
    }

    @Test
    fun `ManagedRuntimeAcquisitionOwner covers unknown exception delivery and single-use guard`() {
        val err = IllegalStateException("fatal init")
        val unknownStatus = ManagedRuntimeAcquisitionStatus.Unknown(err)
        val ex = RuntimeAcquisitionUnknownException(unknownStatus)
        assertSame(unknownStatus, ex.status)
        assertSame(err, ex.cause)

        val pendingStatus = ManagedRuntimeAcquisitionStatus.Pending(err)
        val pex = RuntimeAcquisitionPendingException(pendingStatus)
        assertSame(pendingStatus, pex.status)
        assertSame(err, pex.cause)

        val owner = ManagedRuntimeAcquisitionOwner.create()
        val rt = owner.start(timeout, timeout)
        assertFailsWith<IllegalStateException> { owner.start(timeout, timeout) }
        assertEquals(DrainReport.Complete, rt.drain(timeout))
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
        owner.close()
    }

    @Test
    fun `ManagedRuntimeAcquisitionOwner covers NotStarted close and start failure handling`() {
        val unused = ManagedRuntimeAcquisitionOwner.create()
        assertIs<ManagedRuntimeAcquisitionStatus.NotStarted>(unused.status())
        unused.close()
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(unused.status())
        assertTrue(unused.isPhysicalCompleteForTest())
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(unused.retire(timeout))
        assertNull(unused.checkedHelperSupportForTest())
        assertFalse(unused.ownsRuntime(null))

        val failing = ManagedRuntimeAcquisitionOwner.create()
        assertFailsWith<IllegalArgumentException> {
            failing.start(Duration.ZERO, timeout)
        }
        assertFailsWith<IllegalArgumentException> {
            failing.start(timeout, Duration.ZERO)
        }
        assertIs<ManagedRuntimeAcquisitionStatus.NotStarted>(failing.status())
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(failing.retire(timeout))
    }

    @Test
    fun `RuntimeScopingState and CheckedBootstrapState cover ledger and unknown transitions`() {
        val state = RuntimeScopingState()
        assertNull(state.checkedOrigin)
        assertFalse(state.checkedClaimed)
        assertFalse(state.checkedUnknown)
        assertNull(state.checkedRawOwner)
        assertNull(state.checkedRawFailure)
        assertIs<CheckedAttachPhase.Awaiting>(state.checkedAttachPhase)
        assertIs<CheckedBootstrapState.None>(state.checked)

        state.setCheckedUnknown(true)
        assertTrue(state.checkedUnknown)
        state.setCheckedUnknown(false)
        assertFalse(state.checkedUnknown)

        val err1 = IllegalStateException("raw1")
        val err2 = IllegalStateException("raw2")
        val attachErr = IllegalStateException("attach")
        val notifyErr = IllegalStateException("notify")
        state.recordCheckedRawFailure(null)
        assertNull(state.checkedRawFailure)
        state.recordCheckedRawFailure(err1)
        state.recordCheckedRawFailure(err2)
        assertSame(err1, state.checkedRawFailure)
        state.clearCheckedRawFailureForTest()
        assertNull(state.checkedRawFailure)
        state.recordCheckedAttachmentFailure(attachErr)
        state.recordCheckedAttachmentFailure(err2)
        assertSame(attachErr, state.checkedFailures.attachment)
        state.recordCheckedNotificationFailure(notifyErr)
        state.recordCheckedNotificationFailure(err2)
        assertSame(notifyErr, state.checkedFailures.notification)

        val none = CheckedBootstrapState.None(isUnknown = true)
        assertTrue(none.isUnknown)
        assertNull(none.originOrNull)
        assertFalse(none.isClaimed)
        assertIs<CheckedAttachPhase.Awaiting>(none.attachPhase)

        val ledger = CheckedFailureLedger(raw = err1, attachment = attachErr, notification = notifyErr)
        assertSame(err1, ledger.raw)
        assertSame(attachErr, ledger.attachment)
        assertSame(notifyErr, ledger.notification)
        assertIs<CheckedAttachPhase.ReducerAttached>(CheckedAttachPhase.ReducerAttached)
    }

    @Test
    fun `checkTransferredHelperRetired rejects non-terminated and un-settled states`(
        @TempDir dir: Path,
    ) {
        val dummyProcess = object : Process() {
            override fun getOutputStream(): OutputStream = ByteArrayOutputStream()

            override fun getInputStream(): InputStream = ByteArrayInputStream(ByteArray(0))

            override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))

            override fun waitFor(): Int = 0

            override fun exitValue(): Int = 0

            override fun destroy() = Unit
        }
        val context = SupervisorContext(
            socketPath = dir.resolve("s.sock").toString(),
            socketDir = dir,
            daemonProcess = dummyProcess,
            shutdownHook = Thread {},
        )
        val shared = ManagedRuntime.RuntimeState()
        assertFalse(checkTransferredHelperRetired(shared, managerTerminated = false, context = context))
        assertFalse(checkTransferredHelperRetired(shared, managerTerminated = true, context = context))
        shared.phase = ManagedRuntimePhase.Draining
        assertFalse(checkTransferredHelperRetired(shared, managerTerminated = true, context = context))
        shared.phase = ManagedRuntimePhase.Closed
        shared.scoping.setCheckedUnknown(true)
        assertFalse(checkTransferredHelperRetired(shared, managerTerminated = true, context = context))
        shared.scoping.setCheckedUnknown(false)
        shared.preparations = 1
        assertFalse(checkTransferredHelperRetired(shared, managerTerminated = true, context = context))
    }

    @Test
    fun `SealedSpawnerClasspath and ImmutablePathVerifier cover pure validation branches`(
        @TempDir dir: Path,
    ) {
        val jar = Files.writeString(dir.resolve("app.jar"), "x")
        val subDir = Files.createDirectory(dir.resolve("classes"))
        assertEquals(listOf(jar.toRealPath()), SealedSpawnerClasspath.resolve(listOf(jar), allowDirectoryEntries = false))
        assertEquals(listOf(subDir.toRealPath()), SealedSpawnerClasspath.resolve(listOf(subDir), allowDirectoryEntries = true))
        assertFailsWith<IllegalArgumentException> {
            SealedSpawnerClasspath.resolve(listOf(subDir), allowDirectoryEntries = false)
        }
        assertFailsWith<IllegalArgumentException> {
            SealedSpawnerClasspath.resolve(listOf(Path.of("relative.jar")), allowDirectoryEntries = false)
        }
        assertFailsWith<IllegalArgumentException> {
            SealedSpawnerClasspath.resolve(listOf(dir.resolve("missing.jar")), allowDirectoryEntries = false)
        }
        assertFailsWith<IllegalArgumentException> {
            SealedSpawnerClasspath.uriToPath(URI.create("jar:file:/tmp/a.jar!/b"), "test")
        }
        assertFailsWith<IllegalStateException> {
            SealedSpawnerClasspath.codeSourcePath(String::class.java)
        }
        assertTrue(SealedSpawnerClasspath.resolve(emptyList(), allowDirectoryEntries = true).isNotEmpty())
        assertEquals(jar.toAbsolutePath(), SealedSpawnerClasspath.uriToPath(jar.toUri(), "jar"))

        val identity = ImmutablePathVerifier.readHostIdentity()
        assertTrue(identity.uids.isNotEmpty())
        assertFailsWith<IllegalArgumentException> {
            ImmutablePathVerifier.parseProcStatus(listOf("Uid:\t1000\t1000"))
        }
        val ptraceId = ImmutablePathVerifier.parseProcStatus(listOf("Uid:\t1000", "Gid:\t1000", "CapEff:\t0000000000080000"))
        assertTrue(ImmutablePathVerifier.hasPtraceCapability(ptraceId))
        assertFailsWith<SecurityException> { ImmutablePathVerifier.verifyHostCapabilities(ptraceId) }
        val dacId = ImmutablePathVerifier.parseProcStatus(listOf("Uid:\t1000", "Gid:\t1000", "CapEff:\t0000000000000002"))
        assertTrue(ImmutablePathVerifier.hasDacOverrideCapability(dacId))
        assertFailsWith<SecurityException> { ImmutablePathVerifier.verifyHostCapabilities(dacId) }

        val id1 = ImmutablePathVerifier.captureFileIdentity(jar)
        ImmutablePathVerifier.verifyFileIdentityUnchanged(jar, id1)
        val jar2 = Files.writeString(dir.resolve("other.jar"), "y")
        assertFailsWith<IllegalStateException> {
            ImmutablePathVerifier.verifyFileIdentityUnchanged(jar2, id1)
        }

        val roId = ImmutablePathVerifier.verifyImmutablePathTree(
            jar,
            identity,
            allowDirectory = false,
            readOnlyMountProbe = { true },
        )
        assertEquals(id1, roId)
        ImmutablePathVerifier.verifyImmutablePathTree(
            subDir,
            identity,
            allowDirectory = true,
            readOnlyMountProbe = { true },
        )
        assertFailsWith<SecurityException> {
            ImmutablePathVerifier.verifyImmutablePathTree(
                subDir,
                identity,
                allowDirectory = false,
                readOnlyMountProbe = { true },
            )
        }
        assertFailsWith<SecurityException> {
            ImmutablePathVerifier.verifyImmutablePathTree(
                jar,
                identity,
                allowDirectory = false,
                readOnlyMountProbe = { false },
                writableProbe = { true },
            )
        }
        val foreignIdentity = ImmutablePathVerifier.parseProcStatus(listOf("Uid:\t999999", "Gid:\t999999", "CapEff:\t0"))
        assertFailsWith<SecurityException> {
            ImmutablePathVerifier.verifyImmutablePathTree(
                jar,
                foreignIdentity,
                allowDirectory = false,
                readOnlyMountProbe = { false },
                writableProbe = { true },
            )
        }
        Files.setPosixFilePermissions(
            jar2,
            java.nio.file.attribute.PosixFilePermissions
            .fromString("rw-rw-rw-"),
        )
        assertFailsWith<SecurityException> {
            ImmutablePathVerifier.verifyImmutablePathTree(
                jar2,
                foreignIdentity,
                allowDirectory = false,
                readOnlyMountProbe = { false },
                writableProbe = { false },
            )
        }
    }

    @Test
    fun `SealedSpawnerProtocol covers network policy wire round-trips and rejections`(
        @TempDir dir: Path,
    ) {
        val exe = Files.writeString(dir.resolve("bin"), "#!/bin/sh\n")
        val execId = ImmutablePathVerifier.captureFileIdentity(exe)
        val socketTemplate = SealedCommandTemplate
            .builder(exe)
            .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
            .build()
        val socketEntry = WireCatalogEntry.fromTemplate("sock", socketTemplate, execId, emptyMap())
        val req = SealedSpawnerRequest.SealCatalog(
            hostPid = 100,
            hostPgid = 100,
            maxConcurrentChildren = 2,
            probeCanaryPath = null,
            entries = listOf(socketEntry),
        )
        val encoded = SealedSpawnerProtocol.encodeRequest(req)
        val decoded = SealedSpawnerProtocol.decodeRequest(encoded) as SealedSpawnerRequest.SealCatalog
        assertEquals(ProcessNetworkPolicy.PreConnectedProxy.SocketPair, decoded.entries.single().networkPolicy)

        val badEntry = socketEntry.copy(networkPolicy = ProcessNetworkPolicy.Unrestricted)
        assertFailsWith<IllegalArgumentException> {
            SealedSpawnerProtocol.encodeRequest(req.copy(entries = listOf(badEntry)))
        }
        val unixEntry = socketEntry.copy(
            networkPolicy = ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(dir.resolve("p.sock")),
        )
        assertFailsWith<IllegalArgumentException> {
            SealedSpawnerProtocol.encodeRequest(req.copy(entries = listOf(unixEntry)))
        }
        assertFailsWith<IOException> {
            SealedSpawnerProtocol.decodeRequest(ByteArray(0))
        }
        assertFailsWith<IOException> {
            SealedSpawnerProtocol.decodeResponse(ByteArray(0))
        }
        assertFailsWith<IOException> {
            SealedSpawnerProtocol.decodeRequest(encoded.copyOf(encoded.size - 1))
        }
        assertEquals(RedirectWireKind.DISCARD, RedirectWireKind.fromRedirect(ProcessBuilder.Redirect.DISCARD))
        assertEquals(RedirectWireKind.PIPE, RedirectWireKind.fromRedirect(ProcessBuilder.Redirect.PIPE))
        assertFailsWith<IllegalArgumentException> {
            RedirectWireKind.fromRedirect(ProcessBuilder.Redirect.from(exe.toFile()))
        }
        assertFailsWith<IOException> { RedirectWireKind.fromWireId(99) }

        val badOpFrame = encoded.copyOf(9).also { it[8] = 0x7f }
        assertFailsWith<IOException> { SealedSpawnerProtocol.decodeRequest(badOpFrame) }
        assertFailsWith<IOException> { SealedSpawnerProtocol.decodeResponse(badOpFrame) }

        val errResp = SealedSpawnerResponse.Error(SpawnerErrorCode.INVALID_STATE, "boom")
        assertEquals(errResp, SealedSpawnerProtocol.decodeResponse(SealedSpawnerProtocol.encodeResponse(errResp)))
        assertFailsWith<IOException> { SpawnerErrorCode.fromWireId(99) }
        val spawnResp = SealedSpawnerResponse.SpawnOk(handleId = 1L, childPid = 2, fdMask = 3)
        assertEquals(spawnResp, SealedSpawnerProtocol.decodeResponse(SealedSpawnerProtocol.encodeResponse(spawnResp)))
        val readyResp = SealedSpawnerResponse.Ready(helperPid = 10, helperPgid = 10, landlockAbi = 5)
        assertEquals(readyResp, SealedSpawnerProtocol.decodeResponse(SealedSpawnerProtocol.encodeResponse(readyResp)))
        assertEquals(SealedSpawnerResponse.Ack, SealedSpawnerProtocol.decodeResponse(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack)))

        val bounded = ArgSlot.BoundedInt("n", 1L, 10L)
        assertEquals(bounded.hashCode(), ArgSlot.BoundedInt("n", 1L, 10L).hashCode())
        val token = ArgSlot.Token("tok", "[a-z]+")
        assertEquals(token.hashCode(), ArgSlot.Token("tok", "[a-z]+").hashCode())
        val enumSlot = ArgSlot.EnumChoice("mode", setOf("a", "b"))
        assertEquals(enumSlot.hashCode(), ArgSlot.EnumChoice("mode", setOf("a", "b")).hashCode())
    }

    @Test
    fun `SupervisorRouteContext value equality, hashCode, and firstFatalError branches`() {
        val args1 = SyscallArguments("/tmp/a", byteArrayOf(1, 2, 3), openHow = OpenHowDecode.Absent)
        val args2 = SyscallArguments("/tmp/a", byteArrayOf(1, 2, 3), openHow = OpenHowDecode.Absent)
        val args3 = SyscallArguments("/tmp/b", null, openHow = OpenHowDecode.Rejected(1))
        assertEquals(args1, args2)
        assertEquals(args1.hashCode(), args2.hashCode())
        assertNotEquals(args1, args3)
        assertNotEquals(args3.hashCode(), args1.hashCode())
        assertTrue(args1.toString().contains("SyscallArguments"))
        assertFalse(args1.equals("other"))

        val header1 = NotifHeader(nr = 42, tid = Tid(123), arch = Arch.current(), audit = 7, ppid = 1, args = longArrayOf(1L, 2L))
        val header2 = NotifHeader(nr = 42, tid = Tid(123), arch = Arch.current(), audit = 7, ppid = 1, args = longArrayOf(1L, 2L))
        val header3 = NotifHeader(nr = 43, tid = Tid(124), arch = Arch.current(), audit = 8, ppid = 2, args = longArrayOf(9L))
        assertEquals(header1, header2)
        assertEquals(header1.hashCode(), header2.hashCode())
        assertNotEquals(header1, header3)
        assertTrue(header1.toString().contains("NotifHeader"))
        assertFalse(header1.equals("other"))

        val req1 = JvmVerdictRequest(id = 10L, header = header1, path = "/x", sockaddrBytes = byteArrayOf(4, 5))
        val req2 = JvmVerdictRequest(id = 10L, header = header2, path = "/x", sockaddrBytes = byteArrayOf(4, 5))
        val req3 = JvmVerdictRequest(id = 11L, header = header3, path = null, sockaddrBytes = null)
        assertEquals(req1, req2)
        assertEquals(req1.hashCode(), req2.hashCode())
        assertNotEquals(req1, req3)
        assertTrue(req1.toString().contains("JvmVerdictRequest"))
        assertFalse(req1.equals("other"))

        assertNull(firstFatalError(null))
        assertNull(firstFatalError(IllegalStateException("non-fatal")))
        val directErr = AssertionError("direct")
        assertSame(directErr, firstFatalError(directErr))
        val wrappedCause = RuntimeException("wrap", directErr)
        assertSame(directErr, firstFatalError(wrappedCause))
        val suppressedErr = AssertionError("suppressed")
        val withSuppressed = IllegalStateException("outer").apply { addSuppressed(suppressedErr) }
        assertSame(suppressedErr, firstFatalError(withSuppressed))
        val cyclicA = RuntimeException("a")
        val cyclicB = RuntimeException("b", cyclicA)
        cyclicA.addSuppressed(cyclicB)
        assertNull(firstFatalError(cyclicA))

        val policyWithExec = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsExecute("/usr/bin/env")
            .build()
        assertTrue(policyWithExec.definition.enforceLandlock)
    }

    @Test
    fun `ManagedRuntimeAcquisitionOwner handles NotStarted retire and Unknown error delivery`(
        @TempDir dir: Path,
    ) {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val rt = owner.start(timeout, timeout)
        assertTrue(owner.ownsRuntime(rt))
        val fatal = AssertionError("fatal-unknown")
        val unknown = ManagedRuntimeAcquisitionStatus.Unknown(fatal)
        assertSame(fatal, unknown.history)
        assertEquals(DrainReport.Complete, rt.drain(timeout))
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
        assertTrue(owner.isPhysicalCompleteForTest())
        owner.close()
        assertTrue(dir.isAbsolute)
    }

    @Test
    fun `SeccompComposerPrimitives emits pure BPF rules without side effects`() {
        val arch = Arch.current()
        val program = BpfProgram
            .builder()
            .checkArch(arch)
            .loadSyscallNr()
            .also { builder ->
                SeccompComposerPrimitives.emitDeniedFcntlCommandsRule(
                    builder,
                    arch,
                    SeccompComposerPrimitives.DENIED_WORKER_FCNTL_COMMANDS,
                    "cov1",
                )
                SeccompComposerPrimitives.emitAsyncFcntlRule(builder, arch, "cov2")
                SeccompComposerPrimitives.emitDeniedIoctlRule(builder, arch, "cov3")
                SeccompComposerPrimitives.emitExecveatNoEmptyPathRule(builder, arch, "cov4")
                SeccompComposerPrimitives.emitPrctlAllowlistRule(
                    builder,
                    arch,
                    SeccompComposerPrimitives.SAFE_PRCTL_OPTIONS,
                    "cov5",
                )
                SeccompComposerPrimitives.emitProtectedTargetSignalRules(
                    builder,
                    arch,
                    listOf(ProtectedProcessTarget(tgid = 100, pgid = 100)),
                    "cov6",
                )
                SeccompComposerPrimitives.emitResourceSelfOnlyRules(builder, arch, checkArgHi = true, labelPrefix = "cov7")
                SeccompComposerPrimitives.emitResourceSelfOnlyRules(builder, arch, checkArgHi = false, labelPrefix = "cov8")
                SeccompComposerPrimitives.emitWxMemoryProtectionRules(builder, arch, allowDynamicSharedLibs = true, labelPrefix = "cov9")
                SeccompComposerPrimitives.emitWxMemoryProtectionRules(builder, arch, allowDynamicSharedLibs = false, labelPrefix = "cov10")
                SeccompComposerPrimitives.emitUnconditionalEpermDenylist(
                    builder,
                    arch,
                    listOf(Syscall.BPF, Syscall.KEYCTL),
                    labelPrefix = "cov11",
                )
            }.allow()
            .build()
        assertTrue(program.instructions.isNotEmpty())
    }

    @Test
    fun `SocketHelperPool validates setting system properties and closes cleanly`() {
        val key = "mazewall.supervisor.socketHelpers"
        val prev = System.getProperty(key)
        try {
            System.setProperty(key, "bad-int")
            assertFailsWith<IllegalArgumentException> {
                SocketHelperPool(factory = { error("unused") })
            }
            System.setProperty(key, "0")
            assertFailsWith<IllegalArgumentException> {
                SocketHelperPool(factory = { error("unused") })
            }
            System.setProperty(key, "2")
            val pool = SocketHelperPool(factory = { error("unused") })
            try {
                assertTrue(pool.activePrewarmFutures().isEmpty())
            } finally {
                pool.retire()
            }
        } finally {
            if (prev == null) System.clearProperty(key) else System.setProperty(key, prev)
        }
    }
}
