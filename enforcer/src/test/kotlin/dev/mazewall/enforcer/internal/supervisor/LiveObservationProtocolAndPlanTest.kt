package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.internal.execution.HelperBinding
import dev.mazewall.enforcer.internal.execution.HelperSupportLifetime
import dev.mazewall.enforcer.internal.execution.LiveReadTarget
import dev.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import dev.mazewall.enforcer.internal.execution.PreparedResourceSet
import dev.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LiveObservationProtocolAndPlanTest {
    @TempDir
    lateinit var directory: Path

    private val realNative = LinuxNative.snapshot()

    @Test
    fun `LiveObservationProtocol preserves v1 observe and authorization round-trips while rejecting tampering`() {
        val deadline = ConfinedDeadline.mint(realNative) { 5_000_000_000 }
        val openNotif = SeccompNotification(
            id = 42L,
            pid = 999,
            arch = Arch.AUDIT_ARCH_X86_64,
            nr = Arch.AMD64[Syscall.OPEN],
            args = longArrayOf(0x2000L, NativeConstants.O_CLOEXEC.toLong(), 0L, 0L, 0L, 0L),
        )
        val observeBytes = LiveObservationProtocol.request(openNotif, 1L, deadline)
        val parsedObserve = LiveObservationProtocol.parseRequest(observeBytes, 0L)
        assertEquals(LiveObservationKind.Observe, parsedObserve.kind)
        assertEquals(1L, parsedObserve.sequence)
        assertEquals(999, parsedObserve.tid)

        val authBytes = LiveObservationProtocol.authorizationRequest(openNotif, 2L, deadline)
        val parsedAuth = LiveObservationProtocol.parseRequest(authBytes, 1L)
        assertEquals(LiveObservationKind.Authorize, parsedAuth.kind)
        assertEquals(2L, parsedAuth.sequence)
        assertEquals(NativeConstants.O_CLOEXEC, LiveObservationProtocol.expectedOpenFlags(openNotif))

        val version2 = authBytes.copyOf().also { ByteBuffer.wrap(it).putInt(4, 2) }
        assertFailsWith<IllegalArgumentException> { LiveObservationProtocol.parseRequest(version2, 1L) }
        val badKind = authBytes.copyOf().also { ByteBuffer.wrap(it).putInt(8, 3) }
        assertFailsWith<IllegalArgumentException> { LiveObservationProtocol.parseRequest(badKind, 1L) }

        val denyWire = LiveObservationProtocol.authorizationResponse(authBytes, LiveAuthorizationVerdict.Deny)
        assertEquals(LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES, denyWire.size)
        val parsedDeny = LiveObservationProtocol.parseAuthorizationHeader(authBytes, denyWire, NativeConstants.O_CLOEXEC)
        kotlin.test.assertSame(LiveAuthorizationHeader.Denied, parsedDeny)

        val tamperedDeny = denyWire.copyOf().also { ByteBuffer.wrap(it).putInt(LiveObservationProtocol.REQUEST_BYTES + 4, 1) }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(authBytes, tamperedDeny, NativeConstants.O_CLOEXEC)
        }
        val tamperedDenyInvocation = denyWire.copyOf().also {
            ByteBuffer.wrap(it).putLong(LiveObservationProtocol.REQUEST_BYTES + Int.SIZE_BYTES * 6, 1L)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(authBytes, tamperedDenyInvocation, NativeConstants.O_CLOEXEC)
        }
        val tamperedDenyPublication = denyWire.copyOf().also {
            ByteBuffer.wrap(it).putLong(LiveObservationProtocol.REQUEST_BYTES + Int.SIZE_BYTES * 6 + Long.SIZE_BYTES, 1L)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(authBytes, tamperedDenyPublication, NativeConstants.O_CLOEXEC)
        }

        val allowVerdict = LiveAuthorizationVerdict.AuthorizeRead(
            HelperPurpose.Application,
            0,
            "sub/hello.txt",
            NativeConstants.O_CLOEXEC,
            invocationId = 11L,
            publicationId = 12L,
        )
        val allowWire = LiveObservationProtocol.authorizationResponse(authBytes, allowVerdict)
        val headerBytes = allowWire.copyOfRange(0, LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES)
        val header = LiveObservationProtocol.parseAuthorizationHeader(
            authBytes,
            headerBytes,
            NativeConstants.O_CLOEXEC,
        ) as LiveAuthorizationHeader.Authorized
        assertEquals(11L, header.invocationId)
        assertEquals(12L, header.publicationId)
        assertEquals(
            allowVerdict,
            LiveObservationProtocol.parseAuthorizationVerdict(
                header,
                allowWire.copyOfRange(LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES, allowWire.size),
            ),
        )
        val zeroInvocationHeader = headerBytes.copyOf().also {
            ByteBuffer.wrap(it).putLong(LiveObservationProtocol.REQUEST_BYTES + Int.SIZE_BYTES * 6, 0L)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(authBytes, zeroInvocationHeader, NativeConstants.O_CLOEXEC)
        }
        val zeroPublicationHeader = headerBytes.copyOf().also {
            ByteBuffer.wrap(it).putLong(LiveObservationProtocol.REQUEST_BYTES + Int.SIZE_BYTES * 6 + Long.SIZE_BYTES, 0L)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(authBytes, zeroPublicationHeader, NativeConstants.O_CLOEXEC)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(
                authBytes,
                headerBytes,
                0,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationVerdict(header, byteArrayOf(0xff.toByte(), 0xfe.toByte()))
        }
        assertFailsWith<IllegalArgumentException> {
            LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.Application, 0, "../escape", 0, 1L, 1L)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.RuntimeSupport, 0, ".", 0, 1L, 1L)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.RuntimeSupport, 1, "bad.txt", 0, 1L, 1L)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.Application, 0, "ok.txt", 0, 0L, 1L)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.Application, 0, "ok.txt", 0, 1L, 0L)
        }

        val badNotifs = listOf(
            openNotif.copy(arch = Arch.AUDIT_ARCH_AARCH64),
            openNotif.copy(nr = Arch.AMD64[Syscall.OPENAT2]),
            openNotif.copy(args = longArrayOf(0L, NativeConstants.O_CLOEXEC.toLong(), 0L, 0L, 0L, 0L)),
            openNotif.copy(args = longArrayOf(0x2000L, NativeConstants.O_DIRECTORY.toLong(), 0L, 0L, 0L, 0L)),
            openNotif.copy(args = longArrayOf(0x2000L, (NativeConstants.O_WRONLY or NativeConstants.O_TMPFILE).toLong(), 0x1B6L, 0L, 0L, 0L)),
            openNotif.copy(args = longArrayOf(0x2000L, (NativeConstants.O_WRONLY or NativeConstants.O_PATH).toLong(), 0L, 0L, 0L, 0L)),
            openNotif.copy(args = longArrayOf(0x2000L, 0x1_0000_0000L, 0L, 0L, 0L, 0L)),
            openNotif.copy(args = longArrayOf(0x2000L, (NativeConstants.O_WRONLY or NativeConstants.O_CREAT).toLong(), 0x200L, 0L, 0L, 0L)),
            openNotif.copy(nr = Arch.AMD64[Syscall.OPENAT], args = longArrayOf(5L, 0x2000L, 0L, 0L, 0L, 0L)),
        )
        badNotifs.forEach { bad -> assertNull(LiveObservationProtocol.expectedOpenFlags(bad)) }

        // At the kernel seccomp_notif boundary, non-zero rawMode without O_CREAT or execute bits with O_CREAT must fail closed.
        val createWriteFlags = (NativeConstants.O_WRONLY or NativeConstants.O_CREAT or NativeConstants.O_TRUNC or NativeConstants.O_CLOEXEC).toLong()
        assertNull(LiveObservationProtocol.parseLiveOpen(Arch.AUDIT_ARCH_X86_64, Arch.AMD64[Syscall.OPEN], longArrayOf(0x2000L, 0L, 42L, 0L, 0L, 0L)))
        assertNull(
            LiveObservationProtocol.parseLiveOpen(
                Arch.AUDIT_ARCH_X86_64,
                Arch.AMD64[Syscall.OPENAT],
                longArrayOf(NativeConstants.AT_FDCWD.toLong(), 0x2000L, createWriteFlags, 0x1EDL, 0L, 0L),
            ),
        )

        // O_WRONLY | O_CREAT preserves effective mode.
        val writeCreate = LiveObservationProtocol.parseLiveOpen(
            Arch.AUDIT_ARCH_X86_64,
            Arch.AMD64[Syscall.OPENAT],
            longArrayOf(
                NativeConstants.AT_FDCWD.toLong(),
                0x2000L,
                (NativeConstants.O_WRONLY or NativeConstants.O_CREAT or NativeConstants.O_TRUNC or NativeConstants.O_CLOEXEC).toLong(),
                0x1B6L,
                0L,
                0L,
            ),
        )
        assertEquals(0x1B6, writeCreate?.openMode)
    }

    @Test
    fun `PreparedHelperReadPlan resolveLiveRead confines application subtree and support files`() {
        val appRoot = Files.createDirectory(directory.resolve("app"))
        val siblingRoot = Files.createDirectory(directory.resolve("app-evil"))
        val nested = Files.createDirectories(appRoot.resolve("sub"))
        val allowedFile = Files.writeString(nested.resolve("data.txt"), "ok")
        val siblingFile = Files.writeString(siblingRoot.resolve("data.txt"), "bad")
        val outsideFile = Files.writeString(directory.resolve("secret.txt"), "secret")
        val supportFile = Files.writeString(directory.resolve("support.jar"), "support-bytes")
        val digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("support-bytes".toByteArray()))
        val pid = Pid(Math.toIntExact(ProcessHandle.current().pid()))
        val obs = HelperSecurityObservation().observeAncestry(pid, realNative.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        val worker = WorkerPolicyBuilder
            .denyList()
            .allowFsRead(appRoot)
            .allowFsRead(supportFile)
            .build()
        val artifact = CanonicalPolicyArtifact.worker(worker)
        val resources = PreparedResourceSet.capture(artifact.definition, realNative)
        try {
            val policyDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(artifact.toJson().toByteArray()))
            val binding = HelperBinding(pid, obs.identity.startTimeTicks, 7L, resources.generation, policyDigest)
            val plan = PreparedHelperReadPlan.capture(
                artifact,
                resources,
                binding,
                listOf(ReviewedHelperSupport(supportFile, digest)),
                HelperSupportLifetime.NoWriters,
                realNative,
                obs.ancestry,
            )
            assertEquals(LiveReadTarget(HelperPurpose.Application, 0, "sub/data.txt"), plan.resolveLiveRead(allowedFile.toString()))
            assertEquals(LiveReadTarget(HelperPurpose.RuntimeSupport, 1, "."), plan.resolveLiveRead(supportFile.toString()))
            for (rejected in listOf(
                "",
                "sub/data.txt",
                appRoot.toString(),
                "$appRoot/",
                "$appRoot//sub/data.txt",
                "$appRoot/./sub/data.txt",
                "$appRoot/../secret.txt",
                "$appRoot/sub/data.txt\u0000",
                siblingFile.toString(),
                outsideFile.toString(),
            )) {
                assertNull(plan.resolveLiveRead(rejected), "Expected rejection for $rejected")
            }
            plan.retire()
            assertNull(plan.resolveLiveRead(allowedFile.toString()))
        } finally {
            resources.retire()
        }
    }

    @Test
    fun `PreparedHelperReadPlan resolveLiveWrite and protocol 0x45 round-trip enforce writeRoot boundaries`() {
        val appRoot = Files.createDirectory(directory.resolve("read-root"))
        val writeRoot = Files.createDirectory(directory.resolve("write-root"))
        val nestedWrite = Files.createDirectories(writeRoot.resolve("out"))
        val writeTarget = nestedWrite.resolve("result.txt")
        val supportFile = Files.writeString(directory.resolve("support.jar"), "support-bytes")
        val digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("support-bytes".toByteArray()))
        val pid = Pid(Math.toIntExact(ProcessHandle.current().pid()))
        val obs = HelperSecurityObservation().observeAncestry(pid, realNative.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        val worker = WorkerPolicyBuilder
            .denyList()
            .allowFsRead(appRoot)
            .allowFsWrite(writeRoot)
            .allowFsRead(supportFile)
            .build()
        val artifact = CanonicalPolicyArtifact.worker(worker)
        val resources = PreparedResourceSet.capture(artifact.definition, realNative)
        try {
            val policyDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(artifact.toJson().toByteArray()))
            val binding = HelperBinding(pid, obs.identity.startTimeTicks, 8L, resources.generation, policyDigest)
            val plan = PreparedHelperReadPlan.capture(
                artifact,
                resources,
                binding,
                listOf(ReviewedHelperSupport(supportFile, digest)),
                HelperSupportLifetime.NoWriters,
                realNative,
                obs.ancestry,
            )
            assertEquals(setOf(appRoot.toRealPath(), writeRoot.toRealPath()), plan.protectedRootPaths)
            assertEquals(writeRoot.toRealPath(), plan.writeRootPath)
            assertEquals(HelperPurpose.ApplicationWrite, plan.manifest.capabilities[2].purpose)
            assertEquals(LiveReadTarget(HelperPurpose.ApplicationWrite, 2, "out/result.txt"), plan.resolveLiveWrite(writeTarget.toString()))
            assertNull(plan.resolveLiveWrite(appRoot.resolve("data.txt").toString()))
            assertNull(plan.resolveLiveWrite(writeRoot.toString()))
            assertNull(plan.resolveLiveRead(writeTarget.toString()))

            val deadline = ConfinedDeadline.mint(realNative) { 5_000_000_000 }
            val writeFlags = NativeConstants.O_WRONLY or NativeConstants.O_CREAT or NativeConstants.O_TRUNC or NativeConstants.O_CLOEXEC
            val writeReq = ConfinedReadRequest(plan.manifest.binding, 1L, HelperPurpose.ApplicationWrite, 2, "out/result.txt", writeFlags, 0x1B6)
            val encoded = ConfinedHelperProtocol.encode(ConfinedHelperProtocol.Frame.Read(writeReq, deadline))
            assertEquals(0x45, encoded[0].toInt() and 0xff)
            val decoded = ConfinedHelperProtocol.decode(encoded) as ConfinedHelperProtocol.Frame.Read
            assertEquals(writeReq, decoded.request)

            val writeNotif = SeccompNotification(
                id = 77L,
                pid = 999,
                arch = Arch.AUDIT_ARCH_X86_64,
                nr = Arch.AMD64[Syscall.OPENAT],
                args = longArrayOf(NativeConstants.AT_FDCWD.toLong(), 0x3000L, writeFlags.toLong(), 0x1B6L, 0L, 0L),
            )
            val authBytes = LiveObservationProtocol.authorizationRequest(writeNotif, 1L, deadline)
            val verdict = LiveAuthorizationVerdict.AuthorizeRead(
                HelperPurpose.ApplicationWrite,
                2,
                "out/result.txt",
                writeFlags,
                invocationId = 3L,
                publicationId = 4L,
                openMode = 0x1B6,
            )
            val wire = LiveObservationProtocol.authorizationResponse(authBytes, verdict)
            val header = LiveObservationProtocol.parseAuthorizationHeader(
                authBytes,
                wire.copyOfRange(0, LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES),
                writeFlags,
            ) as LiveAuthorizationHeader.Authorized
            assertEquals(0x1B6, header.openMode)
            assertEquals(
                verdict,
                LiveObservationProtocol.parseAuthorizationVerdict(
                    header,
                    wire.copyOfRange(LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES, wire.size),
                ),
            )
            plan.retire()
            assertNull(plan.resolveLiveWrite(writeTarget.toString()))
        } finally {
            resources.retire()
        }
    }
}
