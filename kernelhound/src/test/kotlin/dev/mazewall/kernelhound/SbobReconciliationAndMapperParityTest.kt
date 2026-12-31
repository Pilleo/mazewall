@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.SbobEscapeAssertionError
import dev.mazewall.kernelhound.api.SbobKernelHound
import dev.mazewall.kernelhound.internal.sbob.SbobReconciliationEnforcer
import dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder
import dev.mazewall.kernelhound.internal.testing.IoEffectMeta
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.sbob.core.AttributionRoot
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.RuntimeStackFrame
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.SinkReachabilityWindow
import dev.mazewall.sbob.core.SinkSite
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciler
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class SbobReconciliationAndMapperParityTest {
    private val digest = "a".repeat(64)

    @Test
    fun `TestObservationRecorder matches ProfileDocumentParser across filesystem and native lib syscalls`() {
        val recorder = TestObservationRecorder(Arch.AMD64)
        val leafStack = sampleLeafStack()
        val expectedFrames = expectedLeafFrames()
        val oWronlyCreat = (NativeConstants.O_WRONLY or NativeConstants.O_CREAT).toLong()
        val oRdonlyCloexec = (NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC).toLong()

        recorder.recordAndCommit(obs(Syscall.OPENAT, pathOperand = "/etc/app/config.yaml", openFlags = oRdonlyCloexec, stack = leafStack))
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.OPENAT,
                pathOperand = "/var/data/out.txt",
                hasPathWriteIntent = true,
                openFlags = oWronlyCreat,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(Syscall.OPENAT2, pathOperand = "/opt/data/ro.bin", openFlags = NativeConstants.O_RDONLY.toLong(), stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.OPENAT2,
                pathOperand = "/opt/data/opaque.bin",
                hasPathWriteIntent = true,
                openFlags = null,
                openFlagsUnreadable = true,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(obs(Syscall.UNLINKAT, pathOperand = "/var/data/stale.tmp", hasPathWriteIntent = true, stack = leafStack))
        recorder.recordAndCommit(
            obs(Syscall.OPENAT, pathOperand = "/opt/native/libfoo.so", openFlags = NativeConstants.O_RDONLY.toLong(), stack = leafStack),
        )

        val json = recorder.toProfileDocumentJson()
        val parsed = SinkSiteReconciler.parseProfileDocumentJson(json)
        assertEquals(6, parsed.size, json)

        assertEquals("openat", parsed[0].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), parsed[0].effects)
        assertEquals(listOf("/etc/app/config.yaml"), parsed[0].resources)
        assertEquals(expectedFrames, parsed[0].stackTrace)

        assertEquals("openat", parsed[1].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), parsed[1].effects)
        assertEquals(listOf("/var/data/out.txt"), parsed[1].resources)
        assertEquals(expectedFrames, parsed[1].stackTrace)

        assertEquals("openat2", parsed[2].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), parsed[2].effects)
        assertEquals(listOf("/opt/data/ro.bin"), parsed[2].resources)

        assertEquals("openat2", parsed[3].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), parsed[3].effects)
        assertEquals(listOf("/opt/data/opaque.bin"), parsed[3].resources)

        assertEquals("unlinkat", parsed[4].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), parsed[4].effects)
        assertEquals(listOf("/var/data/stale.tmp"), parsed[4].resources)

        assertEquals("openat", parsed[5].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), parsed[5].effects)
        assertEquals(listOf("/opt/native/libfoo.so"), parsed[5].resources)

        assertTrue(json.contains("\"fsWritePaths\""), json)
        assertTrue(json.contains("\"/var/data/out.txt\""), json)
    }

    @Test
    fun `TestObservationRecorder matches ProfileDocumentParser across network and exec syscalls`() {
        val recorder = TestObservationRecorder(Arch.AMD64)
        val leafStack = sampleLeafStack()
        val expectedFrames = expectedLeafFrames()

        recorder.recordAndCommit(
            obs(
                syscall = Syscall.CONNECT,
                fdMeta = socketMeta(fd = 10, kind = FdKind.EXTERNAL_NETWORK_SOCKET, peer = NetworkEndpoint("127.0.0.1", 8080)),
                sockDomain = NativeConstants.AF_INET,
                sockType = NativeConstants.SOCK_STREAM,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.CONNECT,
                fdMeta = socketMeta(fd = 11, kind = FdKind.DNS_SOCKET, peer = NetworkEndpoint("127.0.0.1", 5353)),
                sockDomain = NativeConstants.AF_INET,
                sockType = NativeConstants.SOCK_DGRAM,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.CONNECT,
                fdMeta = socketMeta(fd = 12, kind = FdKind.OTHER, peer = NetworkEndpoint("unix:/tmp/daemon.sock", null)),
                sockDomain = NativeConstants.AF_UNIX,
                sockType = NativeConstants.SOCK_STREAM,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.BIND,
                fdMeta = socketMeta(fd = 13, kind = FdKind.OTHER, peer = NetworkEndpoint("127.0.0.1", 9090)),
                sockDomain = NativeConstants.AF_INET,
                sockType = NativeConstants.SOCK_STREAM,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.ACCEPT4,
                fdMeta = socketMeta(fd = 14, kind = FdKind.EXTERNAL_NETWORK_SOCKET, peer = NetworkEndpoint("127.0.0.1", 49152)),
                sockDomain = NativeConstants.AF_INET,
                sockType = NativeConstants.SOCK_STREAM,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(obs(Syscall.EXECVE, pathOperand = "/usr/bin/env", stack = leafStack))

        val json = recorder.toProfileDocumentJson()
        val parsed = SinkSiteReconciler.parseProfileDocumentJson(json)
        assertEquals(6, parsed.size, json)

        assertEquals("connect", parsed[0].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP), parsed[0].effects)
        assertEquals(listOf("127.0.0.1:8080"), parsed[0].resources)
        assertEquals(expectedFrames, parsed[0].stackTrace)

        assertEquals("connect", parsed[1].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM), parsed[1].effects)
        assertEquals(listOf("127.0.0.1:5353"), parsed[1].resources)

        assertEquals("connect", parsed[2].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET), parsed[2].effects)
        assertEquals(listOf("unix:/tmp/daemon.sock"), parsed[2].resources)

        assertEquals("bind", parsed[3].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN), parsed[3].effects)
        assertEquals(listOf("127.0.0.1:9090"), parsed[3].resources)

        assertEquals("accept4", parsed[4].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_ACCEPT), parsed[4].effects)
        assertEquals(listOf("127.0.0.1:49152"), parsed[4].resources)

        assertEquals("execve", parsed[5].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC), parsed[5].effects)
        assertEquals(listOf("/usr/bin/env"), parsed[5].resources)

        assertTrue(json.contains("\"connectProtocols\""), json)
        assertTrue(json.contains("\"127.0.0.1:8080\":[\"TCP\"]"), json)
        assertTrue(json.contains("\"127.0.0.1:5353\":[\"UDP\"]"), json)
        assertTrue(json.contains("\"unix:/tmp/daemon.sock\":[\"UNIX\"]"), json)
    }

    @Test
    fun `TestObservationRecorder emits NETLINK protocol for netlink connect bind and sendto`() {
        val recorder = TestObservationRecorder(Arch.AMD64)
        val leafStack = sampleLeafStack()
        val peer = NetworkEndpoint("netlink:0", null)

        recorder.recordAndCommit(
            obs(
                syscall = Syscall.CONNECT,
                fdMeta = socketMeta(fd = 20, kind = FdKind.OTHER, peer = peer),
                sockDomain = NativeConstants.AF_NETLINK,
                sockType = NativeConstants.SOCK_RAW,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.BIND,
                fdMeta = socketMeta(fd = 21, kind = FdKind.OTHER, peer = peer),
                sockDomain = NativeConstants.AF_NETLINK,
                sockType = NativeConstants.SOCK_RAW,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.SENDTO,
                fdMeta = socketMeta(fd = 22, kind = FdKind.OTHER, peer = peer),
                sockDomain = NativeConstants.AF_NETLINK,
                sockType = NativeConstants.SOCK_RAW,
                stack = leafStack,
            ),
        )

        val json = recorder.toProfileDocumentJson()
        val parsed = SinkSiteReconciler.parseProfileDocumentJson(json)
        assertEquals(3, parsed.size, json)

        assertEquals("connect", parsed[0].syscall)
        assertEquals(emptySet<JvmEffect>(), parsed[0].effects)
        assertEquals(listOf("netlink:0"), parsed[0].resources)

        assertEquals("bind", parsed[1].syscall)
        assertEquals(emptySet<JvmEffect>(), parsed[1].effects)
        assertEquals(listOf("netlink:0"), parsed[1].resources)

        assertEquals("sendto", parsed[2].syscall)
        assertEquals(emptySet<JvmEffect>(), parsed[2].effects)
        assertEquals(listOf("netlink:0"), parsed[2].resources)

        assertTrue(json.contains("\"transportProtocol\":\"NETLINK\""), json)
        assertTrue(json.contains("\"netlink:0\":[\"NETLINK\"]"), json)
    }

    @Test
    fun `TestObservationRecorder emits RAW and SEQPACKET protocols and socketpairType without misclassifying defaults`() {
        val recorder = TestObservationRecorder(Arch.AMD64)
        val leafStack = sampleLeafStack()
        val rawPeer = NetworkEndpoint("127.0.0.1", 0)
        val seqPeer = NetworkEndpoint("127.0.0.1", 7000)

        recorder.recordAndCommit(
            obs(Syscall.CONNECT, fdMeta = socketMeta(30, FdKind.OTHER, rawPeer), sockDomain = NativeConstants.AF_INET, sockType = NativeConstants.SOCK_RAW, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(Syscall.SENDTO, fdMeta = socketMeta(31, FdKind.OTHER, rawPeer), sockDomain = NativeConstants.AF_INET, sockType = NativeConstants.SOCK_RAW, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(Syscall.CONNECT, fdMeta = socketMeta(32, FdKind.OTHER, seqPeer), sockDomain = NativeConstants.AF_INET6, sockType = NativeConstants.SOCK_SEQPACKET, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(Syscall.SENDTO, fdMeta = socketMeta(33, FdKind.OTHER, seqPeer), sockDomain = NativeConstants.AF_INET6, sockType = NativeConstants.SOCK_SEQPACKET, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(Syscall.SOCKETPAIR, socketpairDomain = NativeConstants.AF_UNIX, socketpairType = NativeConstants.SOCK_STREAM, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(Syscall.SOCKETPAIR, socketpairDomain = NativeConstants.AF_NETLINK, socketpairType = NativeConstants.SOCK_RAW, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(
                Syscall.SOCKETPAIR,
                socketpairDomain = NativeConstants.AF_INET,
                socketpairType = NativeConstants.SOCK_DGRAM or NativeConstants.SOCK_CLOEXEC,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(
                Syscall.SOCKETPAIR,
                socketpairDomain = NativeConstants.AF_INET6,
                socketpairType = NativeConstants.SOCK_STREAM or NativeConstants.SOCK_NONBLOCK,
                stack = leafStack,
            ),
        )
        recorder.recordAndCommit(
            obs(Syscall.SOCKETPAIR, socketpairDomain = NativeConstants.AF_INET, socketpairType = NativeConstants.SOCK_RAW, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(Syscall.SOCKETPAIR, socketpairDomain = NativeConstants.AF_INET, socketpairType = NativeConstants.SOCK_SEQPACKET, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(Syscall.SOCKETPAIR, socketpairDomain = NativeConstants.AF_UNSPEC, socketpairType = NativeConstants.SOCK_STREAM, stack = leafStack),
        )
        recorder.recordAndCommit(
            obs(Syscall.SOCKETPAIR, socketpairDomain = NativeConstants.AF_INET, socketpairType = -1, stack = leafStack),
        )

        val json = recorder.toProfileDocumentJson()
        val parsed = SinkSiteReconciler.parseProfileDocumentJson(json)
        assertEquals(12, parsed.size, json)

        assertEquals(emptySet<JvmEffect>(), parsed[0].effects)
        assertEquals(emptySet<JvmEffect>(), parsed[1].effects)
        assertEquals(emptySet<JvmEffect>(), parsed[2].effects)
        assertEquals(emptySet<JvmEffect>(), parsed[3].effects)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET), parsed[4].effects)
        assertEquals(emptySet<JvmEffect>(), parsed[5].effects)
        assertEquals(emptySet<JvmEffect>(), parsed[6].effects)
        assertEquals(emptySet<JvmEffect>(), parsed[7].effects)
        assertEquals(emptySet<JvmEffect>(), parsed[8].effects)
        assertEquals(emptySet<JvmEffect>(), parsed[9].effects)

        assertTrue(json.contains("\"transportProtocol\":\"RAW\""), json)
        assertTrue(json.contains("\"transportProtocol\":\"SEQPACKET\""), json)
        assertTrue(json.contains("\"transportProtocol\":\"UDP\""), json)
        assertTrue(json.contains("\"transportProtocol\":\"TCP\""), json)
        assertTrue(json.contains("\"transportProtocol\":\"UNIX\""), json)
        assertTrue(json.contains("\"transportProtocol\":\"NETLINK\""), json)
        assertTrue(json.contains("\"127.0.0.1:0\":[\"RAW\"]"), json)
        assertTrue(json.contains("\"127.0.0.1:7000\":[\"SEQPACKET\"]"), json)
    }

    @Test
    fun `TestObservationRecorder uses fdMeta path for AT_EMPTY_PATH empty pathOperand`() {
        val recorder = TestObservationRecorder(Arch.AMD64)
        val meta = ObservedFdMetadata(40, FdKind.REGULAR_FILE_APP, false, "/data/granted.bin", null, 0L, 1L, 40L)
        recorder.recordAndCommit(obs(Syscall.FSTATAT, pathOperand = "", fdMeta = meta, stack = sampleLeafStack()))
        recorder.recordAndCommit(obs(Syscall.STATX, pathOperand = "", fdMeta = meta, stack = sampleLeafStack()))
        val parsed = SinkSiteReconciler.parseProfileDocumentJson(recorder.toProfileDocumentJson())
        assertEquals(2, parsed.size)
        assertEquals(listOf("/data/granted.bin"), parsed[0].resources)
        assertEquals(listOf("/data/granted.bin"), parsed[1].resources)
    }

    @Test
    fun `TestObservationRecorder latches committed and pending overflow without throwing in record or onCommit`() {
        val stack = sampleLeafStack()
        val committedRecorder = TestObservationRecorder(Arch.AMD64, maxRecordedEvents = 2)
        committedRecorder.record(obs(Syscall.OPENAT, pathOperand = "/tmp/1", openFlags = 0L, stack = stack))
        committedRecorder.record(obs(Syscall.OPENAT, pathOperand = "/tmp/2", openFlags = 0L, stack = stack))
        // Third committed event latches overflow without throwing on the inspector thread.
        committedRecorder.record(obs(Syscall.OPENAT, pathOperand = "/tmp/3", openFlags = 0L, stack = stack))
        committedRecorder.record(obs(Syscall.OPENAT, pathOperand = "/tmp/4", openFlags = 0L, stack = stack))
        val committedErr = assertThrows<IllegalStateException> { committedRecorder.toProfileDocumentJson() }
        assertTrue(committedErr.message.orEmpty().contains("committed events"), committedErr.message)

        val pendingRecorder = TestObservationRecorder(Arch.AMD64, maxRecordedEvents = 2)
        pendingRecorder.record(obs(Syscall.OPENAT, pathOperand = "/tmp/p1", openFlags = 0L, notifId = 1L, stack = stack))
        pendingRecorder.record(obs(Syscall.OPENAT, pathOperand = "/tmp/p2", openFlags = 0L, notifId = 2L, stack = stack))
        // Updating existing notifId stays allowed; new notifId latches overflow without throwing.
        pendingRecorder.record(obs(Syscall.OPENAT, pathOperand = "/tmp/p1-upd", openFlags = 0L, notifId = 1L, stack = stack))
        pendingRecorder.record(obs(Syscall.OPENAT, pathOperand = "/tmp/p3", openFlags = 0L, notifId = 3L, stack = stack))
        pendingRecorder.onCommit(1L, valid = true, abortedByFault = false)
        pendingRecorder.onCommit(2L, valid = true, abortedByFault = false)
        val pendingErr = assertThrows<IllegalStateException> { pendingRecorder.toProfileDocumentJson() }
        assertTrue(pendingErr.message.orEmpty().contains("pending events"), pendingErr.message)
    }

    private fun sampleLeafStack(): List<StackTraceElement> =
        listOf(
            StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", 42),
            StackTraceElement("java.nio.file.Files", "readString", "Files.java", 3369),
            StackTraceElement("com.acme.AppService", "handleRequest", "AppService.java", 19),
        )

    private fun expectedLeafFrames(): List<RuntimeStackFrame> =
        listOf(
            RuntimeStackFrame("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", 42, -1),
            RuntimeStackFrame("java.nio.file.Files", "readString", "Files.java", 3369, -1),
            RuntimeStackFrame("com.acme.AppService", "handleRequest", "AppService.java", 19, -1),
        )

    @Test
    fun `unknown open flags and JSON special characters stay fail-closed and parse cleanly`() {
        val recorder = TestObservationRecorder(Arch.AMD64)
        val trickyPath = "/tmp/weird\"path\\with\nline\t\u0007.dat"
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.OPENAT,
                pathOperand = trickyPath,
                hasPathWriteIntent = true,
                openFlags = 0x2000000L, // unknown bit
                stack = listOf(StackTraceElement("com.acme.Loader", "open", "Loader.java", 10)),
            ),
        )
        val parsed = SinkSiteReconciler.parseProfileDocumentJson(recorder.toProfileDocumentJson())
        assertEquals(1, parsed.size)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), parsed[0].effects)
        assertEquals(listOf(trickyPath), parsed[0].resources)
    }

    @Test
    fun `TOCTOU staging commits only when valid and not abortedByFault`() {
        val recorder = TestObservationRecorder(Arch.AMD64)
        val stack = listOf(StackTraceElement("com.acme.Store", "open", "Store.java", 7))

        recorder.record(obs(Syscall.OPENAT, "/tmp/committed.txt", openFlags = 0L, notifId = 101L, stack = stack))
        assertTrue(recorder.hasPending(101L))
        recorder.record(obs(Syscall.OPENAT, "/tmp/stale.txt", openFlags = 0L, notifId = 102L, stack = stack))
        recorder.record(obs(Syscall.OPENAT, "/tmp/faulted.txt", openFlags = 0L, notifId = 103L, stack = stack))
        recorder.record(obs(Syscall.OPENAT, "/tmp/expired.txt", openFlags = 0L, notifId = 104L, stack = stack))

        // Before commit, nothing is emitted.
        assertTrue(SinkSiteReconciler.parseProfileDocumentJson(recorder.toProfileDocumentJson()).isEmpty())

        recorder.onCommit(101L, valid = true, abortedByFault = false)
        recorder.onCommit(102L, valid = false, abortedByFault = false)
        recorder.onCommit(103L, valid = true, abortedByFault = true)
        recorder.onInspectionExpired(104L)

        assertTrue(!recorder.hasPending(101L))
        assertTrue(!recorder.hasPending(102L))
        assertTrue(!recorder.hasPending(103L))
        assertTrue(!recorder.hasPending(104L))

        val parsed = SinkSiteReconciler.parseProfileDocumentJson(recorder.toProfileDocumentJson())
        assertEquals(1, parsed.size)
        assertEquals(listOf("/tmp/committed.txt"), parsed[0].resources)
    }

    @Test
    fun `out-of-model escape raises SbobEscapeAssertionError with pure-ASCII stack summary`() {
        val manifest = sampleManifest()
        val recorder = TestObservationRecorder(Arch.AMD64)
        val escapeStack =
            listOf(
                StackTraceElement("jdk.internal.foreign.abi.DowncallStub", "invoke", null, -2),
                StackTraceElement("com.acme.ReflectiveBypass", "call\u00e9\u001b[31mNative", "Bypass.java", 88),
            )
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.OPENAT,
                pathOperand = "/etc/shadow",
                openFlags = NativeConstants.O_RDONLY.toLong(),
                stack = escapeStack,
            ),
        )
        val json = recorder.toProfileDocumentJson()
        val observations = SinkSiteReconciler.parseProfileDocumentJson(json)
        val report = SinkSiteReconciler.reconcile(manifest, observations)
        assertEquals(1, report.outOfModelEscapes.size)
        assertEquals("com/acme/ReflectiveBypass#call\u00e9\u001b[31mNative", report.outOfModelEscapes.single().topNonJdkFrame)

        val err =
            assertThrows<SbobEscapeAssertionError> {
                SbobReconciliationEnforcer.enforceOrThrow(
                    report = report,
                    failOnOutOfModelEscape = true,
                    minPrimaryCoveragePercent = 0.0,
                )
            }
        assertEquals(1, err.report.outOfModelEscapes.size)
        val msg = requireNotNull(err.message)
        assertTrue(msg.all { it == '\n' || it == '\r' || it == '\t' || it.code in 0x20..0x7E }, "Message was not pure ASCII: $msg")
        assertTrue(msg.contains("com.acme.ReflectiveBypass"), msg)
        assertTrue(msg.contains("openat"), msg)
        assertTrue(msg.contains("/etc/shadow"), msg)
    }

    @Test
    fun `coverage gate fails with actual vs required percent and unexercised site IDs`() {
        val manifest = sampleManifest()
        val recorder = TestObservationRecorder(Arch.AMD64)
        // Exercise only site-read, leaving site-write unexercised (50.0% coverage).
        recorder.recordAndCommit(
            obs(
                syscall = Syscall.OPENAT,
                pathOperand = "/opt/config.properties",
                openFlags = NativeConstants.O_RDONLY.toLong(),
                stack =
                    listOf(
                        StackTraceElement("java.nio.file.Files", "readString", "Files.java", 3369),
                        StackTraceElement("com.acme.Service", "loadConfig", "Service.java", 21),
                    ),
            ),
        )
        val report = SinkSiteReconciler.reconcile(manifest, SinkSiteReconciler.parseProfileDocumentJson(recorder.toProfileDocumentJson()))
        assertEquals(50.0, report.primaryObservedCoveragePercent)

        val err =
            assertThrows<SbobEscapeAssertionError> {
                SbobReconciliationEnforcer.enforceOrThrow(
                    report = report,
                    failOnOutOfModelEscape = true,
                    minPrimaryCoveragePercent = 80.0,
                )
            }
        val msg = requireNotNull(err.message)
        assertTrue(msg.contains("50.0"), msg)
        assertTrue(msg.contains("80.0"), msg)
        assertTrue(msg.contains("site-write"), msg)
    }

    @Test
    fun `captureAndReconcile rejects out-of-range and NaN minPrimaryCoveragePercent`() {
        val manifest = sampleManifest()
        for (invalid in listOf(-0.1, 100.1, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY)) {
            assertThrows<IllegalArgumentException> {
                SbobKernelHound.captureAndReconcile(
                    manifest = manifest,
                    minPrimaryCoveragePercent = invalid,
                ) { "ignored" }
            }
        }
    }

    private fun sampleManifest(): SinkSiteManifest {
        val readSite =
            SinkSite(
                id = "site-read",
                tier = SinkSiteTier.APPLICATION,
                callerMethod = "com/acme/Service#loadConfig()V",
                sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                bytecodeIndex = 4,
                lineNumber = 21,
                originKind = SinkOriginKind.JDK_CATALOG,
                originLabel = "Files.readString",
                phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                reachableFromRoots = listOf("root-1"),
            )
        val writeSite =
            SinkSite(
                id = "site-write",
                tier = SinkSiteTier.APPLICATION,
                callerMethod = "com/acme/Service#saveState()V",
                sinkCallee = "java/nio/file/Files#writeString(Ljava/nio/file/Path;Ljava/lang/CharSequence;)Ljava/nio/file/Path;",
                bytecodeIndex = 12,
                lineNumber = 35,
                originKind = SinkOriginKind.JDK_CATALOG,
                originLabel = "Files.writeString",
                phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                effects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                reachableFromRoots = listOf("root-1"),
            )
        return SinkSiteManifest(
            jarName = "sample.jar",
            profileName = "sample",
            canonicalContentSha256 = digest,
            sinkSites = listOf(readSite, writeSite),
            attributionRoots =
                listOf(
                    AttributionRoot(
                        id = "root-1",
                        method = "com/acme/Service#handle()V",
                        kind = AttributionRootKind.SBOB_SCOPE,
                        reachableSinkSiteIds = listOf("site-read", "site-write"),
                    ),
                ),
        )
    }

    private fun TestObservationRecorder.recordAndCommit(observation: IoSyscallObservation) {
        record(observation)
        if (observation.eventMeta.notifId > 0L) {
            onCommit(observation.eventMeta.notifId, valid = true, abortedByFault = false)
        }
    }

    private fun obs(
        syscall: Syscall,
        pathOperand: String? = null,
        fdMeta: ObservedFdMetadata? = null,
        hasPathWriteIntent: Boolean = false,
        openFlags: Long? = null,
        openFlagsUnreadable: Boolean = false,
        sockDomain: Int = -1,
        sockType: Int = -1,
        sockaddrFamily: Int = -1,
        socketpairDomain: Int = -1,
        socketpairType: Int = -1,
        notifId: Long = 0L,
        stack: List<StackTraceElement> = emptyList(),
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = 0,
            fdMeta = fdMeta,
            pathOperand = pathOperand,
            correlation = TaskCorrelation(0L, 1L, "worker", false, true, emptyList(), "worker"),
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    tid = 100,
                    notifId = notifId,
                    hasPathWriteIntent = hasPathWriteIntent,
                    stackProvider = { stack },
                    effectMeta =
                        IoEffectMeta(
                            sockDomain = sockDomain,
                            sockType = sockType,
                            sockaddrFamily = sockaddrFamily,
                            socketpairDomain = socketpairDomain,
                            socketpairType = socketpairType,
                            openFlags = openFlags,
                            openFlagsUnreadable = openFlagsUnreadable,
                        ),
                ),
        )

    private fun socketMeta(
        fd: Int,
        kind: FdKind,
        peer: NetworkEndpoint,
    ): ObservedFdMetadata =
        ObservedFdMetadata(
            fd = fd,
            kind = kind,
            nonBlocking = false,
            path = null,
            peer = peer,
            soCookie = fd.toLong(),
            device = 1L,
            inode = fd.toLong(),
        )
}
