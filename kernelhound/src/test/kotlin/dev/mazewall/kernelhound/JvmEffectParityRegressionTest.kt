@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.IoBoundaryDiskFilter
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEffectRules
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEffectMeta
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files

// @ref: docs/architecture/proposal-testing-profiler.md

class JvmEffectParityRegressionTest {
    private val javaHome: String = System.getProperty("java.home").trimEnd('/')

    @Test
    fun `forbidDatagramSockets covers SOCKET and BIND and fails closed on unknown socket type flags`() {
        val spec = IoBoundarySpec
            .builder()
            .networkPolicy(
                dev.mazewall.kernelhound.api.NetworkPolicy
            .builder()
            .forbidDatagrams()
            .build(),
            ).build()
        val corr = correlation()
        assertFalse(IoBoundaryEffectRules.needsSockaddrFamily(Syscall.SOCKET, spec))
        assertTrue(IoBoundaryEffectRules.needsSockaddrFamily(Syscall.BIND, spec))
        assertTrue(IoBoundaryEffectRules.needsSockaddrFamily(Syscall.CONNECT, spec))

        val clean = IoBoundaryEvaluator(spec)
        val nonBlockCloexec = NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC
        clean.evaluateSyscall(obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET, socketType = NativeConstants.SOCK_STREAM or nonBlockCloexec))
        clean.evaluateSyscall(obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET6, socketType = NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC))
        clean.evaluateSyscall(obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_UNIX, socketType = NativeConstants.SOCK_DGRAM or NativeConstants.SOCK_CLOEXEC))
        clean.evaluateSyscall(obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_NETLINK, socketType = NativeConstants.SOCK_DGRAM))
        val tcpMeta = ObservedFdMetadata(10, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 0), 10L, 1L, 10L)
        val unixMeta = ObservedFdMetadata(11, FdKind.EXTERNAL_NETWORK_SOCKET, true, "/tmp/u.sock", NetworkEndpoint("unix:/tmp/u.sock", null), 11L, 1L, 11L)
        clean.evaluateSyscall(obs(Syscall.BIND, corr, fdMeta = tcpMeta, sockDomain = NativeConstants.AF_INET, sockType = NativeConstants.SOCK_STREAM))
        clean.evaluateSyscall(obs(Syscall.BIND, corr, fdMeta = unixMeta, sockDomain = NativeConstants.AF_UNIX, sockType = NativeConstants.SOCK_DGRAM))
        assertTrue(clean.violations().isEmpty(), "Expected clean SOCKET/BIND controls, got: ${clean.violations()}")

        val bad = IoBoundaryEvaluator(spec)
        val unknownFlag = 1 shl 30
        val forbidden =
            listOf(
                obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET, socketType = NativeConstants.SOCK_DGRAM or nonBlockCloexec),
                obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET6, socketType = NativeConstants.SOCK_DGRAM or NativeConstants.SOCK_CLOEXEC),
                obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET, socketType = NativeConstants.SOCK_RAW),
                obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET6, socketType = NativeConstants.SOCK_SEQPACKET),
                obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_UNSPEC, socketType = NativeConstants.SOCK_STREAM),
                obs(Syscall.SOCKET, corr, socketDomain = 99, socketType = NativeConstants.SOCK_STREAM),
                obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET, socketType = -1),
                obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET, socketType = NativeConstants.SOCK_STREAM or unknownFlag),
                obs(Syscall.SOCKET, corr, socketDomain = NativeConstants.AF_INET, socketType = 99 or NativeConstants.SOCK_CLOEXEC),
                obs(Syscall.BIND, corr, fdMeta = tcpMeta, sockDomain = NativeConstants.AF_INET, sockType = NativeConstants.SOCK_DGRAM),
                obs(Syscall.BIND, corr, fdMeta = tcpMeta, sockDomain = NativeConstants.AF_INET6, sockType = NativeConstants.SOCK_DGRAM),
                obs(Syscall.BIND, corr, fdMeta = tcpMeta, sockDomain = NativeConstants.AF_INET, sockType = -1),
            )
        forbidden.forEach(bad::evaluateSyscall)
        assertEquals(forbidden.size, bad.violations().count { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET }, "${bad.violations()}")
    }

    @Test
    fun `isSafeJavaHomeTraversal permits java_home bin parent lib and rejects chained symlink, dangling, missing pre-dir, and trailing dotdot escapes`() {
        val spec = IoBoundarySpec.builder().forbidNativeLibraryLoads(true).build()
        val corr = correlation()
        // Real JDK java.home/bin/../lib/libnio.so and missing leaf both pass directly without falling through.
        val realNioTraversal = "$javaHome/bin/../lib/libnio.so"
        val missingLeafTraversal = "$javaHome/bin/../lib/libdl-probe.so.2"
        assertTrue(IoBoundaryEffectRules.isSafeJavaHomeTraversal(realNioTraversal))
        assertTrue(IoBoundaryEffectRules.isSafeJavaHomeTraversal(missingLeafTraversal))
        val realEval = IoBoundaryEvaluator(spec)
        realEval.evaluateSyscall(obs(Syscall.OPENAT, corr, path = realNioTraversal))
        realEval.evaluateSyscall(obs(Syscall.OPENAT, corr, path = missingLeafTraversal))
        assertTrue(realEval.violations().isEmpty(), "Expected JDK bin/../lib allowed, got: ${realEval.violations()}")

        val tmpRoot = Files.createTempDirectory("mazewall-jh-traversal-")
        try {
            val fakeJh = Files.createDirectories(tmpRoot.resolve("jdk"))
            val fakeBin = Files.createDirectories(fakeJh.resolve("bin"))
            val fakeLib = Files.createDirectories(fakeJh.resolve("lib"))
            val validSo = Files.writeString(fakeLib.resolve("libok.so"), "stub")
            val outsideDir = Files.createDirectories(tmpRoot.resolve("outside"))
            val outsideSo = Files.writeString(outsideDir.resolve("libevil.so"), "stub")
            val linkToJh = Files.createSymbolicLink(outsideDir.resolve("link-to-jdk"), fakeJh)
            val escapeLeafLink = Files.createSymbolicLink(fakeLib.resolve("libescape.so"), outsideSo)
            val danglingLeafLink = Files.createSymbolicLink(fakeLib.resolve("libdangling.so"), outsideDir.resolve("absent.so"))
            val roots = listOf(fakeJh.toRealPath().toString())

            assertTrue(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeBin/../lib/${validSo.fileName}", roots))
            assertTrue(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeBin/../lib/libmissing.so.2", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$linkToJh/bin/../../outside/libevil.so", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$linkToJh/../outside/libevil.so", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeBin/../lib/${escapeLeafLink.fileName}", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeBin/../lib/${danglingLeafLink.fileName}", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeJh/missing-dir/../lib/libok.so", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeBin/..", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeBin/../lib/libok.so/..", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("/opt/app/../config.properties", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeBin/../lib/libok.so", emptyList()))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("bin/../lib/libok.so", roots))
            assertFalse(IoBoundaryEffectRules.isSafeJavaHomeTraversal("$fakeBin/../lib/lib\u0000ok.so", roots))
        } finally {
            Files.walk(tmpRoot).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }

    @Test
    fun `effectiveSecondaryDiskPath resolves safe relative SYMLINK targets while keeping escapes, null, empty, and RENAME_LINK fail-closed`() {
        val corr = correlation()
        assertEquals("/tmp/scratch/b", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINK, "/tmp/scratch/a", "b"))
        assertEquals("/tmp/scratch/sub/b", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINKAT, "/tmp/scratch/a", "sub/b"))
        assertEquals("/tmp/scratch/foo..bar", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINK, "/tmp/scratch/a", "foo..bar"))
        assertEquals("../outside", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINK, "/tmp/scratch/a", "../outside"))
        assertEquals("sub/../escape", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINKAT, "/tmp/scratch/a", "sub/../escape"))
        assertEquals("/tmp/outside", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINK, "/tmp/scratch/a", "/tmp/outside"))
        assertEquals("b", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINK, "rel/a", "b"))
        assertEquals("b", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINK, "/tmp/scratch/../other/a", "b"))
        assertEquals("", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINK, "/tmp/scratch/a", ""))
        assertNull(IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.SYMLINK, "/tmp/scratch/a", null))
        assertEquals("b", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.RENAME, "/tmp/scratch/a", "b"))
        assertEquals("b", IoBoundaryDiskFilter.effectiveSecondaryDiskPath(Syscall.LINK, "/tmp/scratch/a", "b"))

        val writeOnlySpec =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .ReadOnly(allowedWritePathPrefixes = setOf("/tmp/scratch")),
                ).build()
        val diskIoSpec =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(allowedReadWritePathPrefixes = setOf("/tmp/scratch")),
                ).build()

        for ((spec, expectedRule) in listOf(writeOnlySpec to ViolationRule.FORBID_DISK_WRITE, diskIoSpec to ViolationRule.FORBID_DISK_IO)) {
            val allowedEval = IoBoundaryEvaluator(spec)
            for (syscall in listOf(Syscall.SYMLINK, Syscall.SYMLINKAT)) {
                allowedEval.evaluateSyscall(obs(syscall, corr, path = "/tmp/scratch/a", secondaryPath = "b", hasPathWriteIntent = true))
                allowedEval.evaluateSyscall(obs(syscall, corr, path = "/tmp/scratch/a", secondaryPath = "sub/b", hasPathWriteIntent = true))
                allowedEval.evaluateSyscall(obs(syscall, corr, path = "/tmp/scratch/a", secondaryPath = "foo..bar", hasPathWriteIntent = true))
            }
            assertTrue(allowedEval.violations().isEmpty(), "Expected in-dir relative symlinks allowed for $expectedRule, got: ${allowedEval.violations()}")

            val rejectedCases =
                listOf(
                    Triple(Syscall.SYMLINK, "/tmp/scratch/a", "../outside") to "../outside",
                    Triple(Syscall.SYMLINKAT, "/tmp/scratch/a", "sub/../escape") to "sub/../escape",
                    Triple(Syscall.SYMLINK, "/tmp/scratch/a", "/tmp/outside") to "/tmp/outside",
                    Triple(Syscall.SYMLINKAT, "rel/a", "b") to "rel/a",
                    Triple(Syscall.SYMLINK, "/tmp/scratch/../other/a", "b") to "/tmp/scratch/../other/a",
                    Triple(Syscall.SYMLINK, "/tmp/scratch/a", null) to "<unreadable-path>",
                    Triple(Syscall.SYMLINKAT, "/tmp/scratch/a", "") to "",
                    Triple(Syscall.RENAME, "/tmp/scratch/a", "b") to "b",
                    Triple(Syscall.LINK, "/tmp/scratch/a", "b") to "b",
                )
            for ((input, expectedToken) in rejectedCases) {
                val (syscall, primary, secondary) = input
                val badEval = IoBoundaryEvaluator(spec)
                badEval.evaluateSyscall(obs(syscall, corr, path = primary, secondaryPath = secondary, hasPathWriteIntent = true))
                val matches = badEval.violations().filter { it.rule == expectedRule }
                assertEquals(1, matches.size, "Expected 1 $expectedRule for $input, got: ${badEval.violations()}")
                if (expectedToken.isNotEmpty()) {
                    assertTrue(matches.single().detail.contains(expectedToken), "Expected '$expectedToken' in '${matches.single().detail}'")
                }
            }
        }

        val emptyAllowWrite = IoBoundaryEvaluator(
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
            .ReadOnly(),
                ).build(),
        )
        emptyAllowWrite.evaluateSyscall(obs(Syscall.SYMLINK, corr, path = "/tmp/scratch/a", secondaryPath = "b", hasPathWriteIntent = true))
        assertEquals(1, emptyAllowWrite.violations().count { it.rule == ViolationRule.FORBID_DISK_WRITE })

        val emptyAllowDiskIo = IoBoundaryEvaluator(
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
            .Forbidden(),
                ).build(),
        )
        emptyAllowDiskIo.evaluateSyscall(obs(Syscall.SYMLINKAT, corr, path = "/tmp/scratch/a", secondaryPath = "b", hasPathWriteIntent = true))
        assertEquals(1, emptyAllowDiskIo.violations().count { it.rule == ViolationRule.FORBID_DISK_IO })
    }

    private fun correlation(): TaskCorrelation =
        TaskCorrelation(
            scopeId = 1L,
            logicalThreadId = 42L,
            threadName = "worker-1",
            isVirtual = false,
            isTaskActive = true,
            stackTrace = listOf(StackTraceElement("com.acme.Svc", "run", "Svc.kt", 12)),
            osThreadName = "worker-1",
        )

    private fun obs(
        syscall: Syscall,
        corr: TaskCorrelation,
        fdMeta: ObservedFdMetadata? = null,
        path: String? = null,
        secondaryPath: String? = null,
        hasPathWriteIntent: Boolean = false,
        mmapFlags: Int = 0,
        mmapProt: Int = 0,
        sockDomain: Int = -1,
        sockType: Int = -1,
        socketDomain: Int = -1,
        socketType: Int = -1,
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = syscall.numberFor(Arch.current()),
            fdMeta = fdMeta,
            pathOperand = path,
            correlation = corr,
            offsetMillis = 1.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    tid = 1,
                    hasPathWriteIntent = hasPathWriteIntent,
                    mmapFlags = mmapFlags,
                    mmapProt = mmapProt,
                    secondaryPathOperand = secondaryPath,
                    effectMeta =
                        IoEffectMeta(
                            sockDomain = sockDomain,
                            sockType = sockType,
                            socketDomain = socketDomain,
                            socketType = socketType,
                        ),
                ),
        )

    @Test
    fun `forbidNativeLibraryLoads flags exec file-backed mmap and allowIoUring exempts ring mmap`() {
        val corr = correlation()
        val libEval = IoBoundaryEvaluator(IoBoundarySpec.builder().forbidNativeLibraryLoads(true).build())
        val bad = listOf("/home/u/.cache/JNA/temp/jna1.tmp", "/tmp/ffi1 (deleted)", "/memfd:p (deleted)", "rel.tmp", null, "$javaHome/../tmp/x.tmp")
        bad.forEach { libEval.evaluateSyscall(obs(Syscall.MMAP, corr, path = it, mmapFlags = MAP_PRIVATE, mmapProt = PROT_READ or PROT_EXEC)) }
        listOf("$javaHome/lib/libnio.so" to MAP_PRIVATE, "/tmp/jit" to (MAP_PRIVATE or MAP_ANONYMOUS)).forEach { (p, f) ->
            libEval.evaluateSyscall(obs(Syscall.MMAP, corr, path = p, mmapFlags = f, mmapProt = PROT_READ or PROT_EXEC))
        }
        assertEquals(bad.size, libEval.violations().count { it.rule == ViolationRule.FORBID_NATIVE_LIBRARY_LOAD })
        val ring = ObservedFdMetadata(20, FdKind.OTHER, false, "anon_inode:[io_uring]", null, 0L, 1L, 20L)
        val allowSpec =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .ReadOnly(),
                ).allowIoUring(true)
                .build()
        val allowEval = IoBoundaryEvaluator(allowSpec)
        val denyEval = IoBoundaryEvaluator(
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .ReadOnly(),
                ).build(),
        )
        listOf(allowEval, denyEval).forEach { it.evaluateSyscall(obs(Syscall.MMAP, corr, fdMeta = ring, mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE)) }
        assertTrue(allowEval.violations().isEmpty(), "Expected clean ring mmap: ${allowEval.violations()}")
        assertEquals(listOf(ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP), denyEval.violations().map { it.rule })
    }

    private companion object {
        private const val MAP_SHARED = 0x1
        private const val MAP_PRIVATE = 0x2
        private const val MAP_ANONYMOUS = 0x20
        private const val PROT_READ = 0x1
        private const val PROT_WRITE = 0x2
        private const val PROT_EXEC = 0x4
    }
}
