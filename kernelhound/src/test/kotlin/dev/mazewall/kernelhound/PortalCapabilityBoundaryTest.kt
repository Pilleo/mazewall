@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.GrantedDescriptorIdentity
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.PortalKernelHound
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEffectMeta
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.kernelhound.internal.testing.ZeroCopyFdMetadata
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.portal.Capability
import dev.mazewall.portal.testing.PortalLoopbackHarness
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class PortalCapabilityBoundaryTest {
    private val selfPid: Long = ProcessHandle.current().pid()

    private fun worker(): TaskCorrelation = TaskCorrelation(1L, 10L, "portal-worker", false, true, emptyList(), "portal-worker")

    private fun obs(
        syscall: Syscall,
        corr: TaskCorrelation,
        fdMeta: ObservedFdMetadata? = null,
        path: String? = null,
        secondaryPath: String? = null,
        writeIntent: Boolean = false,
        mmapFlags: Int = 0,
        mmapProt: Int = 0,
        zeroCopyFds: ZeroCopyFdMetadata? = null,
        openFlags: Long? = null,
        openFlagsUnreadable: Boolean = false,
        procSelfFdReopenIdentity: GrantedDescriptorIdentity? = null,
        hasAtEmptyPathFlag: Boolean = false,
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = 0,
            fdMeta = fdMeta,
            pathOperand = path,
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    tid = 10,
                    notifId = 0L,
                    hasPathWriteIntent = writeIntent,
                    mmapFlags = mmapFlags,
                    mmapProt = mmapProt,
                    secondaryPathOperand = secondaryPath,
                    zeroCopyFds = zeroCopyFds,
                    effectMeta =
                        IoEffectMeta(
                            openFlags = openFlags,
                            openFlagsUnreadable = openFlagsUnreadable,
                            procSelfFdReopenIdentity = procSelfFdReopenIdentity,
                            hasAtEmptyPathFlag = hasAtEmptyPathFlag,
                        ),
                ),
        )

    private fun assertFlagged(
        spec: IoBoundarySpec,
        expectedRule: ViolationRule,
        observation: IoSyscallObservation,
    ) {
        val evaluator = IoBoundaryEvaluator(spec)
        evaluator.evaluateSyscall(observation)
        assertTrue(
            evaluator.violations().any { it.rule == expectedRule },
            "Expected $expectedRule for ${observation.syscall} path=${observation.pathOperand} secondary=${observation.secondaryPathOperand}, got ${evaluator.violations()}",
        )
    }

    @Test
    fun `granted descriptor identity permits read-only fd ops, PROT_READ mmap, AT_EMPTY_PATH, and proc-self-fd O_RDONLY reopen while failing closed on writes and ambient ops`() {
        val grantedId = GrantedDescriptorIdentity(device = 42L, inode = 9001L)
        val grantedMeta = ObservedFdMetadata(11, FdKind.REGULAR_FILE_APP, false, "/data/secret.bin", null, 0L, 42L, 9001L)
        val ambientMeta = ObservedFdMetadata(12, FdKind.REGULAR_FILE_APP, false, "/data/other.bin", null, 0L, 42L, 9002L)
        val zeroMeta = ObservedFdMetadata(13, FdKind.REGULAR_FILE_APP, false, "/data/zero.bin", null, 0L, 0L, 0L)
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("granted-fd")
                .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                .allowFileBackedMmap(false)
                .allowGrantedDescriptorIdentities(listOf(grantedId))
                .build()
        assertEquals(setOf(grantedId), spec.allowedGrantedDescriptors)

        val corr = worker()
        val clean = IoBoundaryEvaluator(spec)
        for (sc in listOf(Syscall.READ, Syscall.PREAD64, Syscall.READV, Syscall.PREADV, Syscall.PREADV2, Syscall.FSTAT)) {
            clean.evaluateSyscall(obs(sc, corr, fdMeta = grantedMeta))
        }
        clean.evaluateSyscall(obs(Syscall.MMAP, corr, fdMeta = grantedMeta, mmapFlags = MAP_PRIVATE, mmapProt = PROT_READ))
        clean.evaluateSyscall(obs(Syscall.FSTATAT, corr, fdMeta = grantedMeta, path = "", hasAtEmptyPathFlag = true))
        clean.evaluateSyscall(obs(Syscall.STATX, corr, fdMeta = grantedMeta, path = "", hasAtEmptyPathFlag = true))
        for (procPath in listOf("/proc/self/fd/11", "/proc/$selfPid/fd/11")) {
            clean.evaluateSyscall(
                obs(
                    Syscall.OPENAT,
                    corr,
                    path = procPath,
                    writeIntent = false,
                    openFlags = (NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC).toLong(),
                    procSelfFdReopenIdentity = grantedId,
                ),
            )
        }
        assertTrue(clean.violations().isEmpty(), "Expected no violations for granted read-only ops, got: ${clean.violations()}")

        // Write syscalls on granted FD must still fail closed.
        for (sc in listOf(Syscall.WRITE, Syscall.PWRITE64, Syscall.FTRUNCATE, Syscall.FSYNC, Syscall.FDATASYNC, Syscall.FALLOCATE)) {
            assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(sc, corr, fdMeta = grantedMeta))
        }
        // Write role in zero-copy sendfile / copy_file_range must fail closed independently of inFd.
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(null, grantedMeta)))
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.COPY_FILE_RANGE, corr, zeroCopyFds = ZeroCopyFdMetadata(null, grantedMeta)))

        // PROT_WRITE mmap on granted FD (both MAP_PRIVATE and MAP_SHARED) and ambient mmap must fail closed.
        assertFlagged(spec, ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP, obs(Syscall.MMAP, corr, fdMeta = grantedMeta, mmapFlags = MAP_PRIVATE, mmapProt = PROT_WRITE))
        assertFlagged(spec, ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP, obs(Syscall.MMAP, corr, fdMeta = grantedMeta, mmapFlags = MAP_PRIVATE, mmapProt = PROT_READ or PROT_WRITE))
        assertFlagged(spec, ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP, obs(Syscall.MMAP, corr, fdMeta = grantedMeta, mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE))
        val writeOnlyGrantedSpec =
            IoBoundarySpec
                .builder()
                .scopeName("granted-fd-write-only")
                .forbidDiskWritesOnly(true)
                .allowFileBackedMmap(false)
                .allowGrantedDescriptorIdentities(listOf(grantedId))
                .build()
        assertFlagged(writeOnlyGrantedSpec, ViolationRule.FORBID_DISK_WRITE, obs(Syscall.MMAP, corr, fdMeta = grantedMeta, mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE))
        assertFlagged(spec, ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP, obs(Syscall.MMAP, corr, fdMeta = ambientMeta, mmapFlags = MAP_PRIVATE, mmapProt = PROT_READ))

        // /proc/self/fd/<N> reopen must fail closed for null/write/unknown flags, unreadable openat2, wrong PID, and ungranted/missing identity.
        val forbiddenFlags =
            listOf(
                null,
                NativeConstants.O_WRONLY.toLong(),
                NativeConstants.O_RDWR.toLong(),
                (NativeConstants.O_RDONLY or NativeConstants.O_CREAT).toLong(),
                (NativeConstants.O_RDONLY or NativeConstants.O_TRUNC).toLong(),
                (NativeConstants.O_RDONLY or NativeConstants.O_APPEND).toLong(),
                (NativeConstants.O_PATH or NativeConstants.O_WRONLY).toLong(),
                NativeConstants.O_ACCMODE.toLong(),
                NativeConstants.O_TMPFILE.toLong(),
                UNKNOWN_HIGH_OPEN_FLAG,
            )
        for (flags in forbiddenFlags) {
            assertFlagged(
                spec,
                ViolationRule.FORBID_DISK_IO,
                obs(
                    Syscall.OPENAT,
                    corr,
                    path = "/proc/self/fd/11",
                    writeIntent = false,
                    openFlags = flags,
                    procSelfFdReopenIdentity = grantedId,
                ),
            )
        }
        assertFlagged(
            spec,
            ViolationRule.FORBID_DISK_IO,
            obs(
                Syscall.OPENAT2,
                corr,
                path = "/proc/self/fd/11",
                writeIntent = false,
                openFlagsUnreadable = true,
                procSelfFdReopenIdentity = grantedId,
            ),
        )
        assertFlagged(
            spec,
            ViolationRule.FORBID_DISK_IO,
            obs(
                Syscall.OPENAT,
                corr,
                path = "/proc/${selfPid + 1}/fd/11",
                writeIntent = false,
                openFlags = NativeConstants.O_RDONLY.toLong(),
                procSelfFdReopenIdentity = grantedId,
            ),
        )
        assertFlagged(
            spec,
            ViolationRule.FORBID_DISK_IO,
            obs(
                Syscall.OPENAT,
                corr,
                path = "/proc/self/fd/12",
                writeIntent = false,
                openFlags = NativeConstants.O_RDONLY.toLong(),
                procSelfFdReopenIdentity = null,
            ),
        )
        assertFlagged(
            spec,
            ViolationRule.FORBID_DISK_IO,
            obs(
                Syscall.OPENAT,
                corr,
                path = "/proc/self/fd/12",
                writeIntent = false,
                openFlags = NativeConstants.O_RDONLY.toLong(),
                procSelfFdReopenIdentity = GrantedDescriptorIdentity(42L, 9002L),
            ),
        )
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.OPENAT, corr, path = "/data/secret.bin", writeIntent = false, openFlags = NativeConstants.O_RDONLY.toLong()))

        // AT_EMPTY_PATH fails closed without hasAtEmptyPathFlag, for ungranted FD, and for non-empty path.
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.FSTATAT, corr, fdMeta = grantedMeta, path = "", hasAtEmptyPathFlag = false))
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.STATX, corr, fdMeta = grantedMeta, path = "", hasAtEmptyPathFlag = false))
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.FSTATAT, corr, fdMeta = ambientMeta, path = "", hasAtEmptyPathFlag = true))
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.FSTATAT, corr, fdMeta = grantedMeta, path = "sibling.txt", hasAtEmptyPathFlag = true))

        // Zero (0, 0) identity must never match.
        val zeroSpec =
            IoBoundarySpec
                .builder()
                .forbidDiskIo(enabled = true)
                .allowGrantedDescriptorIdentities(listOf(GrantedDescriptorIdentity(0L, 0L)))
                .build()
        assertFlagged(zeroSpec, ViolationRule.FORBID_DISK_IO, obs(Syscall.READ, corr, fdMeta = zeroMeta))
    }

    @Test
    fun `allowReadWritePathPrefixes validates entries and enforces dual-path, symlink, zero-copy, mmap, and forbidDiskWritesOnly semantics`() {
        for (bad in listOf("", "   ", "/tmp/a\u0000b", "relative/dir", "/tmp/./sub", "/tmp/../etc", "/")) {
            assertThrows(IllegalArgumentException::class.java) {
                IoBoundarySpec.builder().allowReadWritePathPrefixes(bad)
            }
            assertThrows(IllegalArgumentException::class.java) {
                IoBoundarySpec.builder().allowReadWritePathPrefixes(listOf(bad))
            }
        }

        val grantedId = GrantedDescriptorIdentity(device = 7L, inode = 700L)
        val grantedMeta = ObservedFdMetadata(11, FdKind.REGULAR_FILE_APP, false, "/data/in.bin", null, 0L, 7L, 700L)
        val ambientMeta = ObservedFdMetadata(12, FdKind.REGULAR_FILE_APP, false, "/data/ambient.bin", null, 0L, 7L, 701L)
        val scratchMeta = ObservedFdMetadata(14, FdKind.REGULAR_FILE_TEMP, false, "/tmp/scratch/out.bin", null, 0L, 9L, 800L)
        val outsideMeta = ObservedFdMetadata(15, FdKind.REGULAR_FILE_TEMP, false, "/tmp/outside/out.bin", null, 0L, 9L, 801L)

        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("rw-scratch")
                .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                .allowFileBackedMmap(false)
                .allowReadOnlyPathPrefixes("/opt/ro/")
                .allowReadWritePathPrefixes("/tmp//scratch///")
                .allowGrantedDescriptorIdentities(listOf(grantedId))
                .build()
        assertEquals(setOf("/tmp/scratch"), spec.allowedReadWritePathPrefixes)

        val corr = worker()
        val clean = IoBoundaryEvaluator(spec)
        clean.evaluateSyscall(obs(Syscall.OPENAT, corr, path = "/tmp/scratch/work.tmp", writeIntent = true))
        clean.evaluateSyscall(obs(Syscall.WRITE, corr, fdMeta = scratchMeta))
        clean.evaluateSyscall(obs(Syscall.RENAMEAT, corr, path = "/tmp/scratch/a", secondaryPath = "/tmp/scratch/b"))
        clean.evaluateSyscall(obs(Syscall.LINKAT, corr, path = "/tmp/scratch/b", secondaryPath = "/tmp/scratch/c"))
        clean.evaluateSyscall(obs(Syscall.SYMLINK, corr, path = "/tmp/scratch/sym", secondaryPath = "/tmp/scratch/c"))
        clean.evaluateSyscall(obs(Syscall.SYMLINKAT, corr, path = "/tmp/scratch/sym2", secondaryPath = "/tmp/scratch/c"))
        clean.evaluateSyscall(obs(Syscall.SYMLINK, corr, path = "/tmp/scratch/rel-sym", secondaryPath = "foo.txt"))
        clean.evaluateSyscall(obs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(grantedMeta, scratchMeta)))
        clean.evaluateSyscall(obs(Syscall.COPY_FILE_RANGE, corr, zeroCopyFds = ZeroCopyFdMetadata(grantedMeta, scratchMeta)))
        clean.evaluateSyscall(obs(Syscall.MMAP, corr, fdMeta = scratchMeta, path = "/tmp/scratch/out.bin", mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE))
        assertTrue(clean.violations().isEmpty(), "Expected no violations for scratch R/W ops, got: ${clean.violations()}")

        // Cross-boundary dual-path rename/link/symlink (including '..'-escaping relative symlink targets) must fail closed.
        val crossBoundaryPaths =
            listOf(
                obs(Syscall.RENAME, corr, path = "/tmp/scratch/a", secondaryPath = "/tmp/outside/b"),
                obs(Syscall.RENAME, corr, path = "/tmp/outside/a", secondaryPath = "/tmp/scratch/b"),
                obs(Syscall.RENAMEAT, corr, path = "/tmp/scratch/a", secondaryPath = "/tmp/outside/b"),
                obs(Syscall.RENAMEAT, corr, path = "/tmp/outside/a", secondaryPath = "/tmp/scratch/b"),
                obs(Syscall.LINK, corr, path = "/tmp/scratch/a", secondaryPath = "/tmp/outside/hard"),
                obs(Syscall.LINKAT, corr, path = "/tmp/scratch/a", secondaryPath = "/tmp/outside/hard"),
                obs(Syscall.LINKAT, corr, path = "/tmp/outside/a", secondaryPath = "/tmp/scratch/hard"),
                obs(Syscall.SYMLINK, corr, path = "/tmp/scratch/sym", secondaryPath = "/etc/shadow"),
                obs(Syscall.SYMLINKAT, corr, path = "/tmp/scratch/sym", secondaryPath = "/etc/shadow"),
                obs(Syscall.SYMLINK, corr, path = "/tmp/scratch/rel-sym", secondaryPath = "../outside.txt"),
                obs(Syscall.SYMLINKAT, corr, path = "/tmp/scratch/rel-sym2", secondaryPath = "sub/../escape.txt"),
            )
        val writeOnlySpec =
            IoBoundarySpec
                .builder()
                .scopeName("rw-scratch-write-only")
                .forbidDiskWritesOnly(true)
                .allowFileBackedMmap(false)
                .allowReadOnlyPathPrefixes("/opt/ro/")
                .allowReadWritePathPrefixes("/tmp//scratch///")
                .allowGrantedDescriptorIdentities(listOf(grantedId))
                .build()
        for (caseObs in crossBoundaryPaths) {
            assertFlagged(spec, ViolationRule.FORBID_DISK_IO, caseObs)
            assertFlagged(writeOnlySpec, ViolationRule.FORBID_DISK_WRITE, caseObs)
        }

        // Zero-copy dual-FD cross-boundary must fail closed.
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(ambientMeta, scratchMeta)))
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(grantedMeta, outsideMeta)))
        assertFlagged(writeOnlySpec, ViolationRule.FORBID_DISK_WRITE, obs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(grantedMeta, outsideMeta)))
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.COPY_FILE_RANGE, corr, zeroCopyFds = ZeroCopyFdMetadata(ambientMeta, scratchMeta)))
        assertFlagged(spec, ViolationRule.FORBID_DISK_IO, obs(Syscall.COPY_FILE_RANGE, corr, zeroCopyFds = ZeroCopyFdMetadata(grantedMeta, outsideMeta)))
        assertFlagged(writeOnlySpec, ViolationRule.FORBID_DISK_WRITE, obs(Syscall.COPY_FILE_RANGE, corr, zeroCopyFds = ZeroCopyFdMetadata(grantedMeta, outsideMeta)))

        // MAP_SHARED | PROT_WRITE mmap under read-only prefix or outside scratch must still fail closed.
        assertFlagged(
            spec,
            ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP,
            obs(Syscall.MMAP, corr, path = "/opt/ro/data.bin", mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE),
        )
        assertFlagged(
            writeOnlySpec,
            ViolationRule.FORBID_DISK_WRITE,
            obs(Syscall.MMAP, corr, path = "/opt/ro/data.bin", mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE),
        )
        // MAP_SHARED | PROT_WRITE | PROT_EXEC fails closed on ambient and granted FDs while staying allowed under scratch.
        for (execProt in listOf(PROT_WRITE or PROT_EXEC, PROT_READ or PROT_WRITE or PROT_EXEC)) {
            assertFlagged(
                spec,
                ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP,
                obs(Syscall.MMAP, corr, fdMeta = ambientMeta, mmapFlags = MAP_SHARED, mmapProt = execProt),
            )
            assertFlagged(
                writeOnlySpec,
                ViolationRule.FORBID_DISK_WRITE,
                obs(Syscall.MMAP, corr, fdMeta = ambientMeta, mmapFlags = MAP_SHARED, mmapProt = execProt),
            )
            assertFlagged(
                spec,
                ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP,
                obs(Syscall.MMAP, corr, fdMeta = grantedMeta, mmapFlags = MAP_SHARED, mmapProt = execProt),
            )
            assertFlagged(
                writeOnlySpec,
                ViolationRule.FORBID_DISK_WRITE,
                obs(Syscall.MMAP, corr, fdMeta = grantedMeta, mmapFlags = MAP_SHARED, mmapProt = execProt),
            )
            val scratchExec = IoBoundaryEvaluator(spec)
            scratchExec.evaluateSyscall(obs(Syscall.MMAP, corr, fdMeta = scratchMeta, path = "/tmp/scratch/exec.bin", mmapFlags = MAP_SHARED, mmapProt = execProt))
            assertTrue(scratchExec.violations().isEmpty(), "Expected scratch MAP_SHARED|PROT_WRITE|PROT_EXEC allowed, got: ${scratchExec.violations()}")
        }
        assertFlagged(
            writeOnlySpec,
            ViolationRule.FORBID_DISK_WRITE,
            obs(Syscall.WRITE, corr, fdMeta = outsideMeta),
        )

        // Dual-path syscalls with null secondaryPathOperand fail closed on both FORBID_DISK_IO and FORBID_DISK_WRITE.
        for (sc in listOf(Syscall.RENAMEAT, Syscall.LINKAT, Syscall.SYMLINK, Syscall.SYMLINKAT)) {
            val nullSecondary = obs(sc, corr, path = "/tmp/scratch/a", secondaryPath = null)
            assertFlagged(spec, ViolationRule.FORBID_DISK_IO, nullSecondary)
            assertFlagged(writeOnlySpec, ViolationRule.FORBID_DISK_WRITE, nullSecondary)
        }
    }

    @Test
    fun `PortalKernelHound extracts granted identity from loopback harness and rejects closed capability and invalid scratch dirs`(
        @TempDir tempDir: Path,
    ) {
        val regular = tempDir.resolve("input.bin")
        Files.writeString(regular, "hello capability")
        val scratch = Files.createDirectory(tempDir.resolve("scratch"))
        val symlink = Files.createSymbolicLink(tempDir.resolve("link.bin"), regular)
        val dirSymlink = Files.createSymbolicLink(tempDir.resolve("scratch-link"), scratch)
        val missing = tempDir.resolve("missing.bin")

        PortalLoopbackHarness.open(EchoGrantContract::class.java, EchoGrantImpl()).use { harness ->
            val grant = harness.openReadOnly(regular)
            val expectedId = grant.use { PortalKernelHound.descriptorIdentity(it) }
            assertTrue(expectedId.device != 0L || expectedId.inode != 0L)

            harness.openReadOnly(regular).use { liveGrant ->
                val spec = PortalKernelHound.workerBoundarySpec(grantedCapabilities = listOf(liveGrant), allowScratchDir = scratch)
                assertTrue(spec.forbidExternalNetwork)
                assertTrue(spec.forbidDnsLookups)
                assertTrue(spec.forbidDatagramSockets)
                assertTrue(spec.forbidUnixDomainSockets)
                assertTrue(spec.forbidBindListen)
                assertTrue(spec.forbidAccept)
                assertTrue(spec.forbidProcessExec)
                assertTrue(spec.forbidNativeLibraryLoads)
                assertTrue(spec.forbidDiskIo)
                assertFalse(spec.forbidDiskWritesOnly)
                assertTrue(spec.forbidFdLeaks)
                assertFalse(spec.allowIoUring)
                assertFalse(spec.allowFileBackedMmap)
                assertEquals(setOf(expectedId), spec.allowedGrantedDescriptors)
                assertTrue(scratch.toRealPath().toString() in spec.allowedReadWritePathPrefixes)
            }

            // Closed Capability.ReadFd must fail closed.
            val closedGrant = harness.openReadOnly(regular)
            closedGrant.close()
            assertThrows(IllegalStateException::class.java) {
                PortalKernelHound.descriptorIdentity(closedGrant)
            }
            assertThrows(IllegalStateException::class.java) {
                PortalKernelHound.workerBoundarySpec(grantedCapabilities = listOf(closedGrant))
            }

            // Invalid allowScratchDir values fail closed (including bare root "/").
            assertThrows(IllegalArgumentException::class.java) {
                PortalKernelHound.workerBoundarySpec(allowScratchDir = missing)
            }
            assertThrows(IllegalArgumentException::class.java) {
                PortalKernelHound.workerBoundarySpec(allowScratchDir = regular)
            }
            assertThrows(IllegalArgumentException::class.java) {
                PortalKernelHound.workerBoundarySpec(allowScratchDir = dirSymlink)
            }
            val danglingDirSymlink = Files.createSymbolicLink(tempDir.resolve("dangling-scratch"), tempDir.resolve("absent-scratch"))
            val danglingEx =
                assertThrows(IllegalArgumentException::class.java) {
                    PortalKernelHound.workerBoundarySpec(allowScratchDir = danglingDirSymlink)
                }
            assertTrue(danglingEx.message.orEmpty().contains("symlink", ignoreCase = true), danglingEx.message)
            assertThrows(IllegalArgumentException::class.java) {
                PortalKernelHound.workerBoundarySpec(allowScratchDir = Path.of("/"))
            }
        }

        // allowGrantedRegularFiles accepts regular non-symlink files and rejects missing, dir, and symlink targets.
        val validSpec = IoBoundarySpec.builder().allowGrantedRegularFiles(regular).build()
        assertEquals(1, validSpec.allowedGrantedDescriptors.size)
        assertThrows(IllegalArgumentException::class.java) {
            IoBoundarySpec.builder().allowGrantedRegularFiles(missing)
        }
        assertThrows(IllegalArgumentException::class.java) {
            IoBoundarySpec.builder().allowGrantedRegularFiles(scratch)
        }
        assertThrows(IllegalArgumentException::class.java) {
            IoBoundarySpec.builder().allowGrantedRegularFiles(symlink)
        }
        assertThrows(IllegalArgumentException::class.java) {
            IoBoundarySpec.builder().allowGrantedRegularFiles(listOf(symlink))
        }
    }

    public interface EchoGrantContract {
        public fun readSize(grant: Capability.ReadFd): Long
    }

    private class EchoGrantImpl : EchoGrantContract {
        override fun readSize(grant: Capability.ReadFd): Long = grant.sizeBytes()
    }

    private companion object {
        const val MAP_SHARED = 0x1
        const val MAP_PRIVATE = 0x2
        const val PROT_READ = 0x1
        const val PROT_WRITE = 0x2
        const val PROT_EXEC = 0x4
        const val UNKNOWN_HIGH_OPEN_FLAG = 1L shl 40
    }
}
