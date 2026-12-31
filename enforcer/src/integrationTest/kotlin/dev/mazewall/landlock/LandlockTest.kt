package dev.mazewall.landlock

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.internal.containmentFailureForCaller
import dev.mazewall.ffi.internal.RealNativeEngine
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.testing.ContainmentDenial
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.io.path.createTempDirectory
import kotlin.io.path.writeText
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class LandlockTest : BaseIntegrationTest() {
    fun testReadAllowed(
        dir: String,
        file: String,
    ) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(dir)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
        val res = executor
            .submit(
            java.util.concurrent.Callable {
            ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                receipt.requireInstalled()
                Files.readString(Path.of(file))
            }
        },
        ).get(10, TimeUnit.SECONDS)
        if (res != "secret") throw IllegalStateException("Wrong content: $res")
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testReadBlocked(dir: String) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(dir)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            executor
                .submit(
                java.util.concurrent.Callable {
                ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                    receipt.requireInstalled()
                    runCatching { Files.readString(Path.of("/etc/passwd")) }.getOrElse { throw containmentFailureForCaller(it) }
                }
            },
            ).get(10, TimeUnit.SECONDS)
            throw IllegalStateException("Should have failed")
        } catch (e: ExecutionException) {
            val cause = e.cause
            if (cause !is AccessDeniedException && cause !is ContainmentViolationException) throw e
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testWriteAllowed(
        dir: String,
        file: String,
    ) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsWrite(dir)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
        executor
            .submit {
            ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                receipt.requireInstalled()
                Files.writeString(Path.of(file), "hello")
            }
        }.get(10, TimeUnit.SECONDS)
        if (Files.readString(Path.of(file)) != "hello") throw IllegalStateException("Write failed")
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testWriteBlocked(
        dir: String,
        file: String,
    ) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(dir)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            executor
                .submit {
                ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                    receipt.requireInstalled()
                    runCatching { Files.writeString(Path.of(file), "hello") }.getOrElse { throw containmentFailureForCaller(it) }
                }
            }.get(10, TimeUnit.SECONDS)
            throw IllegalStateException("Should have failed")
        } catch (e: ExecutionException) {
            val cause = e.cause
            if (cause !is AccessDeniedException && cause !is ContainmentViolationException) throw e
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testExactFileWriteDeniesSibling(
        file: String,
        sibling: String,
    ) {
        val policy =
            WorkerPolicyBuilder
                .denyList()
                .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
                .allowMmapExec()
                .allowJvmClasspath()
                .allowFsWrite(file)
                .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            executor
                .submit {
                    ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                        receipt.requireInstalled()
                        Files.writeString(Path.of(file), "hello")
                        val denied =
                            runCatching { Files.writeString(Path.of(sibling), "nope") }.exceptionOrNull()
                                ?: throw IllegalStateException("Sibling write should have failed")
                        val cause = denied as? AccessDeniedException ?: containmentFailureForCaller(denied)
                        if (cause !is AccessDeniedException && cause !is ContainmentViolationException) throw cause
                    }
                }.get(10, TimeUnit.SECONDS)
            assertEquals("hello", Files.readString(Path.of(file)))
            assertEquals("keep", Files.readString(Path.of(sibling)))
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testUnconstrained() {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            ContainmentDenial.requireFutureDenied {
                executor
                    .submit {
                    ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                        receipt.requireInstalled()
                        runCatching { Files.readString(Path.of("/etc/passwd")) }.getOrElse { throw containmentFailureForCaller(it) }
                    }
                }.get(10, TimeUnit.SECONDS)
            }
            Files.readString(Path.of("/etc/passwd")) // Main thread should succeed
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testStackingRecycled(
        dir: String,
        file: String,
    ) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(dir)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
        for (i in 1..20) {
            val res = executor
                .submit(
                java.util.concurrent.Callable {
                ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                    receipt.requireInstalled()
                    Files.readString(Path.of(file))
                }
            },
            ).get(10, TimeUnit.SECONDS)
            if (res != "data") throw IllegalStateException("Task $i failed")
        }
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testExecBlocked(dir: String) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .allowJvmClasspath()
            .allowFsRead(dir)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            ContainmentDenial.requireFutureDenied {
                executor
                    .submit(
                    java.util.concurrent.Callable {
                    ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                        receipt.requireInstalled()
                        runCatching { ProcessBuilder("/bin/echo", "fail").start() }.getOrElse { throw containmentFailureForCaller(it) }
                    }
                },
                ).get(10, TimeUnit.SECONDS)
            }
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testNonExistentFallback(file: String) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsWrite(
                dev.mazewall.platform.lifecycle.SandboxedPath
                .of(file, true),
            ).build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            val failed =
                try {
                    executor
                        .submit {
                            ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                                receipt.requireInstalled()
                            }
                        }.get(10, TimeUnit.SECONDS)
                    false
                } catch (e: java.util.concurrent.ExecutionException) {
                    val cause = e.cause
                    cause is IllegalStateException && cause.message.orEmpty().contains("Refusing to escalate")
                }
            if (!failed) throw IllegalStateException("Expected fail-closed refusal for missing single-file write grant")
            if (Files.exists(Path.of(file))) throw IllegalStateException("Missing file must not be created")
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testSymlinkRejection(
        realFile: String,
        symlink: String,
    ) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(symlink)
            .build()
        val executor = Executors.newSingleThreadExecutor()

        // A requested symlink cannot be installed. Success must not mean the grant was dropped.
        try {
            val failure =
                assertFailsWith<ExecutionException> {
                    executor
                        .submit {
                            ContainedExecutors.installOnCurrentThread(policy)
                        }.get(10, TimeUnit.SECONDS)
                }
            val cause = failure.cause
            check(cause is IllegalStateException && cause.message.orEmpty().contains("errno 22")) {
                "Expected symlink grant rejection for $symlink, not access to $realFile: ${cause?.message}"
            }
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testAutoClasspath(
        dir: String,
        file: String,
    ) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowFsRead(dir)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
        val res = executor
            .submit(
            java.util.concurrent.Callable {
            ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                receipt.requireInstalled()
                Files.readString(Path.of(file))
            }
        },
        ).get(10, TimeUnit.SECONDS)
        if (res != "auto-cp-ok") throw IllegalStateException("Wrong content: $res")
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testNestedSymlinks(realFile: String) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(realFile)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
        val res = executor
            .submit(
            java.util.concurrent.Callable {
            ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                receipt.requireInstalled()
                Files.readString(Path.of(realFile))
            }
        },
        ).get(10, TimeUnit.SECONDS)
        if (res != "nested-secret") throw IllegalStateException("Wrong content: $res")
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testDotDotTraversal(allowed: String) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(allowed)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            ContainmentDenial.requireFutureDenied {
                executor
                    .submit(
                    java.util.concurrent.Callable {
                    ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                        receipt.requireInstalled()
                        runCatching { Files.readString(Path.of(allowed).resolve("../forbidden/secret.txt")) }.getOrElse { throw containmentFailureForCaller(it) }
                    }
                },
                ).get(10, TimeUnit.SECONDS)
            }
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    fun testCircularSymlinks(linkA: String) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(linkA)
            .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            val failure =
                assertFailsWith<ExecutionException> {
                    executor
                        .submit {
                            ContainedExecutors.installOnCurrentThread(policy)
                        }.get(10, TimeUnit.SECONDS)
                }
            val cause = failure.cause
            check(cause is IllegalStateException && cause.message.orEmpty().contains("errno 22")) {
                "Expected circular symlink grant rejection for $linkA: ${cause?.message}"
            }
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockReadAllowedPath`() {
        val tempDir = createTempDirectory("landlock_test_allowed")
        val testFile = tempDir.resolve("test.txt")
        testFile.writeText("secret")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testReadAllowed", tempDir.toString(), testFile.toString())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockReadBlockedPath`() {
        val tempDir = createTempDirectory("landlock_test_allowed")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testReadBlocked", tempDir.toString())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockWriteAllowedPath`() {
        val tempDir = createTempDirectory("landlock_test_write_allowed")
        val testFile = tempDir.resolve("test.txt")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testWriteAllowed", tempDir.toString(), testFile.toString())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockWriteBlockedPath`() {
        val tempDir = createTempDirectory("landlock_test_read_only")
        val testFile = tempDir.resolve("test.txt")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testWriteBlocked", tempDir.toString(), testFile.toString())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `exact file write grant denies sibling`() {
        val tempDir = createTempDirectory("landlock_exact_file_write")
        val file = tempDir.resolve("granted.txt")
        val sibling = tempDir.resolve("sibling.txt")
        file.writeText("old")
        sibling.writeText("keep")
        try {
            IsolatedProcessTester.runIsolatedMethod(
                this::class.java.name,
                "testExactFileWriteDeniesSibling",
                file.toString(),
                sibling.toString(),
            )
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockUnconstrainedThreadUnaffected`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testUnconstrained")
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockRulesetNotStackedOnRecycledThread`() {
        if (!Landlock.isSupported()) return
        val tempDir = createTempDirectory("landlock_stacking_test")
        val testFile = tempDir.resolve("test.txt")
        testFile.writeText("data")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testStackingRecycled", tempDir.toString(), testFile.toString())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockBlocksExecuteOutsideAllowedPaths`() {
        if (!Landlock.isSupported()) return
        val tempDir = createTempDirectory("landlock_exec_test")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testExecBlocked", tempDir.toString())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockAllowWriteToNonExistentFileUsesParentDir`() {
        if (!Landlock.isSupported()) return
        val tempDir = createTempDirectory("landlock_nonexist_test")
        val newFile = tempDir.resolve("does_not_exist_yet.txt")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testNonExistentFallback", newFile.toString())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockRejectsSymlinksInPolicy`() {
        if (!Landlock.isSupported()) return
        val realDir = createTempDirectory("landlock_real_target")
        val realFile = realDir.resolve("secret.txt")
        realFile.writeText("real-content")
        val symlinkDir = createTempDirectory("landlock_symlink_holder")
        val symlink = symlinkDir.resolve("link_to_real")
        Files.createSymbolicLink(symlink, realDir)
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testSymlinkRejection", realFile.toString(), symlink.toString())
        } finally {
            realDir.toFile().deleteRecursively()
            symlinkDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testContainmentWorksWithoutExplicitAllowJvmClasspath`() {
        if (!Landlock.isSupported()) return
        val tempDir = createTempDirectory("landlock_auto_cp_test")
        val testFile = tempDir.resolve("test.txt")
        testFile.writeText("auto-cp-ok")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testAutoClasspath", tempDir.toString(), testFile.toString())
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `testLandlockAbiGapFailClosed_Rename`() {
        if (!Landlock.isSupported()) return
        val abi = Landlock.getAbiVersion()
        if (abi >= 2) return
        val policy = ProcessPolicyBuilder.denyList().unblock(Syscall.RENAME).build()
        val ex = assertFailsWith<UnsupportedOperationException> { Landlock.applyRuleset(policy.definition) }
        assertTrue(assertNotNull(ex.message).contains("Policy allows rename/link syscalls, but this kernel"))
    }

    @Test
    fun `testLandlockAbiGapFailClosed_Truncate`() {
        if (!Landlock.isSupported()) return
        val abi = Landlock.getAbiVersion()
        if (abi >= 3) return
        val policy = ProcessPolicyBuilder.denyList().unblock(Syscall.TRUNCATE).build()
        val ex = assertFailsWith<UnsupportedOperationException> { Landlock.applyRuleset(policy.definition) }
        assertTrue(assertNotNull(ex.message).contains("Policy allows truncate syscalls, but this kernel"))
    }

    @Test
    fun `testLandlockAbiGapFailClosed_Ioctl`() {
        if (!Landlock.isSupported()) return
        val abi = Landlock.getAbiVersion()
        if (abi >= 5) return
        val policy = ProcessPolicyBuilder.denyList().unblock(Syscall.IOCTL).build()
        val ex = assertFailsWith<UnsupportedOperationException> { Landlock.applyRuleset(policy.definition) }
        assertTrue(assertNotNull(ex.message).contains("Policy allows ioctl, but this kernel"))
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockNestedSymlinks`() {
        if (!Landlock.isSupported()) return
        val realDir = createTempDirectory("landlock_real_target")
        val realFile = realDir.resolve("secret.txt")
        realFile.writeText("nested-secret")
        val link1 = createTempDirectory("landlock_link1").resolve("l1")
        val link2 = createTempDirectory("landlock_link2").resolve("l2")
        Files.createSymbolicLink(link1, realDir)
        Files.createSymbolicLink(link2, link1)
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testNestedSymlinks", realFile.toString())
        } finally {
            realDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockDotDotTraversal`() {
        if (!Landlock.isSupported()) return
        val baseDir = createTempDirectory("landlock_base")
        val allowedSub = Files.createDirectory(baseDir.resolve("allowed"))
        val forbiddenSub = Files.createDirectory(baseDir.resolve("forbidden"))
        forbiddenSub.resolve("secret.txt").writeText("forbidden")
        allowedSub.resolve("ok.txt").writeText("ok")
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testDotDotTraversal", allowedSub.toString())
        } finally {
            baseDir.toFile().deleteRecursively()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockCircularSymlinksRejectInstall`() {
        if (!Landlock.isSupported()) return
        val dir = createTempDirectory("landlock_circular")
        val linkA = dir.resolve("linkA")
        val linkB = dir.resolve("linkB")
        Files.createSymbolicLink(linkA, linkB)
        Files.createSymbolicLink(linkB, linkA)
        try {
            IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testCircularSymlinks", linkA.toString())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `testLandlockSessionStateTransitions`() {
        val mockEngine = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                return if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR &&
                    a3.asLong == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_VERSION
                        .toLong()
                ) {
                    LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(5) // ABI version 5
                } else if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                    LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42).testAcquisition() // Fake ruleset FD
                } else {
                    LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0) // Success for other syscalls
                }
            }
        }
        LinuxNative.setEngine(mockEngine)
        try {
            val session = LandlockSession(
                ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build()
                .definition,
            )
            assertTrue(session.state is LandlockState.Uninitialized)
            session.applyRuleset()
            assertTrue(session.state is LandlockState.Applied)
        } finally {
            LinuxNative.setEngine(RealNativeEngine)
        }
    }

    @Test
    fun `testLandlockSessionFailedState`() {
        val mockEngine = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                return if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR &&
                    a3.asLong == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_VERSION
                        .toLong()
                ) {
                    LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(5) // ABI version 5
                } else {
                    LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(22, -1) // EINVAL for ruleset creation
                }
            }
        }
        LinuxNative.setEngine(mockEngine)
        try {
            val session = LandlockSession(
                ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build()
                .definition,
            )
            assertFailsWith<IllegalStateException> {
                session.applyRuleset()
            }
            assertTrue(session.state is LandlockState.Failed)
        } finally {
            LinuxNative.setEngine(RealNativeEngine)
        }
    }

    fun testDirectoryRenameResistance(
        baseDir: String,
        allowedDir: String,
        forbiddenDir: String,
    ) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowMmapExec()
            .allowJvmClasspath()
            .allowFsRead(allowedDir)
            .build()
        val executor = Executors.newSingleThreadExecutor()

        val allowedPath = Path.of(allowedDir)
        val forbiddenPath = Path.of(forbiddenDir)
        val basePath = Path.of(baseDir)

        // 1. Initial reads before rename:
        try {
        executor
            .submit {
            ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
            receipt.requireInstalled()
            // Read allowedDir/allowed.txt should succeed
            val allowedTxt = allowedPath.resolve("allowed.txt")
            if (Files.readString(allowedTxt) != "allowed") {
                throw IllegalStateException("Failed to read allowed file initially")
            }

            // Read forbiddenDir/secret.txt should fail
            val forbiddenTxt = forbiddenPath.resolve("secret.txt")
            ContainmentDenial.requireDenied(ContainmentDenial.Scope.FILESYSTEM_ONLY) { Files.readString(forbiddenTxt) }
            }
        }.get(10, TimeUnit.SECONDS)

        // 2. Perform the rename on the main thread (unrestricted):
        val allowedRenamedPath = basePath.resolve("allowed_renamed")
        Files.move(allowedPath, allowedRenamedPath)
        Files.move(forbiddenPath, allowedPath)

        // 3. Post-rename reads:
        executor
            .submit {
            ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
            receipt.requireInstalled()
            // Attempt to read the new files at the old path allowedDir/secret.txt (which points to the forbidden directory)
            // This MUST be blocked because the inode of the new allowedDir was never allowed.
            val newSecretInAllowedOldPath = allowedPath.resolve("secret.txt")
            ContainmentDenial.requireDenied(ContainmentDenial.Scope.FILESYSTEM_ONLY) { Files.readString(newSecretInAllowedOldPath) }

            // Attempt to read allowed.txt in the renamed allowed directory (allowed_renamed/allowed.txt)
            // This MUST succeed because Landlock follows the inode, even though its path name was renamed.
            val allowedInRenamedPath = allowedRenamedPath.resolve("allowed.txt")
            if (Files.readString(allowedInRenamedPath) != "allowed") {
                throw IllegalStateException("Failed to read allowed file after rename")
            }
            }
        }.get(10, TimeUnit.SECONDS)
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockDirectoryRenameResistance`() {
        if (!Landlock.isSupported()) return
        val baseDir = createTempDirectory("landlock_toctou_base")
        val allowedDir = Files.createDirectory(baseDir.resolve("allowed"))
        val forbiddenDir = Files.createDirectory(baseDir.resolve("forbidden"))

        allowedDir.resolve("allowed.txt").writeText("allowed")
        forbiddenDir.resolve("secret.txt").writeText("secret")

        try {
            IsolatedProcessTester.runIsolatedMethod(
                this::class.java.name,
                "testDirectoryRenameResistance",
                baseDir.toString(),
                allowedDir.toString(),
                forbiddenDir.toString(),
            )
        } finally {
            baseDir.toFile().deleteRecursively()
        }
    }

    fun testTcpConnectPortScoping(
        allowedPortStr: String,
        deniedPortStr: String,
    ) {
        val allowedPort = allowedPortStr.toInt()
        val deniedPort = deniedPortStr.toInt()
        val loopback = java.net.InetAddress.getLoopbackAddress()
        val policy =
            WorkerPolicyBuilder
                .denyList()
                .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
                .allowTcpConnectPorts(allowedPort)
                .build()
        val executor = Executors.newSingleThreadExecutor()
        try {
            executor
                .submit {
                    ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                        receipt.requireInstalled()
                        java.net.Socket(loopback, allowedPort).use { }
                        ContainmentDenial.requireDenied(ContainmentDenial.Scope.PRIMARY_SYSCALL) {
                            runCatching { java.net.Socket(loopback, deniedPort).use { } }
                                .getOrElse { throw containmentFailureForCaller(it) }
                        }
                        if (Files.readString(Path.of("/etc/hostname")).isEmpty()) {
                            throw IllegalStateException("Expected unrestricted filesystem reads on TCP-only policy")
                        }
                    }
                }.get(10, TimeUnit.SECONDS)
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `testLandlockTcpConnectPortScoping`() {
        org.junit.jupiter.api.Assumptions
            .assumeTrue(Landlock.getAbiVersion() >= LandlockRules.ABI_NET)
        val loopback = java.net.InetAddress.getLoopbackAddress()
        java.net.ServerSocket(0, 1, loopback).use { allowedServer ->
            java.net.ServerSocket(0, 1, loopback).use { deniedServer ->
                IsolatedProcessTester.runIsolatedMethod(
                    this::class.java.name,
                    "testTcpConnectPortScoping",
                    allowedServer.localPort.toString(),
                    deniedServer.localPort.toString(),
                )
            }
        }
    }
}
