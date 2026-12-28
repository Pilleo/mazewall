package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.SandboxedPath
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.io.File
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PolicyTest {
    @Test
    fun `default policy allows everything`() {
        val p = ProcessPolicyBuilder.denyList().denyExecutableMappings().build()
        assertEquals(SeccompAction.ACT_ALLOW, p.defaultAction)
        assertTrue(p.isSyscallAllowed(Syscall.OPEN))
    }

    @Test
    fun `builder defaults retain the three argument-safety restrictions`() {
        val policy = ProcessPolicyBuilder.denyList().denyExecutableMappings().build()

        assertFalse(policy.allowMmapExec)
        assertFalse(policy.allowNonThreadClone)
        assertFalse(policy.allowUnsafePrctl)
    }

    @Test
    fun `builder methods correctly set flags`(
        @TempDir tempDir: java.nio.file.Path,
    ) {
        val rPath = tempDir
            .resolve("r")
            .toFile()
            .apply { createNewFile() }
            .absolutePath
        val wPath = tempDir
            .resolve("w")
            .toFile()
            .apply { createNewFile() }
            .absolutePath

        val policy =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowMmapExec()
                .allowNonThreadClone()
                .allowUnsafePrctl()
                .allowFsRead(rPath)
                .allowFsWrite(wPath)
                .build()

        assertTrue(policy.allowMmapExec, "allowMmapExec should be true")
        assertTrue(policy.allowNonThreadClone, "allowNonThreadClone should be true")
        assertTrue(policy.allowUnsafePrctl, "allowUnsafePrctl should be true")
        assertTrue(policy.allowedFsReadPaths.any { it.value == rPath })
        assertTrue(policy.allowedFsWritePaths.any { it.value == wPath })
    }

    @Test
    fun `builder block and allow syscalls`() {
        val p =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .block(Syscall.OPEN)
                .allow(Syscall.CLOSE)
                .build()

        assertFalse(p.isSyscallAllowed(Syscall.OPEN))
        assertTrue(p.isSyscallAllowed(Syscall.CLOSE))
    }

    @Test
    fun `builder unblock syscalls`() {
        val p =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .block(Syscall.OPEN)
                .unblock(Syscall.OPEN)
                .build()
        assertTrue(p.isSyscallAllowed(Syscall.OPEN))
    }

    @Test
    fun `builder allowFsRead with duplicate path`(
        @TempDir tempDir: java.nio.file.Path,
    ) {
        val rPath = tempDir
            .resolve("r")
            .toFile()
            .apply { createNewFile() }
            .absolutePath
        val policy =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead(rPath)
                .allowFsRead(rPath)
                .build()
        assertEquals(1, policy.allowedFsReadPaths.size)
    }

    @Test
    fun `builder base() merges all flags`(
        @TempDir tempDir: java.nio.file.Path,
    ) {
        val rPath = tempDir
            .resolve("r")
            .toFile()
            .apply { createNewFile() }
            .absolutePath
        val wPath = tempDir
            .resolve("w")
            .toFile()
            .apply { createNewFile() }
            .absolutePath

        val p1 =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowMmapExec()
                .allowNonThreadClone()
                .allowUnsafePrctl()
                .allowFsRead(rPath)
                .allowFsWrite(wPath)
                .block(Syscall.CONNECT)
                .build()

        val p2 = WorkerPolicyBuilder.from(p1).build()

        assertTrue(p2.allowMmapExec)
        assertTrue(p2.allowNonThreadClone)
        assertTrue(p2.allowUnsafePrctl)
        assertTrue(p2.allowedFsReadPaths.any { it.value == rPath })
        assertTrue(p2.allowedFsWritePaths.any { it.value == wPath })
        assertTrue(!p2.isSyscallAllowed(Syscall.CONNECT))
    }

    @Test
    fun `combine() intersects Landlock paths`() {
        val p1 =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead(SandboxedPath.of("/a", true))
                .allowFsRead(SandboxedPath.of("/common", true))
                .build()
        val p2 =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead(SandboxedPath.of("/b", true))
                .allowFsRead(SandboxedPath.of("/common", true))
                .build()
        val combined = Policy.combine(p1, p2)

        assertEquals(setOf("/common"), combined.allowedFsReadPaths.map { it.value }.toSet(), "Landlock paths should be intersected")
        assertTrue(combined.enforceLandlock, "Should enforce Landlock")
    }

    @Test
    fun `combine() hierarchical Landlock paths yield most restrictive`() {
        val p1 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/var", true))
            .build()
        val p2 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/var/log", true))
            .build()
        val combined = Policy.combine(p1, p2)

        assertEquals(setOf("/var/log"), combined.allowedFsReadPaths.map { it.value }.toSet(), "Should yield the more restrictive path")
        assertTrue(combined.enforceLandlock)
    }

    @Test
    fun `combine() path intersection edge cases`() {
        // Test /h1 vs /h2 (should not intersect)
        val p1 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/h1", true))
            .build()
        val p2 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/h2", true))
            .build()
        val combined = Policy.combine(p1, p2)
        assertTrue(combined.allowedFsReadPaths.isEmpty(), "/h1 should not intersect with /h2")

        // Test nested paths
        val p3 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/d1", true))
            .build()
        val p4 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/d1/db", true))
            .build()
        assertEquals(
            setOf("/d1/db"),
            Policy
            .combine(p3, p4)
            .allowedFsReadPaths
            .map { it.value }
            .toSet(),
        )
    }

    @Test
    fun `combine() disjoint Landlock paths forces Landlock`() {
        val p1 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/a", true))
            .build()
        val p2 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/b", true))
            .build()

        val combined = Policy.combine(p1, p2)
        assertTrue(combined.enforceLandlock)
        assertTrue(combined.allowedFsReadPaths.isEmpty())
    }

    @Test
    fun `combine() with no FS paths results in empty set`() {
        val p1 = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(Syscall.BIND)
            .build()
        val p2 = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(Syscall.CONNECT)
            .build()
        val combined = Policy.combine(p1, p2)
        assertTrue(combined.allowedFsReadPaths.isEmpty())
        assertFalse(combined.enforceLandlock)
    }

    @Test
    fun `combineInternal handles empty read-path intersection`() {
        val p1 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/a", true))
            .build()
        val p2 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/b", true))
            .build()
        val combined = Policy.combine(p1, p2)
        assertTrue(combined.allowedFsReadPaths.isEmpty())
        assertTrue(combined.enforceLandlock)
    }

    @Test
    fun `NO_EXEC is JIT-safe by default while NO_EXEC_NATIVE_IMAGE enforces W^X`() {
        assertTrue(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .allowMmapExec,
            "NO_EXEC defaults to allowMmapExec=true for HotSpot safety",
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .denyExecutableMappings()
            .build()
            .allowMmapExec,
            "NO_EXEC_NATIVE_IMAGE denies PROT_EXEC mmap/mprotect",
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .isSyscallAllowed(Syscall.EXECVE),
        )
        assertTrue(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .allowMmapExec,
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .isSyscallAllowed(Syscall.EXECVE),
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .isSyscallAllowed(Syscall.EXECVEAT),
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .isSyscallAllowed(Syscall.MEMFD_CREATE),
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .isSyscallAllowed(Syscall.IO_URING_SETUP),
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .isSyscallAllowed(Syscall.IO_URING_ENTER),
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .isSyscallAllowed(Syscall.IO_URING_SETUP),
        )
        assertFalse(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .isSyscallAllowed(Syscall.IO_URING_ENTER),
        )
    }

    @Test
    fun `ProcessPolicies denyProcessCreation is runtime-aware and inspectable`() {
        val hotspot = ProcessPolicyBuilder.denyList().blockProcessCreation().build()
        val native = ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .denyExecutableMappings()
            .build()
        assertFalse(hotspot.isSyscallAllowed(Syscall.IO_URING_SETUP))
        assertFalse(hotspot.isSyscallAllowed(Syscall.IO_URING_ENTER))

        assertTrue(hotspot.argumentRules.allowExecutableMappings)
        assertFalse(native.argumentRules.allowExecutableMappings)
        assertTrue(hotspot.argumentRules.inspectNonThreadClone)
        assertTrue(hotspot.argumentRules.inspectUnsafePrctl)
        assertFalse(hotspot.isSyscallAllowed(Syscall.EXECVE))
        assertFalse(native.isSyscallAllowed(Syscall.MEMFD_CREATE))
        assertEquals(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .denyExecutableMappings()
            .build()
            .allowMmapExec,
            native.allowMmapExec,
        )
        assertEquals(
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .allowMmapExec,
            hotspot.allowMmapExec,
        )
    }

    @Test
    fun `denyList and allowList modes are inspectable and compose restrictively`() {
        val denied =
            ProcessPolicyBuilder
                .denyList()
                .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
                .base(
                    ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build(),
                ).build()
        val extra =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .base(
                    ProcessPolicyBuilder
                    .denyList()
                    .blockProcessCreation()
                    .denyExecutableMappings()
                    .build(),
                ).build()
        assertEquals(PolicyMode.DENY_LIST, denied.mode)
        assertTrue(denied.argumentRules.allowExecutableMappings)
        assertFalse(denied.isSyscallAllowed(Syscall.EXECVE))
        assertFalse(denied.isSyscallAllowed(Syscall.CONNECT))

        val restricted = denied.restrictFurtherWith(extra)
        val combined = Policy.combine(denied, extra)
        assertEquals(combined.allowMmapExec, restricted.allowMmapExec)
        assertEquals(combined.syscallActions, restricted.syscallActions)
        assertFalse(restricted.argumentRules.allowExecutableMappings)

        val allowListed =
            ProcessPolicyBuilder
                .allowList()
                .denyExecutableMappings()
                .apply {
                allow(Syscall.READ, Syscall.WRITE)
            }.build()
        assertEquals(PolicyMode.ALLOW_LIST, allowListed.mode)
        val customErrno =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ERRNO(io.mazewall.ffi.NativeConstants.EACCES))
                .allow(Syscall.READ)
                .build()
        assertEquals(PolicyMode.ALLOW_LIST, customErrno.mode)
        assertEquals(SeccompAction.ACT_ERRNO(), allowListed.defaultAction)
        assertTrue(allowListed.isSyscallAllowed(Syscall.READ))
        assertFalse(allowListed.isSyscallAllowed(Syscall.CONNECT))
        assertFalse(allowListed.argumentRules.allowExecutableMappings)
    }

    @Test
    fun `restrictFurtherWith applies default deny to explicit allows on the other policy`() {
        val denyByDefault =
            ProcessPolicyBuilder
                .allowList()
                .denyExecutableMappings()
                .apply {
                allow(Syscall.READ)
            }.build()
        val explicitAllow =
            ProcessPolicyBuilder.denyList().allow(Syscall.CONNECT).build()
        val restricted = denyByDefault.restrictFurtherWith(explicitAllow)
        assertFalse(restricted.isSyscallAllowed(Syscall.CONNECT))
        assertTrue(restricted.isSyscallAllowed(Syscall.READ))
    }

    @Test
    fun `worker denyList produces thread-local policy with Landlock paths`() {
        val policy = WorkerPolicyBuilder
            .denyList()
            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
            .allowFsRead("/tmp")
            .build()
        assertTrue(policy.enforceLandlock)
        assertTrue(policy.allowedFsReadPaths.any { it.value == "/tmp" })
        assertFalse(policy.isSyscallAllowed(Syscall.EXECVE))
    }

    @Test
    fun `Landlock intersection treats empty read grants as deny`() {
        val reads =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead("/secret")
                .build()
        val writesOnly =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsWrite("/tmp")
                .build()
        val combined = Policy.combine(reads, writesOnly)
        assertTrue(combined.allowedFsReadPaths.isEmpty())
        assertTrue(combined.allowedFsWritePaths.isEmpty())
    }

    @Test
    fun `Landlock composition keeps explicit OPEN denials`() {
        val landlock =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead("/secret")
                .build()
        val denyOpen =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .block(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)
                .build()
        val combined = Policy.combine(landlock, denyOpen)
        assertFalse(combined.isSyscallAllowed(Syscall.OPEN))
        assertFalse(combined.isSyscallAllowed(Syscall.OPENAT))
        assertFalse(combined.isSyscallAllowed(Syscall.OPENAT2))
    }

    @Test
    fun `Landlock path intersection is not confused by lexicographic siblings`() {
        val child =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead("/foo/baz")
                .build()
        val parents =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead("/foo")
                .allowFsRead("/foo-bar")
                .build()
        val combined = Policy.combine(child, parents)
        assertTrue(
            combined.allowedFsReadPaths.any { it.value == "/foo/baz" },
            combined.allowedFsReadPaths.toString(),
        )
    }

    @Test
    fun `Landlock path intersection keeps descendants past lexicographic siblings`() {
        val parent =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead("/foo")
                .build()
        val mixed =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead("/foo-bar")
                .allowFsRead("/foo/bar")
                .build()
        val combined = Policy.combine(parent, mixed)
        assertTrue(
            combined.allowedFsReadPaths.any { it.value == "/foo/bar" },
            combined.allowedFsReadPaths.toString(),
        )
        assertTrue(
            combined.allowedFsReadPaths.none { it.value == "/foo-bar" },
            combined.allowedFsReadPaths.toString(),
        )
    }

    @Test
    fun `direct syscall configuration is applied on denyList and allowList`() {
        val denied =
            ProcessPolicyBuilder.denyList().block(Syscall.PTRACE).build()
        assertFalse(denied.isSyscallAllowed(Syscall.PTRACE))
        val allowed =
            ProcessPolicyBuilder
                .allowList()
                .denyExecutableMappings()
                .allow(Syscall.GETPID)
                .build()
        assertTrue(allowed.isSyscallAllowed(Syscall.GETPID))
    }

    @Test
    fun `forRuntime NATIVE_IMAGE clears a prior HotSpot mmap exec flag`() {
        val policy =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowMmapExec(true)
                .denyExecutableMappings()
                .build()
        assertFalse(policy.allowMmapExec)
    }

    @Test
    fun `ProcessPolicies denyNetwork does not hide W^X on HotSpot`() {
        val hotspot = ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build()
        val native = ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .denyExecutableMappings()
            .build()
        assertTrue(hotspot.argumentRules.allowExecutableMappings)
        assertFalse(native.argumentRules.allowExecutableMappings)
        assertFalse(hotspot.isSyscallAllowed(Syscall.CONNECT))
        assertTrue(
            ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build()
            .argumentRules.allowExecutableMappings,
        )
    }

    @Test
    fun `ProcessPolicies workerFilesystem is Landlock classpath plus java home only`() {
        val hotspot = WorkerPolicyBuilder.denyList().allowJvmClasspath().build()
        val native = WorkerPolicyBuilder
            .denyList()
            .allowJvmClasspath()
            .denyExecutableMappings()
            .build()
        val javaHome = System.getProperty("java.home")
        assertTrue(hotspot.enforceLandlock)
        assertTrue(hotspot.allowedFsReadPaths.any { it.value == javaHome })
        assertTrue(hotspot.allowedFsReadPaths.none { it.value == "/etc" || it.value == "/etc/passwd" })
        assertTrue(hotspot.argumentRules.allowExecutableMappings)
        assertFalse(native.argumentRules.allowExecutableMappings)
    }

    @Test
    fun `plus operator works and resolves types correctly`() {
        val p1 = ProcessPolicyBuilder.denyList().blockProcessCreation().build()
        val p2 = ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build()
        val p3 = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead(SandboxedPath.of("/t1", true))
            .build()

        // P + P -> P
        val combinedPP: Policy<PolicyScope.ProcessWideSafe, Uncompiled> = p1 + p2
        assertFalse(combinedPP.isSyscallAllowed(Syscall.EXECVE))
        assertFalse(combinedPP.isSyscallAllowed(Syscall.CONNECT))
        assertFalse(combinedPP.enforceLandlock)

        // P + T -> T
        val combinedPT: Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = p1 + p3
        assertTrue(combinedPT.enforceLandlock)

        // T + P -> T
        val combinedTP: Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = p3 + p1
        assertTrue(combinedTP.enforceLandlock)
    }

    @ParameterizedTest(name = "io_uring_setup allowed={3} ({0})")
    @MethodSource("ioUringCases")
    fun `io_uring_setup restriction tracks open or openat denial and Landlock activity`(
        label: String,
        policy: Policy<*, Uncompiled>,
        expectedLandlock: Boolean,
        expectedIoUringAllowed: Boolean,
    ) {
        assertEquals(expectedLandlock, policy.enforceLandlock, label)
        assertEquals(expectedIoUringAllowed, policy.isSyscallAllowed(Syscall.IO_URING_SETUP), label)
    }

    @Test
    fun `io_uring_setup blocking is resolved correctly during policy combination`() {
        val p1 = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(Syscall.OPEN)
            .allow(Syscall.IO_URING_SETUP)
            .build()
        val p2 = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allow(Syscall.OPEN)
            .allow(Syscall.IO_URING_SETUP)
            .build()

        val combined = Policy.combine(p1, p2)
        assertFalse(combined.isSyscallAllowed(Syscall.IO_URING_SETUP), "combined policy should block io_uring_setup because open is restricted overall and Landlock is not active")
    }

    @ParameterizedTest(name = "hasSupervisedSyscalls for default action {0} is {1}")
    @MethodSource("supervisedDefaultActionCases")
    fun `hasSupervisedSyscalls reflects whether defaultAction is ACT_NOTIFY`(
        action: SeccompAction,
        expectedSupervised: Boolean,
    ) {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .defaultAction(action)
            .build()
        assertEquals(expectedSupervised, policy.definition.hasSupervisedSyscalls)
    }

    @Test
    fun `hasSupervisedSyscalls is true for explicit ACT_NOTIFY syscall`() {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.GETPPID)
            .build()
        assertTrue(policy.definition.hasSupervisedSyscalls)
    }

    @ParameterizedTest(name = "Policy combine is commutative for ({0}, {1}) -> {2}")
    @MethodSource("actionLatticePairs")
    fun `combine is commutative across ordered SeccompAction restrictiveness pairs`(
        weaker: SeccompAction,
        stronger: SeccompAction,
        expected: SeccompAction,
    ) {
        val pWeaker =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(weaker)
                .addAction(weaker, Syscall.GETPPID)
                .build()
        val pStronger =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(stronger)
                .addAction(stronger, Syscall.GETPPID)
                .build()

        val left = Policy.combine(pWeaker, pStronger)
        val right = Policy.combine(pStronger, pWeaker)
        assertEquals(expected, left.defaultAction)
        assertEquals(expected, right.defaultAction)
        assertEquals(expected, left.syscallActions[Syscall.GETPPID])
        assertEquals(expected, right.syscallActions[Syscall.GETPPID])
    }

    @Test
    fun `enforceLandlock is true when Landlock paths are specified`() {
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead("/tmp")
            .build()
        assertTrue(policy.enforceLandlock, "enforceLandlock should be true when Landlock paths are specified")
    }

    @Test
    fun `enforceLandlock is false when no Landlock paths are specified`() {
        val emptyPolicy = ProcessPolicyBuilder.denyList().denyExecutableMappings().build()
        assertFalse(emptyPolicy.enforceLandlock, "enforceLandlock should be false when no Landlock paths are specified")
    }

    @Test
    fun `combine prefers block companion ERRNO over TRACE regardless of order`() {
        val deny =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .block(Syscall.OPEN)
                .build()
        val trace =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_TRACE(1), Syscall.OPEN)
                .build()

        assertEquals(SeccompAction.ACT_ERRNO(), deny.syscallActions[Syscall.OPEN])
        assertEquals(SeccompAction.ACT_ERRNO(), Policy.combine(deny, trace).syscallActions[Syscall.OPEN])
        assertEquals(SeccompAction.ACT_ERRNO(), Policy.combine(trace, deny).syscallActions[Syscall.OPEN])
        assertEquals(SeccompAction.ACT_ERRNO(), Policy.restrictFurtherWith(trace, deny).syscallActions[Syscall.OPEN])

        val openNr = Syscall.OPEN.numberFor(Arch.current())
        assertEquals(
            SeccompAction.ACT_ERRNO(),
            Policy.combine(trace, deny).syscallActionNumbers(Arch.current())[openNr],
        )
    }

    @Test
    fun `combine prefers ACT_ERRNO instance over TRACE for defaults`() {
        val errnoDefault =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ERRNO(io.mazewall.ffi.NativeConstants.EACCES))
                .build()
        val traceDefault =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_TRACE(1))
                .build()

        assertEquals(
            SeccompAction.ACT_ERRNO(io.mazewall.ffi.NativeConstants.EACCES),
            Policy.combine(errnoDefault, traceDefault).defaultAction,
        )
        assertEquals(
            SeccompAction.ACT_ERRNO(io.mazewall.ffi.NativeConstants.EACCES),
            Policy.combine(traceDefault, errnoDefault).defaultAction,
        )
    }

    @Test
    fun `worker filesystem mutation does not alias an already built policy`(
        @TempDir tempDir: java.nio.file.Path,
    ) {
        // Process builders cannot acquire filesystem state; packaged compile fixtures enforce
        // that boundary. Worker mutation must preserve previously frozen definitions.
        val rPath = tempDir.resolve("read").toString()
        val base = WorkerPolicyBuilder.denyList().denyExecutableMappings()
        val untouched = base.build()

        base.allowFsRead(rPath)
        assertTrue(base.build().allowedFsReadPaths.isNotEmpty(), "Ignored worker mutator result must retain the grant")
        assertFalse(untouched.definition.allowedFsReadPaths.isNotEmpty(), "Already built policy must not gain FS paths")
        assertTrue(untouched.definition.allowedFsWritePaths.isEmpty())
    }

    @Test
    fun `fixed worker builder carries fs state and stays thread-local typed`(
        @TempDir tempDir: java.nio.file.Path,
    ) {
        val rPath = tempDir.resolve("r").toString()
        val wPath = tempDir.resolve("w").toString()

        val promoted: Policy<PolicyScope.ThreadLocalOnly, Uncompiled> =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ALLOW)
                .allowFsRead(rPath)
                .allowFsWrite(wPath)
                .build()

        assertTrue(promoted.definition.allowedFsReadPaths.any { it.value == SandboxedPath.of(rPath, true).value })
        assertTrue(promoted.definition.allowedFsWritePaths.any { it.value == SandboxedPath.of(wPath, true).value })
    }

    @Test
    fun `combine and intersection prefer ACT_NOTIFY over ACT_TRACE across explicit and default actions`() {
        val notifyExplicit =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_NOTIFY, Syscall.GETPPID)
                .build()
        val traceExplicit =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_TRACE(7), Syscall.GETPPID)
                .build()

        for (combined in listOf(
            Policy.combine(notifyExplicit, traceExplicit).definition,
            Policy.combine(traceExplicit, notifyExplicit).definition,
            Policy.restrictFurtherWith(notifyExplicit, traceExplicit).definition,
            Policy.restrictFurtherWith(traceExplicit, notifyExplicit).definition,
            PolicyDefinition.combine(notifyExplicit.definition, traceExplicit.definition),
            PolicyDefinition.combine(traceExplicit.definition, notifyExplicit.definition),
            PolicyDefinition.intersection(notifyExplicit.definition, traceExplicit.definition),
            PolicyDefinition.intersection(traceExplicit.definition, notifyExplicit.definition),
        )) {
            assertEquals(SeccompAction.ACT_NOTIFY, combined.syscallActions[Syscall.GETPPID])
            for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
                assertEquals(
                    SeccompAction.ACT_NOTIFY,
                    combined.syscallActionNumbers(arch)[Syscall.GETPPID.numberFor(arch)],
                    "Expected ACT_NOTIFY on ${arch.name}",
                )
            }
        }

        val notifyDefault =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_NOTIFY)
                .build()
        val traceDefault =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_TRACE(7))
                .build()

        assertEquals(SeccompAction.ACT_NOTIFY, Policy.combine(notifyDefault, traceDefault).defaultAction)
        assertEquals(SeccompAction.ACT_NOTIFY, Policy.combine(traceDefault, notifyDefault).defaultAction)

        // Explicit-versus-default intersections preserve ACT_NOTIFY over ACT_TRACE in both orders.
        for (combined in listOf(
            Policy.combine(traceDefault, notifyExplicit).definition,
            Policy.combine(notifyExplicit, traceDefault).definition,
            Policy.combine(notifyDefault, traceExplicit).definition,
            Policy.combine(traceExplicit, notifyDefault).definition,
        )) {
            assertEquals(SeccompAction.ACT_NOTIFY, combined.syscallActions[Syscall.GETPPID])
        }
        assertEquals(SeccompAction.ACT_TRACE(7), Policy.combine(traceDefault, notifyExplicit).defaultAction)
        assertEquals(SeccompAction.ACT_NOTIFY, Policy.combine(notifyDefault, traceExplicit).defaultAction)

        // Adjacent action controls remain unchanged.
        val errnoExplicit =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_ERRNO(io.mazewall.ffi.NativeConstants.EACCES), Syscall.GETPPID)
                .build()
        val logExplicit =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .addAction(SeccompAction.ACT_LOG, Syscall.GETPPID)
                .build()
        assertEquals(
            SeccompAction.ACT_ERRNO(io.mazewall.ffi.NativeConstants.EACCES),
            Policy.combine(errnoExplicit, notifyExplicit).syscallActions[Syscall.GETPPID],
        )
        assertEquals(
            SeccompAction.ACT_ERRNO(io.mazewall.ffi.NativeConstants.EACCES),
            Policy.combine(notifyExplicit, errnoExplicit).syscallActions[Syscall.GETPPID],
        )
        assertEquals(SeccompAction.ACT_TRACE(7), Policy.combine(traceExplicit, logExplicit).syscallActions[Syscall.GETPPID])
        assertEquals(SeccompAction.ACT_TRACE(7), Policy.combine(logExplicit, traceExplicit).syscallActions[Syscall.GETPPID])
    }

    @Test
    fun `TcpPortPolicy validates bounds and intersects monotonically without failing open`() {
        assertFailsWith<IllegalArgumentException> { TcpPortPolicy.allow(-1) }
        assertFailsWith<IllegalArgumentException> { TcpPortPolicy.allow(65_536) }

        val zeroAndMax = TcpPortPolicy.allow(0, 65_535)
        assertEquals(TcpPortPolicy.AllowPorts(setOf(0, 65_535)), zeroAndMax)
        assertEquals(zeroAndMax.hashCode(), TcpPortPolicy.AllowPorts(setOf(65_535, 0)).hashCode())
        assertTrue(zeroAndMax.toString().contains("65535"))

        val web = WorkerPolicyBuilder.denyList().allowTcpConnectPorts(443, 80).build()
        val api = WorkerPolicyBuilder.denyList().allowTcpConnectPorts(443, 8443).build()
        val alt = WorkerPolicyBuilder.denyList().allowTcpConnectPorts(8080).build()
        val unrestrained = WorkerPolicyBuilder.denyList().build()

        val met = Policy.combine(web, api)
        assertEquals(TcpPortPolicy.allow(443), met.tcpConnectPolicy)
        assertEquals(TcpPortPolicy.allow(80, 443), Policy.combine(web, unrestrained).tcpConnectPolicy)
        assertEquals(TcpPortPolicy.DENY_ALL, Policy.combine(web, alt).tcpConnectPolicy)

        val chained = WorkerPolicyBuilder
            .denyList()
            .allowTcpConnectPorts(80)
            .allowTcpConnectPorts(443)
            .build()
        assertEquals(TcpPortPolicy.allow(80, 443), chained.tcpConnectPolicy)

        val bound = WorkerPolicyBuilder.denyList().allowTcpBindPorts(0, 8080).build()
        assertEquals(TcpPortPolicy.allow(0, 8080), bound.tcpBindPolicy)
    }

    @Test
    fun `TCP-only and execute path policies decouple FS Landlock from Net Landlock and preserve scope bounds`() {
        val tcpOnly =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .base(
                    ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .block(Syscall.OPENAT)
                    .build(),
                ).allowTcpConnectPorts(443)
                .build()
        assertFalse(tcpOnly.definition.enforceFilesystemLandlock)
        assertTrue(tcpOnly.definition.enforceLandlock)
        assertFalse(tcpOnly.isSyscallAllowed(Syscall.OPENAT))

        val fsOnly = WorkerPolicyBuilder.denyList().allowFsRead("/etc").build()
        val combined = Policy.combine(fsOnly, tcpOnly)
        assertTrue(combined.definition.enforceFilesystemLandlock)
        assertEquals(setOf("/etc"), combined.allowedFsReadPaths.map { it.value }.toSet())
        assertEquals(TcpPortPolicy.allow(443), combined.tcpConnectPolicy)

        val execPolicy = WorkerPolicyBuilder.denyList().allowFsExecute("/usr/bin/env").build()
        assertTrue(execPolicy.definition.enforceFilesystemLandlock)
        assertEquals(setOf("/usr/bin/env"), execPolicy.allowedFsExecutePaths.map { it.value }.toSet())

        val fsResources = FileSystemPolicy.AllowResources(setOf(SandboxedPath.of("/r", true)), setOf(SandboxedPath.of("/w", true)), setOf(SandboxedPath.of("/x", true)))
        val withResources = WorkerPolicyBuilder.denyList().filesystem(fsResources).build()
        assertEquals(setOf("/x"), withResources.allowedFsExecutePaths.map { it.value }.toSet())

        val forgedExec =
            PolicyDefinition<PolicyScope.ProcessWideSafe>().copyExtended(
                allowedFsExecutePaths = setOf(SandboxedPath.of("/bin/sh", true)),
                enforceFilesystemLandlock = true,
            )
        val forgedTcp = PolicyDefinition<PolicyScope.ProcessWideSafe>().copyExtended(tcpConnectPolicy = TcpPortPolicy.allow(443))
        val forgedBind = PolicyDefinition<PolicyScope.ProcessWideSafe>().copyExtended(tcpBindPolicy = TcpPortPolicy.DENY_ALL)
        for (forged in listOf(forgedExec, forgedTcp, forgedBind)) {
            assertFailsWith<IllegalArgumentException> {
                ProcessPolicyBuilder.denyList().base(forged)
            }
        }
    }

    @Test
    fun `PolicyDefinition equality hashing destructuring copy and process claims work cleanly`() {
        val phrase = "denied"
        val regex = Regex("foo")
        val base =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead("/r")
                .allowFsWrite("/w")
                .allowFsExecute("/x")
                .allowTcpConnectPorts(443)
                .allowTcpBindPorts(8080)
                .customViolationPhrase(phrase)
                .customViolationRegex(regex)
                .build()
        val def = base.definition
        val (d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11) = def
        assertEquals(def.defaultAction, d1)
        assertEquals(def.syscallActions, d2)
        assertEquals(def.allowMmapExec, d3)
        assertEquals(def.allowNonThreadClone, d4)
        assertEquals(def.allowUnsafePrctl, d5)
        assertEquals(def.lockIntelCet, d6)
        assertEquals(def.allowedFsReadPaths, d7)
        assertEquals(def.allowedFsWritePaths, d8)
        assertEquals(def.enforceFilesystemLandlock, d9)
        assertEquals(def.customViolationPhrases, d10)
        assertEquals(def.customViolationRegexes, d11)

        val copiedExtended = def.copyExtended()
        assertEquals(def, copiedExtended)
        assertEquals(def.hashCode(), copiedExtended.hashCode())
        assertTrue(def.toString().contains("tcpConnectPolicy"))
        assertFalse(def.equals("not-a-policy"))

        val variants =
            listOf(
                def.copy(defaultAction = SeccompAction.ACT_ERRNO()),
                def.copy(syscallActions = mapOf(Syscall.SOCKET to SeccompAction.ACT_ERRNO())),
                def.copy(allowMmapExec = !def.allowMmapExec),
                def.copy(allowNonThreadClone = !def.allowNonThreadClone),
                def.copy(allowUnsafePrctl = !def.allowUnsafePrctl),
                def.copy(lockIntelCet = !def.lockIntelCet),
                def.copy(allowedFsReadPaths = emptySet()),
                def.copy(allowedFsWritePaths = emptySet()),
                def.copy(enforceLandlock = false),
                def.copy(customViolationPhrases = emptyList()),
                def.copy(customViolationRegexes = emptyList()),
                def.copyExtended(allowedFsExecutePaths = emptySet()),
                def.copyExtended(tcpConnectPolicy = TcpPortPolicy.Unrestricted),
                def.copyExtended(tcpBindPolicy = TcpPortPolicy.Unrestricted),
            )
        variants.forEach { variant -> assertTrue(def != variant) }

        val processDef = ProcessPolicyBuilder.denyList().build().definition
        assertTrue(processDef.copy().isProcessClaimed())
        assertEquals(setOf("/x"), base.allowedFsExecutePaths.map { it.value }.toSet())
        assertEquals(TcpPortPolicy.allow(8080), base.tcpBindPolicy)
    }

    private companion object {
        @JvmStatic
        fun ioUringCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(
                    "open-blocked-no-landlock",
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .block(Syscall.OPEN)
                        .allow(Syscall.IO_URING_SETUP)
                        .build(),
                    false,
                    false,
                ),
                Arguments.of(
                    "openat-blocked-no-landlock",
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .block(Syscall.OPENAT)
                        .allow(Syscall.IO_URING_SETUP)
                        .build(),
                    false,
                    false,
                ),
                Arguments.of(
                    "open-and-openat-allowed",
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .allow(Syscall.OPEN)
                        .allow(Syscall.OPENAT)
                        .allow(Syscall.IO_URING_SETUP)
                        .build(),
                    false,
                    true,
                ),
                Arguments.of(
                    "open-blocked-with-landlock",
                    WorkerPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .block(Syscall.OPEN)
                        .allow(Syscall.IO_URING_SETUP)
                        .allowFsRead("/some/path")
                        .build(),
                    true,
                    false,
                ),
            )

        @JvmStatic
        fun supervisedDefaultActionCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(SeccompAction.ACT_ALLOW, false),
                Arguments.of(SeccompAction.ACT_ERRNO(), false),
                Arguments.of(SeccompAction.ACT_TRACE(1), false),
                Arguments.of(SeccompAction.ACT_KILL_THREAD, false),
                Arguments.of(SeccompAction.ACT_KILL_PROCESS, false),
                Arguments.of(SeccompAction.ACT_NOTIFY, true),
            )

        @JvmStatic
        fun actionLatticePairs(): Stream<Arguments> {
            val ordered =
                listOf(
                    SeccompAction.ACT_ALLOW,
                    SeccompAction.ACT_TRACE(1),
                    SeccompAction.ACT_NOTIFY,
                    SeccompAction.ACT_ERRNO(io.mazewall.ffi.NativeConstants.EPERM),
                    SeccompAction.ACT_KILL_THREAD,
                    SeccompAction.ACT_KILL_PROCESS,
                )
            return Stream.of(
                *ordered
                    .flatMapIndexed { i, weaker ->
                        ordered.drop(i).map { stronger -> Arguments.of(weaker, stronger, stronger) }
                    }.toTypedArray(),
            )
        }
    }
}
