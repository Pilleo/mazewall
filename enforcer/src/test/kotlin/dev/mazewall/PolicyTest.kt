package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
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

    @ParameterizedTest(name = "Landlock read intersection: {0} ∩ {1} = {2} (enforce={3})")
    @MethodSource("landlockIntersectionCases")
    fun `combine intersects Landlock paths commutatively`(
        leftPaths: List<String>,
        rightPaths: List<String>,
        expectedPaths: Set<String>,
        expectedEnforceLandlock: Boolean,
    ) {
        fun buildReadPolicy(paths: List<String>) =
            if (paths.isEmpty()) {
                WorkerPolicyBuilder.denyList().denyExecutableMappings().build()
            } else {
                var builder = WorkerPolicyBuilder.denyList().denyExecutableMappings()
                for (path in paths) {
                    builder = builder.allowFsRead(SandboxedPath.of(path, true))
                }
                builder.build()
            }

        val left = buildReadPolicy(leftPaths)
        val right = buildReadPolicy(rightPaths)
        val forward = Policy.combine(left, right)
        val reverse = Policy.combine(right, left)

        assertEquals(expectedPaths, forward.allowedFsReadPaths.map { it.value }.toSet())
        assertEquals(expectedEnforceLandlock, forward.enforceLandlock)
        assertEquals(forward.allowedFsReadPaths.map { it.value }.toSet(), reverse.allowedFsReadPaths.map { it.value }.toSet())
        assertEquals(forward.enforceLandlock, reverse.enforceLandlock)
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
                .defaultAction(SeccompAction.ACT_ERRNO(dev.mazewall.ffi.NativeConstants.EACCES))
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

    private companion object {
        @JvmStatic
        fun landlockIntersectionCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(listOf("/a", "/common"), listOf("/b", "/common"), setOf("/common"), true),
                Arguments.of(listOf("/var"), listOf("/var/log"), setOf("/var/log"), true),
                Arguments.of(listOf("/h1"), listOf("/h2"), emptySet<String>(), true),
                Arguments.of(listOf("/d1"), listOf("/d1/db"), setOf("/d1/db"), true),
                Arguments.of(listOf("/a"), listOf("/b"), emptySet<String>(), true),
                Arguments.of(emptyList<String>(), emptyList<String>(), emptySet<String>(), false),
            )
    }
}
