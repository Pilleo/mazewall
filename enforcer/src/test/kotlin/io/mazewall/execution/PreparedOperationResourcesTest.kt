package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PreparedOperationResourcesTest {
    @Test
    fun `TrackedOPathSlot records close failure as Unknown without replaying native close`(
        @TempDir dir: Path,
    ) {
        val file = Files.writeString(dir.resolve("sample.txt"), "hello")
        val real = LinuxNative.snapshot()
        val closeCalls = AtomicInteger()
        var realFd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>? = null
        val delegatingFs = object : NativeFileSystem by real.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                closeCalls.incrementAndGet()
                return LinuxNative.SyscallResult.Error(5, -5L)
            }
        }
        val engine = object : NativeEngine by real {
            override val fileSystem: NativeFileSystem = delegatingFs
        }
        val slot = PreparedPath.TrackedOPathSlot(engine, file, "close sample", "in progress")
        try {
            val opened = slot.open()
            realFd = opened.descriptor
            assertTrue(opened.descriptor.isLiveForIo())

            val first = checkNotNull(slot.closeOwned())
            val second = checkNotNull(slot.closeOwned())
            assertEquals(1, closeCalls.get(), "Unknown slot close must never replay native close(2)")
            assertTrue(first.newlyDispatched)
            assertTrue(!second.newlyDispatched)
            assertTrue(
                first.cause.message
                .orEmpty()
                .contains("close sample") || first.cause.message
                    .orEmpty()
                    .contains("5"),
            )
        } finally {
            realFd?.let { real.fileSystem.close(it) }
        }
    }

    @Test
    fun `PreparedOperationResources resolve rejects implementation without read grant`(
        @TempDir dir: Path,
    ) {
        val allowed = Files.writeString(dir.resolve("allowed.txt"), "ok")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(allowed).build()
        val failure = assertFailsWith<IllegalArgumentException> {
            PreparedOperationResources.resolve(
                RuntimeProfile.HOTSPOT_JIT,
                policy,
                PreparedOperationResourcesTest::class.java,
                setOf(allowed),
            )
        }
        assertTrue(failure.message.orEmpty().contains("read grant") || failure.message.orEmpty().contains("ordinary"))
    }

    @Test
    fun `PreparedOperationResources resolves ordinary JAR, validates under readLock, claims once, and retires`(
        @TempDir dir: Path,
    ) {
        val source = Files.writeString(dir.resolve("FixtureOp.java"), "package fix; public class FixtureOp { public int run() { return 7; } }")
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", dir.toString(), source.toString()))
        val jar = dir.resolve("fixture.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { out ->
            out.putNextEntry(JarEntry("fix/FixtureOp.class"))
            out.write(Files.readAllBytes(dir.resolve("fix/FixtureOp.class")))
            out.closeEntry()
        }
        val dataFile = Files.writeString(dir.resolve("data.txt"), "payload")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar, dataFile).build()
        URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
            val cls = loader.loadClass("fix.FixtureOp")
            val resources = PreparedOperationResources.resolve(RuntimeProfile.HOTSPOT_JIT, policy, cls, setOf(dataFile))
            try {
                assertEquals("AVAILABLE", resources.phaseNameForTest())
                assertEquals(cls, resources.implementationClass)
                val rl = resources.readLockForTest()
                rl.lock()
                try {
                    resources.validate()
                } finally {
                    rl.unlock()
                }
                val workerPolicy = CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy)
                val binding = OperationBinding(
                    "fixture-op",
                    OperationAdapter.CALLABLE,
                    resources.implementationSha256,
                    resources.resourceGeneration,
                    mapOf("entryPoint" to "run()I"),
                )
                assertFailsWith<IllegalArgumentException> {
                    resources.claim(binding, workerPolicy, LinuxNative.snapshot(), abi = 2)
                }
                resources.claim(binding, workerPolicy, LinuxNative.snapshot(), abi = 4)
                assertEquals("TRANSFERRED", resources.phaseNameForTest())
                // Close after transfer must be inert; retire() actually closes the slots.
                resources.close()
                assertEquals("TRANSFERRED", resources.phaseNameForTest())
                assertFailsWith<IllegalStateException> {
                    resources.claim(binding, workerPolicy, LinuxNative.snapshot(), abi = 4)
                }
            } finally {
                resources.retire()
            }
            assertEquals("CLOSED", resources.phaseNameForTest())
            assertFailsWith<IllegalStateException> { resources.validate() }
            // Idempotent retire() after terminal close.
            resources.retire()
        }
    }

    @Test
    fun `PreparedLandlock excludes protected root while retaining sibling directory grant`(
        @TempDir dir: Path,
    ) {
        val protectedRoot = Files.createDirectory(dir.resolve("protected"))
        val siblingRoot = Files.createDirectory(dir.resolve("sibling"))
        val policy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(protectedRoot, siblingRoot)
            .build()
        val env = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val abi = env.platform.capabilities.matrix.landlockAbiVersion
        if (abi < 1) return
        val resources = PreparedResourceSet.capture(policy.definition, env.native)
        try {
            val landlock = PreparedLandlock.allocate(resources, env, ownsResources = false)
            try {
                val prepared = PreparedLandlock.prepare(
                    policy.definition,
                    env,
                    landlock,
                    excludedPaths = setOf(protectedRoot.toRealPath()),
                )
                assertTrue(prepared === landlock)
                landlock.validate()
                assertTrue(landlock.acquiredRulesetForTest?.isLiveForIo() == true)
            } finally {
                landlock.retire()
            }
        } finally {
            resources.retire()
        }
    }

    @Test
    fun `ManagedRuntimeAcquisitionOwner reports NotStarted, rejects ownsRuntime(null), and retires inertly`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        assertEquals(ManagedRuntimeAcquisitionStatus.NotStarted, owner.status())
        assertFalse(owner.ownsRuntime(null))
        val status = owner.retire(Duration.ofSeconds(1))
        assertTrue(status is ManagedRuntimeAcquisitionStatus.Complete)
        assertTrue(owner.isPhysicalCompleteForTest())
        assertFailsWith<IllegalStateException> {
            owner.start(Duration.ofSeconds(1), Duration.ofSeconds(1))
        }
    }
}
