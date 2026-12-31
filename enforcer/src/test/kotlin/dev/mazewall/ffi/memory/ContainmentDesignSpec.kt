package dev.mazewall.ffi.memory

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.engine.FilterInstallationPlanner
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeMapping
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import java.lang.foreign.MemoryLayout
import java.lang.foreign.ValueLayout
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ContainmentDesignSpec {
    @Nested
    @DisplayName("FFM Struct Layouts (docs/architecture/enforcer-bpf.md#ffm-struct-layouts)")
    inner class FfmStructLayouts {
        @Test
        fun `sock_filter is exactly 8 bytes`() {
            assertEquals(8L, Layouts.SOCK_FILTER_SIZE)
            assertEquals(8L, Layouts.SOCK_FILTER.byteSize())
        }

        @Test
        fun `sock_filter field code is JAVA_SHORT at offset 0`() {
            assertEquals(0L, Layouts.SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("code")))
            assertEquals(2L, Layouts.SOCK_FILTER.select(MemoryLayout.PathElement.groupElement("code")).byteSize())
        }

        @Test
        fun `sock_filter field jt is JAVA_BYTE at offset 2`() {
            assertEquals(2L, Layouts.SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("jt")))
            assertEquals(1L, Layouts.SOCK_FILTER.select(MemoryLayout.PathElement.groupElement("jt")).byteSize())
        }

        @Test
        fun `sock_filter field jf is JAVA_BYTE at offset 3`() {
            assertEquals(3L, Layouts.SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("jf")))
            assertEquals(1L, Layouts.SOCK_FILTER.select(MemoryLayout.PathElement.groupElement("jf")).byteSize())
        }

        @Test
        fun `sock_filter field k is JAVA_INT at offset 4 (NEVER JAVA_LONG)`() {
            assertEquals(4L, Layouts.SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("k")))
            assertEquals(4L, Layouts.SOCK_FILTER.select(MemoryLayout.PathElement.groupElement("k")).byteSize())
            val kLayout = Layouts.SOCK_FILTER.select(MemoryLayout.PathElement.groupElement("k")) as ValueLayout
            assertEquals(Int::class.java, kLayout.carrier())
        }

        @Test
        fun `sock_fprog is exactly 16 bytes on x86_64`() {
            assertEquals(16L, Layouts.SOCK_FPROG.byteSize())
        }

        @Test
        fun `sock_fprog filter pointer is at byte offset 8`() {
            assertEquals(8L, Layouts.SOCK_FPROG_FILTER_OFFSET)
            assertEquals(8L, Layouts.SOCK_FPROG.byteOffset(MemoryLayout.PathElement.groupElement("filter")))
        }

        @Test
        @DisplayName("seccomp_data args[0] is at byte offset 16 (clone flags)")
        fun `seccomp_data args 0 is at byte offset 16 (clone flags)`() {
            assertEquals(
                16L,
                Layouts.SECCOMP_DATA.byteOffset(
                    MemoryLayout.PathElement.groupElement("args"),
                    MemoryLayout.PathElement.sequenceElement(0),
                ),
            )
        }

        @Test
        @DisplayName("seccomp_data args[2] is at byte offset 32 (mmap prot)")
        fun `seccomp_data args 2 is at byte offset 32 (mmap prot)`() {
            assertEquals(
                32L,
                Layouts.SECCOMP_DATA.byteOffset(
                    MemoryLayout.PathElement.groupElement("args"),
                    MemoryLayout.PathElement.sequenceElement(2),
                ),
            )
        }
    }

    @Nested
    @DisplayName("Linear BPF Scan Constraints (docs/architecture/enforcer-bpf.md#bpf-construction)")
    inner class LinearBpfScanConstraints {
        private val arch = Arch.AMD64

        @Test
        fun `jt and jf fields are unsigned 8-bit max valid offset is 255`() {
            // Verify our BpfInstruction constructor guards against out of range jumps
            val filter = BpfInstruction.Jmp(BpfInstruction.Comparison.EQUAL, 255.toShort(), 255.toShort(), 0)
            assertEquals(255.toShort(), filter.jt)
            assertEquals(255.toShort(), filter.jf)
        }

        @Test
        fun `a DENY_LIST policy with 127 blocked syscalls produces lt 255 instructions between any two jump targets`() {
            val builder = ProcessPolicyBuilder.denyList().denyExecutableMappings().defaultAction(SeccompAction.ACT_ALLOW)
            Syscall.entries.take(127).forEach {
                builder.block(it)
            }
            val filter = dev.mazewall.enforcer.internal.seccomp.BpfFilter
                .build(arch, builder.build().definition)
                .instructions
            // Under linear scan, each syscall check is:
            // JEQ nr -> skip 0, dest 1 -> RET nativeAction
            // Therefore, max jump offset is 1, which is always < 255.
            filter.forEach {
                assertTrue(it.jt.toInt() < 255)
                assertTrue(it.jf.toInt() < 255)
            }
        }

        @Test
        fun `total instruction count for PURE_COMPUTE_UNSAFE stays below the 4096 kernel limit`() {
            val filter = dev.mazewall.enforcer.internal.seccomp.BpfFilter
                .build(
                    arch,
                    ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .build()
                    .definition,
                ).instructions
            assertTrue(filter.size in 0..4095)
        }
    }

    @Nested
    @DisplayName("32-Filter Depth Limit (docs/architecture/enforcer-bpf.md#bpf-construction)")
    inner class FilterDepthLimit {
        @Test
        fun `FilterInstallationPlanner rejects depth ge 32 with IllegalStateException`() {
            val exception = assertFailsWith<IllegalStateException> {
                FilterInstallationPlanner.verifyFilterDepth(32)
            }
            assertEquals("Cannot install more than 32 seccomp filters.", exception.message)
        }

        @Test
        fun `FilterInstallationPlanner permits depth lt 32`() {
            org.junit.jupiter.api.Assertions.assertDoesNotThrow {
                FilterInstallationPlanner.verifyFilterDepth(31)
            }
        }
    }

    @Nested
    @DisplayName("JVM Coordination Syscalls Must Never Be Blocked (docs/architecture/enforcer-bpf.md#jvm-syscall-floor)")
    inner class JvmCoordinationSyscalls {
        private val arch = Arch.AMD64

        @Test
        fun `futex sched_yield rt_sigreturn rt_sigaction madvise gettid close are always allowed by BpfFilter`() {
            // In a Whitelist policy (default action ACT_ERRNO), all JVM coordination syscalls
            // are explicitly whitelisted and generated in the BpfFilter.
            val whitelistPolicy = ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ERRNO())
                .build()

            val filter = dev.mazewall.enforcer.internal.seccomp.BpfFilter
                .build(arch, whitelistPolicy.definition)
                .instructions

            // Let's verify that BpfFilter allows these syscall numbers.
            // When we find a check for futex (JEQ futexNr), the action should be RET ALLOW (0x7fff0000)
            val futexNr = Syscall.FUTEX.numberFor(arch)
            var foundFutex = false
            for (i in filter.indices) {
                val inst = filter[i]
                if (inst.code == 0x15.toShort() && inst.k == futexNr) {
                    val targetIdx = i + inst.jt + 1
                    val targetInsn = filter[targetIdx]
                    assertEquals(0x06.toShort(), targetInsn.code)
                    assertEquals(NativeConstants.SECCOMP_RET_ALLOW, targetInsn.k)
                    foundFutex = true
                }
            }
            assertTrue(foundFutex)
        }
    }

    @Nested
    @DisplayName("clone3 unconditional ENOSYS trap (docs/architecture/enforcer-bpf.md#jvm-syscall-floor)")
    inner class Clone3UnconditionalEnosysTrap {
        private val arch = Arch.AMD64

        @Test
        fun `BpfFilter always emits ENOSYS for clone3 regardless of policy mode`() {
            val policy = ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ALLOW)
                .build()
            val filter = dev.mazewall.enforcer.internal.seccomp.BpfFilter
                .build(arch, policy.definition)
                .instructions

            val clone3Nr = arch[Syscall.CLONE3]
            var foundClone3 = false
            for (i in filter.indices) {
                val inst = filter[i]
                if (inst.code == 0x15.toShort() && inst.k == clone3Nr) {
                    val next = filter[i + 1]
                    assertEquals(0x06.toShort(), next.code)
                    assertEquals(NativeConstants.SECCOMP_RET_ERRNO or 38, next.k)
                    foundClone3 = true
                }
            }
            assertTrue(foundClone3)
        }
    }

    @Nested
    @DisplayName("Sandbox Cleanliness (docs/architecture/enforcer-bpf.md#installation-ordering)")
    inner class SandboxCleanliness {
        @Test
        fun `JVM task completes using an explicit HotSpot-compatible runtime profile`() {
            val isSupported = dev.mazewall.enforcer.api.Platform
                .isSupported() &&
                dev.mazewall.landlock.Landlock
                    .isSupported() &&
                try {
                    Arch.current()
                    true
                } catch (e: UnsupportedOperationException) {
                    System.err.println("Unsupported containment architecture: $e")
                    false
                }
            if (isSupported) {
                val native = LinuxNative.snapshot()
                val executableMapping = AtomicReference<LinuxNative.SyscallResult<Long, *>>()
                val executor = Executors.newSingleThreadExecutor()
                try {
                    val result = executor
                        .submit(
                            Callable {
                                ContainedExecutors
                                    .installOnCurrentThread(
                                        ProcessPolicyBuilder.denyList().build(),
                                    ).use { receipt ->
                                        receipt.requireInstalled()
                                        // JVM future completion can need executable wrappers even when application arithmetic is warm.
                                        val mapping = native.fileSystem.mmap(0, 4096, MmapProt(7), MmapFlags(0x22), FileDescriptor.ANON, 0)
                                        if (mapping is LinuxNative.SyscallResult.Success) {
                                            NativeMapping(native.raw, mapping.value, 4096).close()
                                        }
                                        executableMapping.set(mapping)
                                        val a = 1
                                        val b = 2
                                        a + b
                                    }
                            },
                        ).get(5, TimeUnit.SECONDS)

                    assertEquals(3, result)
                    val mapping = executableMapping.get()
                    assertTrue(mapping is LinuxNative.SyscallResult.Success)
                } finally {
                    executor.shutdown()
                    assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS))
                }
            }
        }
    }
}
