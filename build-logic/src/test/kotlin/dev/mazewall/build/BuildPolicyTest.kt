package dev.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class BuildPolicyTest {
    @Test
    fun `ci environment scales bounded worker, fork, and adaptive heap budgets`() {
        assertEquals(2, BuildPolicy.adaptiveUnitTestForks(isCi = true, cpus = 12, totalMemGiB = 62))
        assertEquals(2, BuildPolicy.adaptiveUnitTestForks(isCi = true, cpus = 8, totalMemGiB = 16))
        assertEquals(1, BuildPolicy.adaptiveUnitTestForks(isCi = true, cpus = 7, totalMemGiB = 16))
        assertEquals(1, BuildPolicy.adaptiveUnitTestForks(isCi = true, cpus = 8, totalMemGiB = 15))
        assertEquals(1, BuildPolicy.adaptiveUnitTestForks(isCi = true, cpus = 4, totalMemGiB = 12))
        assertEquals("256m", BuildPolicy.adaptiveTestHeap(isCi = true, totalMemGiB = 8))
        assertEquals("768m", BuildPolicy.adaptiveTestHeap(isCi = true, totalMemGiB = 16))
        assertEquals("768m", BuildPolicy.adaptiveTestHeap(isCi = true, totalMemGiB = 62))
        assertEquals(1, BuildPolicy.adaptiveProbeParallelism(isCi = true, cpus = 2))
        assertEquals(1, BuildPolicy.adaptiveProbeParallelism(isCi = true, cpus = 4))
        assertEquals(2, BuildPolicy.adaptiveProbeParallelism(isCi = true, cpus = 8))
    }

    @Test
    fun `small non-ci machine stays bounded`() {
        assertEquals(1, BuildPolicy.adaptiveUnitTestForks(isCi = false, cpus = 4, totalMemGiB = 8))
        assertEquals("256m", BuildPolicy.adaptiveTestHeap(isCi = false, totalMemGiB = 16))
    }

    @Test
    fun `high-spec workstation scales unit forks, heaps, and probe parallelism`() {
        assertEquals(3, BuildPolicy.adaptiveUnitTestForks(isCi = false, cpus = 12, totalMemGiB = 62))
        assertEquals(4, BuildPolicy.adaptiveUnitTestForks(isCi = false, cpus = 20, totalMemGiB = 64))
        assertEquals(2, BuildPolicy.adaptiveFreshJvmForks(isCi = true, cpus = 12, totalMemGiB = 62))
        assertEquals(2, BuildPolicy.adaptiveFreshJvmForks(isCi = true, cpus = 4, totalMemGiB = 12))
        assertEquals(1, BuildPolicy.adaptiveFreshJvmForks(isCi = true, cpus = 3, totalMemGiB = 12))
        assertEquals(1, BuildPolicy.adaptiveFreshJvmForks(isCi = true, cpus = 4, totalMemGiB = 11))
        assertEquals(1, BuildPolicy.adaptiveFreshJvmForks(isCi = false, cpus = 4, totalMemGiB = 8))
        assertEquals(2, BuildPolicy.adaptiveFreshJvmForks(isCi = false, cpus = 12, totalMemGiB = 62))
        assertEquals(2, BuildPolicy.adaptiveFreshJvmForks(isCi = false, cpus = 20, totalMemGiB = 64))
        assertEquals("512m", BuildPolicy.adaptiveTestHeap(isCi = false, totalMemGiB = 24))
        assertEquals("768m", BuildPolicy.adaptiveTestHeap(isCi = false, totalMemGiB = 62))
        assertEquals(4, BuildPolicy.adaptiveProbeParallelism(isCi = false, cpus = 12))
    }

    @Test
    fun `enforcer unit forks, kernel concurrency slots, and fresh jvm overrides stay bounded`() {
        assertEquals(2, BuildPolicy.adaptiveEnforcerUnitTestForks(isCi = true, cpus = 4, totalMemGiB = 12))
        assertEquals(1, BuildPolicy.adaptiveEnforcerUnitTestForks(isCi = true, cpus = 3, totalMemGiB = 12))
        assertEquals(1, BuildPolicy.adaptiveEnforcerUnitTestForks(isCi = true, cpus = 4, totalMemGiB = 11))
        assertEquals(3, BuildPolicy.adaptiveEnforcerUnitTestForks(isCi = false, cpus = 12, totalMemGiB = 62))
        assertEquals(1, BuildPolicy.adaptiveKernelTestSlots(cpus = 2))
        assertEquals(1, BuildPolicy.adaptiveKernelTestSlots(cpus = 4))
        assertEquals(1, BuildPolicy.adaptiveKernelTestSlots(cpus = 7))
        assertEquals(2, BuildPolicy.adaptiveKernelTestSlots(cpus = 8))
        assertEquals(2, BuildPolicy.adaptiveKernelTestSlots(cpus = 16))
        assertEquals(1, BuildPolicy.resolveFreshJvmForks("1", isCi = true, cpus = 4, totalMemGiB = 16))
        assertEquals(1, BuildPolicy.resolveFreshJvmForks("0", isCi = true, cpus = 4, totalMemGiB = 16))
        assertEquals(2, BuildPolicy.resolveFreshJvmForks(null, isCi = true, cpus = 4, totalMemGiB = 16))
        assertEquals(2, BuildPolicy.resolveFreshJvmForks("  ", isCi = true, cpus = 4, totalMemGiB = 16))
        assertEquals(1, BuildPolicy.resolveFreshJvmForks("invalid", isCi = true, cpus = 3, totalMemGiB = 16))
    }
}
