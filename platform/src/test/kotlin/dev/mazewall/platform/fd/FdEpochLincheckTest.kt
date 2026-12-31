package dev.mazewall.platform.fd

import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.jetbrains.lincheck.datastructures.ModelCheckingOptions
import org.jetbrains.lincheck.datastructures.Operation
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.assertTrue

class FdEpochLincheckTest {
    // Lincheck constructs a fresh instance per scenario; initialize the fixed generation here.
    private val initialGen: Long = FdEpoch.adoptKernelReuse(FD_A)

    @AfterEach
    fun cleanupSlots() {
        retireCurrent(FD_A)
        retireCurrent(FD_B)
    }

    @Operation
    fun isLiveInitial(): Boolean = FdEpoch.isLive(FD_A, initialGen)

    @Operation
    fun isOwnedInitial(): Boolean = FdEpoch.isOwnedThroughEpoch(FD_A, initialGen)

    @Operation
    fun retireInitial(): Boolean = FdEpoch.retire(FD_A, initialGen)

    @Operation
    fun adoptReuse() {
        FdEpoch.adoptKernelReuse(FD_A)
    }

    @Operation
    fun isRetired(): Boolean = FdEpoch.isRetired(FD_A)

    @Test
    fun `FdEpoch adopt retire and liveness checks remain race-free under model checking`() {
        ModelCheckingOptions()
            .threads(2)
            .actorsPerThread(2)
            .actorsBefore(0)
            .actorsAfter(1)
            .iterations(25)
            .invocationsPerIteration(50)
            .check(this::class)
    }

    @Test
    fun `withLivePair in opposite orders racing retire never deadlocks and observes live descriptors`() {
        val pool = Executors.newFixedThreadPool(3)
        try {
            repeat(200) { iteration ->
                val fdA = TestFileDescriptors.replace<FileDescriptorRole.Generic>(FD_A)
                val fdB = TestFileDescriptors.replace<FileDescriptorRole.Generic>(FD_B)
                val start = CountDownLatch(1)
                val done = CountDownLatch(3)

                pool.execute {
                    start.await()
                    try {
                        FdEpoch.withLivePair(fdA, fdB) {
                            check(fdA.isLiveForIo() && fdB.isLiveForIo()) { "withLivePair observed non-live fd (A,B)" }
                            true
                        }
                    } finally {
                        done.countDown()
                    }
                }
                pool.execute {
                    start.await()
                    try {
                        FdEpoch.withLivePair(fdB, fdA) {
                            check(fdA.isLiveForIo() && fdB.isLiveForIo()) { "withLivePair observed non-live fd (B,A)" }
                            true
                        }
                    } finally {
                        done.countDown()
                    }
                }
                pool.execute {
                    start.await()
                    try {
                        if (iteration % 2 == 0) {
                            FdEpoch.retire(FD_A, fdA.generation)
                        } else {
                            FdEpoch.retire(FD_B, fdB.generation)
                        }
                    } finally {
                        done.countDown()
                    }
                }

                start.countDown()
                assertTrue(done.await(5, TimeUnit.SECONDS), "FdEpoch.withLivePair deadlocked on iteration $iteration")
                retireCurrent(FD_A)
                retireCurrent(FD_B)
            }
        } finally {
            pool.shutdownNow()
        }
    }

    private fun retireCurrent(fd: Int) {
        val gen = FdEpoch.borrowLiveGeneration(fd)
        if (gen != 0L) {
            FdEpoch.retire(fd, gen)
        }
    }

    private companion object {
        const val FD_A = 71001
        const val FD_B = 71002
    }
}
