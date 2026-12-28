@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class MazewallProcessFreshJvmTest : BaseIntegrationTest() {
    @Test
    fun `T-09 concurrent installOnProcess TSYNC coordinates via ReentrantReadWriteLock and post-NO_EXEC fails fast`() {
        IsolatedProcessTester.runIsolatedTest(RaceMain::class.java.name)
    }

    object RaceMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val workerCount = 4
            val executor = Executors.newFixedThreadPool(workerCount)
            val ready = CountDownLatch(workerCount)
            val start = CountDownLatch(1)
            val succeededBeforeNoExec = AtomicInteger(0)
            val refusedAfterNoExec = AtomicInteger(0)

            try {
                val futures =
                    (0 until workerCount).map {
                        executor.submit {
                            ready.countDown()
                            start.await(10, TimeUnit.SECONDS)
                            try {
                                val p = MazewallProcess.builder(Path.of("/bin/true")).start()
                                val code = p.waitFor()
                                assertEquals(0, code)
                                succeededBeforeNoExec.incrementAndGet()
                            } catch (_: ContainmentChildLaunch.Refused) {
                                refusedAfterNoExec.incrementAndGet()
                            }
                        }
                    }
                assertTrue(ready.await(10, TimeUnit.SECONDS))
                start.countDown()

                ContainedExecutors.installOnProcess(ProcessPolicyBuilder.denyList().blockProcessCreation().build())

                futures.forEach { it.get(30, TimeUnit.SECONDS) }
                assertEquals(workerCount, succeededBeforeNoExec.get() + refusedAfterNoExec.get())

                var threwPostInstall = false
                try {
                    MazewallProcess.builder(Path.of("/bin/true")).start()
                } catch (_: ContainmentChildLaunch.Refused) {
                    threwPostInstall = true
                }
                assertTrue(threwPostInstall, "Post-NO_EXEC MazewallProcess.start must fail fast with Refused")
            } finally {
                executor.shutdownNow()
                executor.awaitTermination(5, TimeUnit.SECONDS)
            }
        }
    }
}
