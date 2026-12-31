package dev.mazewall

import dev.mazewall.core.LifecycleRetirementFaultHarness
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicBoolean

class LifecycleRetirementFaultHarnessTest {
    @Test
    fun `accepts compliant non-short-circuiting Error-precedence idempotent owner`() {
        val report =
            LifecycleRetirementFaultHarness.verify(listOf("a", "b", "c")) { steps ->
                val retired = AtomicBoolean(false)
                AutoCloseable {
                    if (!retired.compareAndSet(false, true)) return@AutoCloseable
                    var primary: Throwable? = null
                    for (step in steps) {
                        try {
                            step.close()
                        } catch (t: Throwable) {
                            primary =
                                when {
                                    primary == null -> t
                                    primary is Error -> primary.also { it.addSuppressed(t) }
                                    t is Error -> t.also { it.addSuppressed(primary) }
                                    else -> primary.also { it.addSuppressed(t) }
                                }
                        }
                    }
                    if (primary != null) throw primary
                }
            }
        assertEquals(3, report.exercisedSingleFaultRuns)
        assertEquals(3, report.exercisedErrorPrecedenceRuns)
    }

    @Test
    fun `rejects short-circuiting owner`() {
        assertThrows(AssertionError::class.java) {
            LifecycleRetirementFaultHarness.verify(listOf("a", "b")) { steps ->
                AutoCloseable {
                    for (step in steps) {
                        step.close()
                    }
                }
            }
        }
    }

    @Test
    fun `rejects owner that demotes fatal Error beneath Exception`() {
        assertThrows(AssertionError::class.java) {
            LifecycleRetirementFaultHarness.verify(listOf("a", "b")) { steps ->
                AutoCloseable {
                    var primary: Throwable? = null
                    for (step in steps) {
                        try {
                            step.close()
                        } catch (t: Throwable) {
                            if (primary == null) primary = t else primary.addSuppressed(t)
                        }
                    }
                    if (primary != null) throw primary
                }
            }
        }
    }
}
