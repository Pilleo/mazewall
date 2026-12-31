package dev.mazewall.build

import org.gradle.api.GradleException
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class FocusedTestTasksTest {
    @Test
    fun `detects focused tasks, checks allRequestedFocused, and rejects aggregate combinations`() {
        assertFalse(FocusedTestTasks.requested(emptyList()))
        assertFalse(FocusedTestTasks.requested(listOf("test", ":enforcer:integrationTest")))
        assertTrue(FocusedTestTasks.requested(listOf("integrationTestFocused")))
        assertTrue(FocusedTestTasks.requested(listOf(":enforcer:freshJvmTestFocused", ":profiler:integrationTest")))

        assertFalse(FocusedTestTasks.allRequestedFocused(emptyList()))
        assertFalse(FocusedTestTasks.allRequestedFocused(listOf("test", "integrationTestFocused")))
        assertTrue(FocusedTestTasks.allRequestedFocused(listOf("integrationTestFocused", ":profiler:freshJvmTestFocused")))

        for (aggregate in listOf("build", "check", "unitCheck", "kernelCheck", "mergeCheck", ":kernelCheck")) {
            assertThrows(GradleException::class.java) {
                FocusedTestTasks.requested(listOf(":enforcer:integrationTestFocused", aggregate))
            }
        }
    }
}
