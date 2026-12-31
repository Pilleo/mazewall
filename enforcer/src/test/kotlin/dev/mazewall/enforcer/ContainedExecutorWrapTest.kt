package dev.mazewall.enforcer.api

import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class ContainedExecutorWrapTest {
    @Test
    fun `borrowed executor entrypoints and view types are absent from emitted API`() {
        val retired = setOf("wrap", "wrapTyped", "newSingleThreadExecutor", "newFixedThreadPool", "newCachedThreadPool")
        assertFalse(ContainedExecutors::class.java.methods.any { it.name in retired })
        for (name in listOf("ContainedExecutor", "ContainedExecutorView", "SandboxDispatcher")) {
            assertFailsWith<ClassNotFoundException> {
                Class.forName("dev.mazewall.enforcer.api.$name")
            }
        }
    }
}
