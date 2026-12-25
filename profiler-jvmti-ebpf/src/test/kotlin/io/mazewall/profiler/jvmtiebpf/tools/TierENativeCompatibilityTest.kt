package io.mazewall.profiler.jvmtiebpf.tools

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class TierENativeCompatibilityTest {
    @Test
    fun `native cache overloads retain existing developer tooling JVM entrypoints`() {
        for ((type, name, parameters) in listOf(
            Triple(TierERootfulGateRunner::class.java, "run", 6),
        )) {
            assertTrue(
                type.methods.any { it.name == name && it.parameterCount == parameters },
                "Cache integration must not remove $name/$parameters from ${type.simpleName}",
            )
        }
    }
}
