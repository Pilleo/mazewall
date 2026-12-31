package dev.mazewall.ffi.networking

import dev.mazewall.enforcer.supervisor.ConfinedFixtureSupport
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import java.nio.file.Path

/** Wire-fault and child-control tests split from [ConfinedHelperProcessIntegrationTest] for 2-fork balance. */
class ConfinedHelperProcessWireFaultIntegrationTest {
    companion object {
        private var digestCacheFile: Path? = null

        @JvmStatic
        @BeforeAll
        fun prepareDigestCache() {
            digestCacheFile = ConfinedFixtureSupport.prepareDigestCache()
        }

        @JvmStatic
        @AfterAll
        fun cleanupDigestCache() {
            ConfinedFixtureSupport.cleanupDigestCache(digestCacheFile)
            digestCacheFile = null
        }
    }

    @ParameterizedTest
    @EnumSource(
        value = ConfinedHelperProcessFixture.Case::class,
        names = ["PartialHeader", "PartialPayload", "MissingComplete", "MissingExpected", "MissingReceived"],
    )
    internal fun `real prestarted helper rejects wire faults without exposing a descriptor`(case: ConfinedHelperProcessFixture.Case) {
        ConfinedFixtureSupport.runIsolatedMethod(javaClass.name, "verifyCase", case.name)
    }

    @ParameterizedTest
    @EnumSource(
        value = ConfinedHelperProcessFixture.Case::class,
        names = ["ForbiddenPreopen", "ForbiddenPinnedReopen", "ChildGc", "KernelBackpressure", "ResultCloseFailure", "OwnerDeath"],
    )
    internal fun nativeChildControls(case: ConfinedHelperProcessFixture.Case) {
        if (case == ConfinedHelperProcessFixture.Case.OwnerDeath) {
            ConfinedFixtureSupport.runIsolatedMethod(javaClass.name, "verifyOwnerDeath")
        } else {
            ConfinedFixtureSupport.runIsolatedMethod(javaClass.name, "verifyCase", case.name)
        }
    }

    private fun verifyOwnerDeath() = ConfinedHelperProcessFixture.verifyOwnerDeath()

    private fun verifyCase(case: String) = ConfinedHelperProcessFixture.runCase(case, observeChild = false)
}
