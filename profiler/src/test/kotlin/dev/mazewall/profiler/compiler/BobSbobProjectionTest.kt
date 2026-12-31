package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.sbob.runtime.SbobParser
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Verifies BoB compilation, SBOB RuntimeProfile YAML export, and spec projection.
 * Note: the `ScopedProfiler.capture(...)` wrapper was split out when `:testing` was extracted
 * because `:profiler` cannot depend on `:testing` and `:testing` cannot access internal compiler objects.
 */
class BobSbobProjectionTest {
    @Test
    fun `BoB compilation, SBOB RuntimeProfile YAML export, and spec projection succeed`() {
        val straceSample =
            """
            1001 openat(AT_FDCWD, "/tmp/app/config.json", O_RDONLY|O_CLOEXEC) = 3
            1001 connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.216.34")}, 16) = 0
            """.trimIndent()
        val observations = StraceLogParser.parse(straceSample)
        val bob1 = BobCompiler.compileObservations(observations)
        val bob2 = bob1 + bob1
        val yaml = bob2.toRuntimeProfileYaml("offline-hermeticity")
        val parsed = SbobParser.parseRuntimeProfile(yaml)
        val projected =
            SbobParser.project(
                parsed,
                ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .build(),
                denyExecutableMappings = false,
            )
        assertTrue(projected.policy.isSyscallAllowed(Syscall.OPENAT))
    }
}
