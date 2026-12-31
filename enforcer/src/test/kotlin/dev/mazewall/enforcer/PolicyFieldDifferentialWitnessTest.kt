package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.PolicyCompilationCache
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.TcpPortPolicy
import dev.mazewall.enforcer.api.frozenCopy
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.lang.classfile.ClassFile
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * ClassFile-based differential witness ensuring every semantic field on [PolicyDefinition]
 * and its internal `ExtendedState` participates in equality, hashCode, copy/freeze, combine,
 * and BPF compilation-cache keying as expected. Uses JDK 25 `java.lang.classfile` (zero reflection).
 */
class PolicyFieldDifferentialWitnessTest {
    private data class FieldWitness(
        val fieldName: String,
        val affectsBpf: Boolean,
        val mutate: (PolicyDefinition<PolicyScope.ThreadLocalOnly>) -> PolicyDefinition<PolicyScope.ThreadLocalOnly>,
        val assertCombined: (PolicyDefinition<PolicyScope.ThreadLocalOnly>, PolicyDefinition<PolicyScope.ThreadLocalOnly>) -> Unit,
    )

    private val baseline = PolicyDefinition<PolicyScope.ThreadLocalOnly>()
    private val sampleRead = SandboxedPath.of("/etc")
    private val sampleWrite = SandboxedPath.of("/tmp")
    private val sampleExec = SandboxedPath.of("/usr")

    private val witnesses: List<FieldWitness> = listOf(
        FieldWitness(
            fieldName = "defaultAction",
            affectsBpf = true,
            mutate = { it.copyExtended(defaultAction = SeccompAction.ACT_ERRNO(13)) },
            assertCombined = { combined, _ -> assertEquals(SeccompAction.ACT_ERRNO(13), combined.defaultAction) },
        ),
        FieldWitness(
            fieldName = "syscallActions",
            affectsBpf = true,
            mutate = { it.copyExtended(syscallActions = mapOf(Syscall.UMASK to SeccompAction.ACT_ERRNO(1))) },
            assertCombined = { combined, _ -> assertEquals(SeccompAction.ACT_ERRNO(1), combined.syscallActions[Syscall.UMASK]) },
        ),
        FieldWitness(
            fieldName = "allowMmapExec",
            affectsBpf = true,
            mutate = { it.copyExtended(allowMmapExec = false) },
            assertCombined = { combined, _ -> assertEquals(false, combined.allowMmapExec) },
        ),
        FieldWitness(
            fieldName = "allowNonThreadClone",
            affectsBpf = true,
            mutate = { it.copyExtended(allowNonThreadClone = true) },
            assertCombined = { combined, _ -> assertEquals(false, combined.allowNonThreadClone) },
        ),
        FieldWitness(
            fieldName = "allowUnsafePrctl",
            affectsBpf = true,
            mutate = { it.copyExtended(allowUnsafePrctl = true) },
            assertCombined = { combined, _ -> assertEquals(false, combined.allowUnsafePrctl) },
        ),
        FieldWitness(
            fieldName = "lockIntelCet",
            affectsBpf = true,
            mutate = { it.copyExtended(lockIntelCet = true) },
            assertCombined = { combined, _ -> assertEquals(true, combined.lockIntelCet) },
        ),
        FieldWitness(
            fieldName = "allowedFsReadPaths",
            affectsBpf = false,
            mutate = { it.copyExtended(allowedFsReadPaths = setOf(sampleRead), enforceFilesystemLandlock = true) },
            assertCombined = { combined, _ -> assertEquals(setOf(sampleRead), combined.allowedFsReadPaths) },
        ),
        FieldWitness(
            fieldName = "allowedFsWritePaths",
            affectsBpf = false,
            mutate = { it.copyExtended(allowedFsWritePaths = setOf(sampleWrite), enforceFilesystemLandlock = true) },
            assertCombined = { combined, _ -> assertEquals(setOf(sampleWrite), combined.allowedFsWritePaths) },
        ),
        FieldWitness(
            fieldName = "enforceFilesystemLandlock",
            affectsBpf = false,
            mutate = { it.copyExtended(enforceFilesystemLandlock = true) },
            assertCombined = { combined, _ -> assertEquals(true, combined.enforceFilesystemLandlock) },
        ),
        FieldWitness(
            fieldName = "customViolationPhrases",
            affectsBpf = false,
            mutate = { it.copyExtended(customViolationPhrases = listOf("witness-phrase")) },
            assertCombined = { combined, _ -> assertEquals(listOf("witness-phrase"), combined.customViolationPhrases) },
        ),
        FieldWitness(
            fieldName = "customViolationRegexes",
            affectsBpf = false,
            mutate = { it.copyExtended(customViolationRegexes = listOf(Regex("witness-.*"))) },
            assertCombined = { combined, _ -> assertEquals(1, combined.customViolationRegexes.size) },
        ),
        FieldWitness(
            fieldName = "allowedFsExecutePaths",
            affectsBpf = false,
            mutate = { it.copyExtended(allowedFsExecutePaths = setOf(sampleExec), enforceFilesystemLandlock = true) },
            assertCombined = { combined, _ -> assertEquals(setOf(sampleExec), combined.allowedFsExecutePaths) },
        ),
        FieldWitness(
            fieldName = "tcpConnectPolicy",
            affectsBpf = false,
            mutate = { it.copyExtended(tcpConnectPolicy = TcpPortPolicy.AllowPorts(setOf(443))) },
            assertCombined = { combined, _ -> assertEquals(TcpPortPolicy.AllowPorts(setOf(443)), combined.tcpConnectPolicy) },
        ),
        FieldWitness(
            fieldName = "tcpBindPolicy",
            affectsBpf = false,
            mutate = { it.copyExtended(tcpBindPolicy = TcpPortPolicy.AllowPorts(setOf(8080))) },
            assertCombined = { combined, _ -> assertEquals(TcpPortPolicy.AllowPorts(setOf(8080)), combined.tcpBindPolicy) },
        ),
        FieldWitness(
            fieldName = "allowIoUringWithKernelRestriction",
            affectsBpf = false,
            mutate = { it.copyExtended(allowIoUringWithKernelRestriction = true) },
            assertCombined = { combined, _ -> assertEquals(false, combined.allowIoUringWithKernelRestriction) },
        ),
        FieldWitness(
            fieldName = "allowedSocketDomains",
            affectsBpf = true,
            mutate = { it.copyExtended(allowedSocketDomains = setOf(1, 2)) },
            assertCombined = { combined, _ -> assertEquals(setOf(1, 2), combined.allowedSocketDomains) },
        ),
    )

    private val internalPlumbingFields = setOf("scopeClaim", "extendedState")

    @AfterEach
    fun clearCache() {
        PolicyCompilationCache.clear()
    }

    @Test
    fun `every non-synthetic PolicyDefinition and ExtendedState field has a registered witness`() {
        val discovered =
            instanceFieldsOf("dev/mazewall/enforcer/api/PolicyDefinition.class") +
                instanceFieldsOf("dev/mazewall/enforcer/api/PolicyDefinition\$ExtendedState.class")
        val uncovered = discovered - internalPlumbingFields - witnesses.map { it.fieldName }.toSet()
        assertTrue(
            uncovered.isEmpty(),
            "Unwitnessed PolicyDefinition field(s): $uncovered. Register a FieldWitness in PolicyFieldDifferentialWitnessTest.",
        )
    }

    @Test
    fun `every witnessed field preserves equality, hashCode, copy, freeze, combine, and cache-key invariants`() {
        val arch = Arch.AMD64
        for (witness in witnesses) {
            val mutated = witness.mutate(baseline)
            assertNotEquals(baseline, mutated, "${witness.fieldName} must participate in equals()")
            assertEquals(mutated, mutated.copyExtended(), "${witness.fieldName} must survive copyExtended()")
            assertEquals(mutated, mutated.frozenCopy(), "${witness.fieldName} must survive frozenCopy()")
            assertEquals(mutated.hashCode(), mutated.copyExtended().hashCode(), "${witness.fieldName} hashCode must be stable")

            val combined = PolicyDefinition.combine(baseline, mutated)
            witness.assertCombined(combined, mutated)

            PolicyCompilationCache.clear()
            PolicyCompilationCache.getOrCompile(baseline, arch)
            PolicyCompilationCache.getOrCompile(mutated, arch)
            val expectedEntries = if (witness.affectsBpf) 2 else 1
            assertEquals(
                expectedEntries,
                PolicyCompilationCache.entryCount(),
                "${witness.fieldName} cache-key participation mismatch",
            )
        }
    }

    private fun instanceFieldsOf(resourcePath: String): Set<String> {
        val bytes =
            checkNotNull(PolicyDefinition::class.java.classLoader.getResourceAsStream(resourcePath)) {
                "Missing class resource: $resourcePath"
            }.use { it.readAllBytes() }
        val model = ClassFile.of().parse(bytes)
        return model
            .fields()
            .filter { field ->
                val mask = field.flags().flagsMask()
                (mask and ClassFile.ACC_STATIC) == 0 && (mask and ClassFile.ACC_SYNTHETIC) == 0
            }.map { it.fieldName().stringValue() }
            .toSet()
    }
}
