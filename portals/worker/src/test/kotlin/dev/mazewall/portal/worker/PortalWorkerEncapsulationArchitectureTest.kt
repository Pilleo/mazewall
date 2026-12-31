package dev.mazewall.portal.worker

import com.tngtech.archunit.core.domain.JavaModifier
import com.tngtech.archunit.core.importer.ClassFileImporter
import com.tngtech.archunit.core.importer.ImportOption
import dev.mazewall.enforcer.api.InstallationReceipt
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicReference

/** Static encapsulation contracts for `:portals:worker`. */
class PortalWorkerEncapsulationArchitectureTest {
    private val productionClasses =
        ClassFileImporter()
            .withImportOption(ImportOption.DoNotIncludeTests())
            .importPackages("dev.mazewall.portal.worker")

    @Test
    fun `PortalWorkerProcessReceiptLifetime keeps receipt private without exposing mutable reference`() {
        val owner = productionClasses.get(PortalWorkerProcessReceiptLifetime::class.java)
        assertTrue(
            JavaModifier.PRIVATE in owner.getField("receipt").modifiers,
            "PortalWorkerProcessReceiptLifetime.receipt must stay private",
        )
        val leaked =
            owner.methods.filter { method ->
                JavaModifier.PRIVATE !in method.modifiers &&
                    (
                        method.rawReturnType.name == AtomicReference::class.java.name ||
                            method.rawReturnType.name == InstallationReceipt::class.java.name
                    )
            }
        assertTrue(
            leaked.isEmpty(),
            "PortalWorkerProcessReceiptLifetime must not return AtomicReference or InstallationReceipt: $leaked",
        )
    }
}
