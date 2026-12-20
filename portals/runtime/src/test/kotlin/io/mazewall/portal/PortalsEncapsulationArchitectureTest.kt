package io.mazewall.portal

import com.tngtech.archunit.core.domain.JavaModifier
import com.tngtech.archunit.core.importer.ClassFileImporter
import com.tngtech.archunit.core.importer.ImportOption
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.function.BiFunction
import java.util.function.Supplier

/** Static encapsulation contracts for `:portals:runtime`. */
class PortalsEncapsulationArchitectureTest {
    private val productionClasses =
        ClassFileImporter()
            .withImportOption(ImportOption.DoNotIncludeTests())
            .importPackages("io.mazewall.portal")

    @Test
    fun `PreparedPortalOperation constructor stays package-private while submit and diagnostics stay public`() {
        val op = productionClasses.get(PreparedPortalOperation::class.java)
        assertTrue(JavaModifier.PUBLIC in op.modifiers, "PreparedPortalOperation must be public")
        assertTrue(JavaModifier.FINAL in op.modifiers, "PreparedPortalOperation must be final")
        assertTrue(op.constructors.isNotEmpty(), "Expected PreparedPortalOperation constructor")
        val expectedParams = listOf(BiFunction::class.java.name, Supplier::class.java.name)
        assertTrue(
            op.constructors.any { it.rawParameterTypes.map { p -> p.name } == expectedParams },
            "Expected (BiFunction, Supplier) constructor on PreparedPortalOperation",
        )
        val nonPackagePrivate =
            op.constructors.filter { ctor ->
                JavaModifier.PUBLIC in ctor.modifiers ||
                    JavaModifier.PROTECTED in ctor.modifiers ||
                    JavaModifier.PRIVATE in ctor.modifiers
            }
        assertTrue(
            nonPackagePrivate.isEmpty(),
            "PreparedPortalOperation constructors must remain package-private: $nonPackagePrivate",
        )
        assertTrue(
            op.methods.any { it.name == "submit" && it.rawParameterTypes.map { p -> p.name } == listOf(Any::class.java.name) && JavaModifier.PUBLIC in it.modifiers },
            "Expected public submit(Object)",
        )
        assertTrue(
            op.methods.any {
                it.name == "submit" &&
                    it.rawParameterTypes.map { p -> p.name } == listOf(Any::class.java.name, Duration::class.java.name) &&
                    JavaModifier.PUBLIC in it.modifiers
            },
            "Expected public submit(Object, Duration)",
        )
        assertTrue(
            op.methods.any { it.name == "diagnostics" && it.rawParameterTypes.isEmpty() && JavaModifier.PUBLIC in it.modifiers },
            "Expected public diagnostics()",
        )
    }
}
