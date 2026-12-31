package dev.mazewall.portal.codegen

import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

public data class NonBooleanIsDto(
    val isAdminRole: String,
    val is_code: Int,
)

public data class IssueShadowDto(
    val issue: Boolean,
) {
    public fun issue(): Boolean = !issue
}

public data class TurkishLocaleDto(
    val id: String,
)

public interface Issue389KotlinService {
    public fun echoIs(dto: NonBooleanIsDto): NonBooleanIsDto

    public fun echoIssue(dto: IssueShadowDto): IssueShadowDto

    public fun echoTurkish(dto: TurkishLocaleDto): TurkishLocaleDto
}

public interface NullableListReturnService {
    public fun values(): List<String?>
}

public interface NullableListParamService {
    public fun accept(values: List<String?>): Int
}

internal class Issue389RegressionTest {
    @Test
    fun `non-Boolean Kotlin is-prefix properties emit KotlinProperty readers and compile cleanly`() {
        val kind = BoundaryTypes.kindOfValue(NonBooleanIsDto::class.java) as Kind.RecordT
        assertEquals(Kind.Reader.KotlinProperty("isAdminRole"), kind.components[0].reader)
        assertEquals(Kind.Reader.KotlinProperty("is_code"), kind.components[1].reader)

        val issueKind = BoundaryTypes.kindOfValue(IssueShadowDto::class.java) as Kind.RecordT
        assertEquals(Kind.Reader.KotlinProperty("issue"), issueKind.components.single().reader)

        val sources = PortalStubGenerator.generate(PortalServiceSchema.compile(Issue389KotlinService::class.java))
        val stubCode = sources.hostStub.toString()
        assertTrue("dto.isAdminRole" in stubCode && "dto.isAdminRole()" !in stubCode, stubCode)
        assertTrue("dto.is_code" in stubCode && "dto.is_code()" !in stubCode, stubCode)
        assertTrue("dto.issue" in stubCode && "dto.issue()" !in stubCode, stubCode)
    }

    @Test
    fun `Turkish locale resolves ASCII id getter cleanly`() {
        val previous = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            val kind = BoundaryTypes.kindOfValue(TurkishLocaleDto::class.java) as Kind.RecordT
            assertEquals(Kind.Reader.KotlinProperty("id"), kind.components.single().reader)
            val sources = PortalStubGenerator.generate(PortalServiceSchema.compile(Issue389KotlinService::class.java))
            assertTrue("echoTurkish" in sources.hostStub.toString())
        } finally {
            Locale.setDefault(previous)
        }
    }

    @Test
    fun `rejects nullable generic type arguments on Kotlin contract methods`() {
        assertFailsWith<IllegalArgumentException> {
            PortalServiceSchema.compile(NullableListReturnService::class.java)
        }
        assertFailsWith<IllegalArgumentException> {
            PortalServiceSchema.compile(NullableListParamService::class.java)
        }
    }

    @Test
    fun `detects TYPE_USE Nullable and CheckForNull on Java records and rejects nested type arguments`(
        @TempDir tempDir: Path,
    ) {
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        val src = tempDir.resolve("src")
        val out = tempDir.resolve("out")
        Files.createDirectories(src.resolve("javax/annotation"))
        Files.createDirectories(src.resolve("fixture"))
        Files.createDirectories(out)

        Files.writeString(
            src.resolve("javax/annotation/CheckForNull.java"),
            """
            package javax.annotation;
            import java.lang.annotation.*;
            @Documented
            @Retention(RetentionPolicy.CLASS)
            @Target({ElementType.TYPE_USE, ElementType.PARAMETER, ElementType.METHOD, ElementType.FIELD})
            public @interface CheckForNull {}
            """.trimIndent(),
        )
        Files.writeString(
            src.resolve("fixture/TypeUseRecord.java"),
            """
            package fixture;
            import javax.annotation.CheckForNull;
            public record TypeUseRecord(@CheckForNull String note) {}
            """.trimIndent(),
        )
        Files.writeString(
            src.resolve("fixture/NestedNullableRecord.java"),
            """
            package fixture;
            import java.util.List;
            import javax.annotation.CheckForNull;
            public record NestedNullableRecord(List<@CheckForNull String> notes) {}
            """.trimIndent(),
        )
        Files.writeString(
            src.resolve("fixture/TypeUseService.java"),
            """
            package fixture;
            import javax.annotation.CheckForNull;
            public interface TypeUseService {
                @CheckForNull String echo(@CheckForNull String input);
            }
            """.trimIndent(),
        )
        Files.writeString(
            src.resolve("fixture/NestedNullableService.java"),
            """
            package fixture;
            import java.util.List;
            import javax.annotation.CheckForNull;
            public interface NestedNullableService {
                List<@CheckForNull String> echo(List<String> input);
            }
            """.trimIndent(),
        )
        val files =
            listOf(
                "javax/annotation/CheckForNull.java",
                "fixture/TypeUseRecord.java",
                "fixture/NestedNullableRecord.java",
                "fixture/TypeUseService.java",
                "fixture/NestedNullableService.java",
            ).map { src.resolve(it).toString() }
        val result = compiler.run(null, null, null, "-parameters", "-d", out.toString(), *files.toTypedArray())
        assertEquals(0, result, "javac fixture compilation failed")

        URLClassLoader(arrayOf(out.toUri().toURL()), javaClass.classLoader).use { loader ->
            val recKind = BoundaryTypes.kindOfValue(loader.loadClass("fixture.TypeUseRecord")) as Kind.RecordT
            assertTrue(recKind.components.single().kind is Kind.NullableT)

            val schema = PortalServiceSchema.compile(loader.loadClass("fixture.TypeUseService"))
            assertTrue(
                schema.methods
                .single()
                .request.parameters
                .single()
                .nullable,
            )
            assertTrue(
                schema.methods
                .single()
                .reply.nullable,
            )

            assertFailsWith<IllegalArgumentException> {
                BoundaryTypes.kindOfValue(loader.loadClass("fixture.NestedNullableRecord"))
            }
            assertFailsWith<IllegalArgumentException> {
                PortalServiceSchema.compile(loader.loadClass("fixture.NestedNullableService"))
            }
        }
    }

    @Test
    fun `reading services getter does not select conventions or create source sets`() {
        val project = ProjectBuilder.builder().build()
        project.pluginManager.apply("java")
        project.pluginManager.apply(PortalCodegenPlugin::class.java)
        val extension = project.extensions.getByName("portalCodegen") as DefaultPortalCodegenExtension
        val javaExt = project.extensions.getByType(org.gradle.api.plugins.JavaPluginExtension::class.java)

        val container = extension.services
        assertTrue(container.isEmpty())
        assertTrue(container.names.isEmpty())
        assertFalse(extension.conventionsSelected)
        assertTrue(javaExt.sourceSets.findByName("portalApi") == null)
        assertTrue(javaExt.sourceSets.findByName("portalWorker") == null)

        extension.services.register("sample") { spec ->
            spec.contractName.set("fixture.Sample")
            spec.implementationName.set("fixture.SampleImpl")
        }
        assertTrue(extension.conventionsSelected)
        assertTrue(javaExt.sourceSets.findByName("portalApi") != null)
        assertTrue(javaExt.sourceSets.findByName("portalWorker") != null)
    }
}
