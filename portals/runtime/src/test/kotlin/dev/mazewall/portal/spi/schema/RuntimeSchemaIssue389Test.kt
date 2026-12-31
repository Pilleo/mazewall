package dev.mazewall.portal.spi.schema

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

@JvmRecord
public data class RuntimeNonBooleanIsDto(
    val isAdminRole: String,
    val is_code: Int,
)

@JvmRecord
public data class RuntimeTurkishLocaleDto(
    val id: String,
)

internal class RuntimeSchemaIssue389Test {
    @Test
    fun `non-Boolean Kotlin is-prefix properties resolve to KotlinProperty and Turkish locale resolves ASCII id`() {
        val isKind = BoundaryTypes.kindOfValue(RuntimeNonBooleanIsDto::class.java) as BoundaryTypes.Kind.RecordT
        assertEquals(BoundaryTypes.Kind.Reader.KotlinProperty("isAdminRole"), isKind.components[0].reader)
        assertEquals(BoundaryTypes.Kind.Reader.KotlinProperty("is_code"), isKind.components[1].reader)

        val previous = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            val trKind = BoundaryTypes.kindOfValue(RuntimeTurkishLocaleDto::class.java) as BoundaryTypes.Kind.RecordT
            assertEquals(BoundaryTypes.Kind.Reader.KotlinProperty("id"), trKind.components.single().reader)
            assertEquals("getId", BoundaryTypes.kotlinGetterName("id"))
        } finally {
            Locale.setDefault(previous)
        }
    }

    @Test
    fun `RuntimeSchemaCompiler detects TYPE_USE CheckForNull and rejects nested nullable type arguments`(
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
            src.resolve("fixture/RuntimeTypeUseService.java"),
            """
            package fixture;
            import javax.annotation.CheckForNull;
            public interface RuntimeTypeUseService {
                @CheckForNull String echo(@CheckForNull String input);
            }
            """.trimIndent(),
        )
        Files.writeString(
            src.resolve("fixture/RuntimeNestedNullableService.java"),
            """
            package fixture;
            import java.util.List;
            import javax.annotation.CheckForNull;
            public interface RuntimeNestedNullableService {
                List<@CheckForNull String> echo(List<String> input);
            }
            """.trimIndent(),
        )
        val files =
            listOf(
                "javax/annotation/CheckForNull.java",
                "fixture/RuntimeTypeUseService.java",
                "fixture/RuntimeNestedNullableService.java",
            ).map { src.resolve(it).toString() }
        assertEquals(0, compiler.run(null, null, null, "-parameters", "-d", out.toString(), *files.toTypedArray()))

        URLClassLoader(arrayOf(out.toUri().toURL()), javaClass.classLoader).use { loader ->
            val schema = RuntimeSchemaCompiler.compile(loader.loadClass("fixture.RuntimeTypeUseService"))
            assertTrue(
                schema.methods
                .single()
                .parameters
                .single()
                .nullable,
            )
            assertTrue(schema.methods.single().replyNullable)

            assertFailsWith<IllegalArgumentException> {
                RuntimeSchemaCompiler.compile(loader.loadClass("fixture.RuntimeNestedNullableService"))
            }
        }
    }
}
