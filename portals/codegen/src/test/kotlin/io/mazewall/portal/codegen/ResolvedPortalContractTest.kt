package io.mazewall.portal.codegen

import io.mazewall.portal.codegen.testapi.SampleGreeter
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class ResolvedPortalContractTest {
    internal data class RejectedDtoCase(
        val label: String,
        val serviceClass: () -> Class<*>,
        val expectedMessageParts: List<String>,
    )

    @TestFactory
    fun `invalid DTO shapes are rejected during resolution with field path`(): List<DynamicTest> =
        rejectedDtoCases().map { case ->
            DynamicTest.dynamicTest(case.label) {
                val ex = org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
                    ResolvedPortalContract.compile(case.serviceClass())
                }
                val message = checkNotNull(ex.message)
                case.expectedMessageParts.forEach { part ->
                    kotlin.test.assertTrue(message.contains(part), "Expected '$message' to contain '$part'")
                }
            }
        }

    interface CollectionContract {
        fun transform(values: List<String>): Map<String, Int>
    }

    interface GenericCollectionContract<T> {
        fun transform(values: List<T>): Map<String, T>
    }

    interface StringCollectionContract : GenericCollectionContract<String>

    @Test
    fun `resolved contract retains the one effective method model used by source generation`() {
        val resolved = ResolvedPortalContract.compile(SampleGreeter::class.java)

        assertEquals(SampleGreeter::class.java, resolved.service)
        assertEquals(setOf("add", "greet"), resolved.methods.map { it.method.name }.toSet())
    }

    @Test
    fun `resolved contract retains parameterized list and map shapes`() {
        val method = ResolvedPortalContract.compile(CollectionContract::class.java).methods.single()

        assertIs<BoundaryTypes.Kind.ListT>(
            method.request.parameters
            .single()
            .kind,
        )
        assertIs<BoundaryTypes.Kind.MapT>(method.reply.kind)
    }

    @Test
    fun `collection contract generates bounded collection codecs`() {
        val source = PortalStubGenerator.generate(CollectionContract::class.java).joinToString("\n") { it.toString() }

        kotlin.test.assertTrue(source.contains("collectionCount()"), source)
        kotlin.test.assertTrue(source.contains("writer.list("), source)
        kotlin.test.assertTrue(source.contains("writer.map("), source)
        kotlin.test.assertFalse(source.contains("flatMap"), source)
        kotlin.test.assertFalse(source.contains("PortalCodec.concat"), source)
    }

    @Test
    fun `resolved inherited generic contract substitutes concrete boundary types`() {
        val method = ResolvedPortalContract.compile(StringCollectionContract::class.java).methods.single()

        val parameter = assertIs<BoundaryTypes.Kind.ListT>(
            method.request.parameters
            .single()
            .kind,
        )
        assertEquals(BoundaryTypes.Kind.StringT, parameter.element)
        val result = assertIs<BoundaryTypes.Kind.MapT>(method.reply.kind)
        assertEquals(BoundaryTypes.Kind.StringT, result.key)
        assertEquals(BoundaryTypes.Kind.StringT, result.value)
    }

    @TestFactory
    fun `generic list component DTOs retain element type`(): List<DynamicTest> =
        listOf(
            io.mazewall.portal.codegen.testapi.NamesRecordService::class.java,
            io.mazewall.portal.codegen.testapi.NamesPojoService::class.java,
            io.mazewall.portal.codegen.testapi.KotlinGenericDtoService::class.java,
        ).map { serviceClass ->
            DynamicTest.dynamicTest("${serviceClass.simpleName} retains generic list component element type") {
                val method = ResolvedPortalContract.compile(serviceClass).methods.single()
                val recordKind = assertIs<BoundaryTypes.Kind.RecordT>(
                    method.request.parameters
                        .single()
                        .kind,
                )
                val component = recordKind.components.single()
                val listKind = assertIs<BoundaryTypes.Kind.ListT>(component.kind)
                assertEquals(BoundaryTypes.Kind.StringT, listKind.element)
            }
        }

    private fun rejectedDtoCases(): List<RejectedDtoCase> =
        listOf(
            RejectedDtoCase(
                label = "nullable list elements in DTOs are rejected during resolution",
                serviceClass = { io.mazewall.portal.codegen.testapi.NullableListMemberDtoService::class.java },
                expectedMessageParts = listOf("parameter dto field values"),
            ),
            RejectedDtoCase(
                label = "abstract DTO is rejected during resolution with field path",
                serviceClass = { io.mazewall.portal.codegen.testapi.AbstractDtoService::class.java },
                expectedMessageParts = listOf(
                    "AbstractDtoService.echo parameter dto",
                    "AbstractDtoService.echo.dto",
                    "abstract DTO io.mazewall.portal.codegen.testapi.AbstractDto is not constructible",
                ),
            ),
            RejectedDtoCase(
                label = "nullable DTO member is rejected during resolution with field path",
                serviceClass = { io.mazewall.portal.codegen.testapi.NullableMemberDtoService::class.java },
                expectedMessageParts = listOf(
                    "NullableMemberDtoService.echo parameter dto field name",
                    "NullableMemberDtoService.echo.dto.name",
                    "nullable DTO components are not supported",
                ),
            ),
            RejectedDtoCase(
                label = "non static inner class DTO is rejected during resolution with field path",
                serviceClass = { io.mazewall.portal.codegen.testapi.NonStaticMemberDtoService::class.java },
                expectedMessageParts = listOf(
                    "NonStaticMemberDtoService.echo parameter dto",
                    "member type io.mazewall.portal.codegen.testapi.EnclosingScope\$NonStaticMemberDto must be static",
                ),
            ),
            RejectedDtoCase(
                label = "non public enclosing class DTO is rejected during resolution with field path",
                serviceClass = { Class.forName("io.mazewall.portal.codegen.testapi.PackagePrivateOuter\$EnclosedService") },
                expectedMessageParts = listOf(
                    "EnclosedService.echo parameter dto",
                    "type io.mazewall.portal.codegen.testapi.PackagePrivateOuter\$PublicInner " +
                        "enclosing class io.mazewall.portal.codegen.testapi.PackagePrivateOuter must be public",
                ),
            ),
            RejectedDtoCase(
                label = "inaccessible constructor DTO is rejected during resolution with field path",
                serviceClass = { io.mazewall.portal.codegen.testapi.PrivateConstructorPojoService::class.java },
                expectedMessageParts = listOf(
                    "PrivateConstructorPojoService.echo parameter dto",
                    "need a java record or a single public all-args constructor",
                ),
            ),
        )
}
