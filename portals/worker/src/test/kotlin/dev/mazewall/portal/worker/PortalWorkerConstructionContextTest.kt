package dev.mazewall.portal.worker

import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalServiceManifest
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PortalWorkerConstructionContextTest {
    @Test
    fun `diamond collaborator graph is validated and constructed once per context`() {
        val context = PortalWorkerConstructionContext(javaClass.classLoader)
        context.validate(DiamondRoot::class.java)
        val root = context.construct(DiamondRoot::class.java) as DiamondRoot
        val byName = context.construct(DiamondRoot::class.java.name) as DiamondRoot
        assertSame(root, byName)
        assertSame(root.shared, root.branch.shared)
    }

    @ParameterizedTest(name = "rejects invalid collaborator ({0})")
    @MethodSource("invalidCollaborators")
    fun `rejects invalid collaborator shapes during validate and construct`(
        label: String,
        type: Class<*>,
        expectedFragment: String,
    ) {
        val context = PortalWorkerConstructionContext(javaClass.classLoader)
        val validateError = assertFailsWith<IllegalArgumentException>("validate should reject $label") {
            context.validate(type)
        }
        assertTrue(validateError.message.orEmpty().contains(expectedFragment), validateError.message)
        val constructError = assertFailsWith<IllegalArgumentException>("construct should reject $label") {
            context.construct(type)
        }
        assertTrue(constructError.message.orEmpty().contains(expectedFragment), constructError.message)
    }

    @Test
    fun `construct rejects missing collaborator class name`() {
        val context = PortalWorkerConstructionContext(javaClass.classLoader)
        val failure = assertFailsWith<IllegalArgumentException> {
            context.construct("dev.mazewall.portal.worker.DoesNotExist")
        }
        assertTrue(failure.message.orEmpty().contains("cannot load collaborator"))
    }

    @Test
    fun `PortalReflectiveWorkerFactory single-arg create throws UnsupportedOperationException`() {
        val manifest = PortalServiceManifest(
            serviceId = PortalServiceId("svc"),
            contractName = "c",
            implementationName = "i",
            dispatcherName = "d",
            schemaId = "sha256:test",
            isolationGroup = "g",
            instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            policyProfile = "restricted",
            workerArtifact = "w.jar",
        )
        assertFailsWith<UnsupportedOperationException> {
            PortalReflectiveWorkerFactory().create(manifest)
        }
        val context = PortalWorkerConstructionContext(javaClass.classLoader)
        val created = PortalReflectiveWorkerFactory().create(
            manifest.copy(implementationName = SharedLeaf::class.java.name),
            context,
        )
        assertEquals<Class<*>>(SharedLeaf::class.java, created.javaClass)
    }

    class SharedLeaf

    class MiddleBranch(
        val shared: SharedLeaf,
    )

    class DiamondRoot(
        val branch: MiddleBranch,
        val shared: SharedLeaf,
    )

    class CycleA(
        val b: CycleB,
    )

    class CycleB(
        val a: CycleA,
    )

    interface ContractOnly

    abstract class AbstractCollab

    class PrivateCtor private constructor()

    class MultipleCtors() {
        constructor(x: Int) : this() {
            check(x >= 0)
        }
    }

    private companion object {
        @JvmStatic
        fun invalidCollaborators(): Stream<Arguments> =
            Stream.of(
                Arguments.of("cycle", CycleA::class.java, "cycle"),
                Arguments.of("interface", ContractOnly::class.java, "no concrete binding"),
                Arguments.of("abstract-class", AbstractCollab::class.java, "no concrete binding"),
                Arguments.of("platform-java-string", String::class.java, "platform collaborator"),
                Arguments.of("platform-java-list", java.util.ArrayList::class.java, "platform collaborator"),
                Arguments.of("no-public-ctor", PrivateCtor::class.java, "exactly one public constructor"),
                Arguments.of("multiple-public-ctors", MultipleCtors::class.java, "exactly one public constructor"),
            )
    }
}
