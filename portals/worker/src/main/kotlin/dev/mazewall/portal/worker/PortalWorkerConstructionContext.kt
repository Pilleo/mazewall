@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [host-boundary] Worker constructor graph inspects verified guest constructors via java.lang.reflect.

package dev.mazewall.portal.worker

import java.lang.reflect.Constructor
import java.lang.reflect.Modifier

/** Builds an approved, worker-local constructor graph once for an isolation group. */
public class PortalWorkerConstructionContext internal constructor(
    private val loader: ClassLoader,
) {
    private val instances = mutableMapOf<Class<*>, Any>()
    private val constructing = ArrayDeque<Class<*>>()

    public fun construct(implementationName: String): Any = construct(loadClass(implementationName))

    public fun construct(type: Class<*>): Any =
        instances.getOrPut(type) {
            onPath(constructing, type) {
                val constructor = constructorFor(type)
                val arguments = constructor.parameterTypes.map(::construct).toTypedArray()
                @Suppress("SpreadOperator") // SUPPRESSION-RATIONALE: [host-boundary] Constructor.newInstance exposes only a vararg invocation API.
                constructor.newInstance(*arguments)
            }
        }

    internal fun validate(type: Class<*>) {
        validate(type, ArrayDeque(), mutableSetOf())
    }

    private fun validate(
        type: Class<*>,
        path: ArrayDeque<Class<*>>,
        completed: MutableSet<Class<*>>,
    ) {
        if (type in completed) return
        onPath(path, type) {
            constructorFor(type).parameterTypes.forEach { dependency -> validate(dependency, path, completed) }
        }
        completed.add(type)
    }

    private inline fun <T> onPath(
        path: ArrayDeque<Class<*>>,
        type: Class<*>,
        action: () -> T,
    ): T {
        require(type !in path) {
            "portal worker constructor cycle: ${(path + type).joinToString(" -> ") { it.name }}"
        }
        path.addLast(type)
        try {
            return action()
        } finally {
            path.removeLast()
        }
    }

    private fun loadClass(name: String): Class<*> =
        try {
            Class.forName(name, true, loader)
        } catch (failure: ClassNotFoundException) {
            throw IllegalArgumentException("portal worker cannot load collaborator $name", failure)
        }

    private fun constructorFor(type: Class<*>): Constructor<*> {
        require(!type.isInterface && !Modifier.isAbstract(type.modifiers)) {
            "portal worker has no concrete binding for collaborator ${type.name}"
        }
        require(!type.name.startsWith("java.") && !type.name.startsWith("kotlin.")) {
            "portal worker refuses to auto-construct platform collaborator ${type.name}; configure a worker factory"
        }
        val constructors = type.constructors.filter { Modifier.isPublic(it.modifiers) }
        val constructor = constructors.singleOrNull()
            ?: throw IllegalArgumentException(
                "portal worker collaborator ${type.name} needs exactly one public constructor; configure a worker factory",
            )
        require(constructor.canAccess(null)) { "portal worker cannot access the public constructor of ${type.name}" }
        return constructor
    }
}

/** The generated-manifest default: recursively build public worker-local collaborators. */
internal class PortalReflectiveWorkerFactory : PortalWorkerFactory {
    override fun create(manifest: dev.mazewall.portal.PortalServiceManifest): Any = throw UnsupportedOperationException("reflective worker factory requires a construction context")

    override fun create(
        manifest: dev.mazewall.portal.PortalServiceManifest,
        context: PortalWorkerConstructionContext,
    ): Any = context.construct(manifest.implementationName)
}
