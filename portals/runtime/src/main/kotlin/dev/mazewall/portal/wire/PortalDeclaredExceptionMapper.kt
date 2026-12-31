package dev.mazewall.portal.wire
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalRemoteCallException

/**
 * Recreates only an exception type explicitly declared by the public contract.
 *
 * The worker controls the type name and ordinal in [PortalRemoteCallException], so this mapper
 * never loads a class by name and never deserializes a remote throwable. It selects from the
 * host-generated allow-list and uses only public `(String)`, no-argument, or `(String, int)`
 * constructors.
 */
@MazewallInternal
public object PortalDeclaredExceptionMapper {
    public const val UNDECLARED_INDEX: Int = PortalRemoteCallException.UNDECLARED_INDEX

    /** Internal worker-side carrier pairing a caught declared exception with its sorted method ordinal. */
    @MazewallInternal
    public class DeclaredFailure(
        public val declaredIndex: Int,
        override val cause: Throwable,
    ) : RuntimeException(cause.message, cause) {
        init {
            require(declaredIndex >= 0) { "declaredIndex must not be negative: $declaredIndex" }
        }
    }

    @JvmStatic
    public fun wrapDeclared(
        cause: Throwable,
        declaredIndex: Int,
    ): Nothing = throw DeclaredFailure(declaredIndex, cause)

    @JvmStatic
    public fun rethrow(
        remote: PortalRemoteCallException,
        declared: Array<Class<out Throwable>>,
    ): Nothing {
        if (remote.declaredIndex >= 0) {
            rethrow(remote, remote.declaredIndex, declared)
        }
        val mapped = declared
            .singleOrNull { it.name == remote.remoteType }
            ?.let { construct(it, remote.remoteMessage, remote) }
        throw (mapped ?: remote)
    }

    /**
     * Strict ordinal-tag dispatch: never consults [PortalRemoteCallException.remoteType].
     * [UNDECLARED_INDEX] (`-1`) or out-of-range ordinals always rethrow [remote] unchanged.
     */
    @JvmStatic
    public fun rethrow(
        remote: PortalRemoteCallException,
        declaredIndex: Int,
        declared: Array<Class<out Throwable>>,
    ): Nothing {
        if (declaredIndex == UNDECLARED_INDEX || declaredIndex !in declared.indices) {
            throw remote
        }
        val mapped = construct(declared[declaredIndex], remote.remoteMessage, remote)
        throw (mapped ?: remote)
    }

    private fun construct(
        type: Class<out Throwable>,
        message: String,
        remote: PortalRemoteCallException,
    ): Throwable? {
        val messageCtor = findPublicConstructor(type, String::class.java)
        if (messageCtor != null) {
            return invokeConstructor(remote) { messageCtor.newInstance(message) }
        }
        val noArgCtor = findPublicConstructor(type)
        if (noArgCtor != null) {
            return invokeConstructor(remote) { noArgCtor.newInstance() }
        }
        val offsetCtor = findPublicConstructor(type, String::class.java, java.lang.Integer.TYPE)
        return offsetCtor?.let { ctor -> invokeConstructor(remote) { ctor.newInstance(message, 0) } }
    }

    private fun findPublicConstructor(
        type: Class<out Throwable>,
        vararg params: Class<*>,
    ): java.lang.reflect.Constructor<out Throwable>? =
        try {
            type.getConstructor(*params)
        } catch (_: NoSuchMethodException) {
            null
        }

    private fun invokeConstructor(
        remote: PortalRemoteCallException,
        instantiate: () -> Throwable,
    ): Throwable? =
        try {
            instantiate()
        } catch (wrapped: java.lang.reflect.InvocationTargetException) {
            val target = wrapped.targetException ?: wrapped
            if (target !== remote && target.cause !== remote && remote !in target.suppressed) {
                target.addSuppressed(remote)
            }
            throw target
        } catch (_: ReflectiveOperationException) {
            null
        } catch (_: SecurityException) {
            null
        }
}
