package dev.mazewall.enforcer.api

import org.jetbrains.annotations.ApiStatus
import java.nio.file.Path
import java.util.Objects

/**
 * Typed argument slot in a [SealedCommandTemplate].
 *
 * Replaces unconstrained runtime `argv` lists with closed, helper-validated argument kinds so a
 * compromised host JVM cannot inject flags or path-traversal sequences into catalog binaries.
 */
@ApiStatus.Experimental
@MazewallExperimental
public sealed interface ArgSlot {
    /** Unique slot name within its owning [SealedCommandTemplate]. */
    public val name: String

    /** Binds a runtime value to this slot for typed [SealedProcessSpawner.spawn] invocations. */
    public class BoundArg internal constructor(
        public val slotName: String,
        public val rawValue: String,
    ) {
        override fun equals(other: Any?): Boolean = this === other || (other is BoundArg && slotName == other.slotName && rawValue == other.rawValue)

        override fun hashCode(): Int = Objects.hash(slotName, rawValue)

        override fun toString(): String = "BoundArg(slotName=$slotName)"
    }

    /** Restricts the argument value to one of the finite pre-declared literals in [allowed]. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class EnumChoice(
        public override val name: String,
        allowed: Set<String>,
    ) : ArgSlot {
        public val allowed: Set<String> = allowed.toSet()

        /** Binds [value] to this enum slot, validating membership eagerly. */
        public fun bind(value: String): BoundArg {
            require(value in allowed) { "Value for EnumChoice '$name' is not in allowed set" }
            return BoundArg(name, value)
        }

        init {
            validateSlotName(name)
            require(this.allowed.isNotEmpty()) { "EnumChoice '$name' allowed set must not be empty" }
            for (choice in this.allowed) {
                require(choice.isNotEmpty()) { "EnumChoice '$name' must not contain empty values" }
                requireNoControlOrNul(choice, "EnumChoice '$name' value")
            }
        }

        override fun equals(other: Any?): Boolean = this === other || (other is EnumChoice && name == other.name && allowed == other.allowed)

        override fun hashCode(): Int = Objects.hash(name, allowed)

        override fun toString(): String = "EnumChoice(name=$name, allowedSize=${allowed.size})"
    }

    /** Restricts the argument value to a canonical base-10 integer in `[min, max]`. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class BoundedInt(
        public override val name: String,
        public val min: Long,
        public val max: Long,
    ) : ArgSlot {
        init {
            validateSlotName(name)
            require(min <= max) { "BoundedInt '$name' requires min ($min) <= max ($max)" }
        }

        /** Binds [value] to this integer slot, validating bounds eagerly. */
        public fun bind(value: Long): BoundArg {
            require(value in min..max) { "Value $value for BoundedInt '$name' out of range [$min, $max]" }
            return BoundArg(name, value.toString())
        }

        override fun equals(other: Any?): Boolean = this === other || (other is BoundedInt && name == other.name && min == other.min && max == other.max)

        override fun hashCode(): Int = Objects.hash(name, min, max)

        override fun toString(): String = "BoundedInt(name=$name, min=$min, max=$max)"
    }

    /**
     * Restricts the argument value to a safe non-flag token matching [pattern] within [maxLength].
     *
     * Rejects NUL bytes, ASCII control characters, leading `-` or `@`, `/`, `\`, `..`, and `:`.
     */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class Token
        @JvmOverloads
        constructor(
        public override val name: String,
        public val pattern: String,
        public val maxLength: Int = DEFAULT_MAX_LENGTH,
    ) : ArgSlot {
        init {
            validateSlotName(name)
            require(pattern.isNotEmpty()) { "Token '$name' pattern must not be empty" }
            requireNoControlOrNul(pattern, "Token '$name' pattern")
            require(maxLength in 1..MAX_ALLOWED_LENGTH) {
                "Token '$name' maxLength ($maxLength) must be in 1..$MAX_ALLOWED_LENGTH"
            }
            val _ = Regex(pattern)
        }

        /** Binds [value] to this token slot. */
        public fun bind(value: String): BoundArg {
            require(value.length <= maxLength) { "Value for Token '$name' exceeds maxLength=$maxLength" }
            requireNoControlOrNul(value, "Token '$name' value")
            return BoundArg(name, value)
        }

        override fun equals(other: Any?): Boolean =
            this === other ||
                (other is Token && name == other.name && pattern == other.pattern && maxLength == other.maxLength)

        override fun hashCode(): Int = Objects.hash(name, pattern, maxLength)

        override fun toString(): String = "Token(name=$name, maxLength=$maxLength)"

        internal companion object {
            const val DEFAULT_MAX_LENGTH: Int = 256
            const val MAX_ALLOWED_LENGTH: Int = 4096
        }
    }

    /**
     * Restricts the argument value to a relative path resolved safely inside [root] via
     * `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
     */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class ScopedPath
        @JvmOverloads
        constructor(
        public override val name: String,
        public val root: Path,
        public val writable: Boolean = false,
    ) : ArgSlot {
        init {
            validateSlotName(name)
            val raw = root.toString()
            requireNoControlOrNul(raw, "ScopedPath '$name' root")
            require(root.isAbsolute) { "ScopedPath '$name' root must be absolute: $root" }
            require(root.normalize() != ROOT_PATH) { "ScopedPath '$name' root cannot be '/'" }
        }

        /** Binds a relative path string to this scoped path slot. */
        public fun bind(relativePath: String): BoundArg {
            require(relativePath.isNotEmpty()) { "Relative path for ScopedPath '$name' must not be empty" }
            requireNoControlOrNul(relativePath, "ScopedPath '$name' value")
            return BoundArg(name, relativePath)
        }

        override fun equals(other: Any?): Boolean =
            this === other ||
                (other is ScopedPath && name == other.name && root == other.root && writable == other.writable)

        override fun hashCode(): Int = Objects.hash(name, root, writable)

        override fun toString(): String = "ScopedPath(name=$name, root=$root, writable=$writable)"
    }

    /** Java-friendly static factories for [ArgSlot]. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public companion object {
        private val SLOT_NAME_REGEX = Regex("^[A-Za-z0-9_.-]{1,64}$")
        private val ROOT_PATH: Path = Path.of("/")

        @JvmStatic
        public fun enumChoice(
            name: String,
            allowed: Set<String>,
        ): EnumChoice = EnumChoice(name, allowed)

        @JvmStatic
        public fun boundedInt(
            name: String,
            min: Long,
            max: Long,
        ): BoundedInt = BoundedInt(name, min, max)

        @JvmStatic
        public fun token(
            name: String,
            pattern: String,
        ): Token = Token(name, pattern)

        @JvmStatic
        public fun token(
            name: String,
            pattern: String,
            maxLength: Int,
        ): Token = Token(name, pattern, maxLength)

        @JvmStatic
        @JvmOverloads
        public fun scopedPath(
            name: String,
            root: Path,
            writable: Boolean = false,
        ): ScopedPath = ScopedPath(name, root, writable)

        internal fun validateSlotName(name: String) {
            require(SLOT_NAME_REGEX.matches(name)) {
                "Slot name must match [A-Za-z0-9_.-]{1,64}: '$name'"
            }
        }

        internal fun requireNoControlOrNul(
            value: String,
            label: String,
        ) {
            for (ch in value) {
                val code = ch.code
                require(code != 0 && code >= ASCII_PRINTABLE_MIN && code != ASCII_DEL) {
                    "$label contains invalid control or NUL character"
                }
            }
        }

        private const val ASCII_PRINTABLE_MIN = 0x20
        private const val ASCII_DEL = 0x7F
    }
}
