package dev.mazewall.sbob.spring

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.FrameworkContribution
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.SbobFrameworkAdapter
import dev.mazewall.sbob.adapters.SpringBootAotFrameworkAdapter as CoreSpringBootAotFrameworkAdapter

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Compatibility delegating wrapper around [CoreSpringBootAotFrameworkAdapter] preserving the
 * `dev.mazewall.sbob.spring.SpringBootAotFrameworkAdapter` public API while offline bytecode
 * extraction lives in `:sbob:adapters`.
 */
public class SpringBootAotFrameworkAdapter : SbobFrameworkAdapter {
    private val delegate = CoreSpringBootAotFrameworkAdapter()

    override val id: String
        get() = delegate.id

    override val priority: Int
        get() = delegate.priority

    override fun matches(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): Boolean = delegate.matches(universe, options)

    override fun preparePreSealEntries(
        entries: MutableMap<String, ByteArray>,
        options: GeneratorOptions,
    ): Unit = delegate.preparePreSealEntries(entries, options)

    override fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean = delegate.isFrameworkGeneratedAppClass(internalName, classfileMajor, classBytes)

    override fun extract(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): FrameworkContribution = delegate.extract(universe, options)

    public companion object {
        public const val ADAPTER_ID: String = CoreSpringBootAotFrameworkAdapter.ADAPTER_ID
        public const val ADAPTER_PRIORITY: Int = CoreSpringBootAotFrameworkAdapter.ADAPTER_PRIORITY
    }
}
