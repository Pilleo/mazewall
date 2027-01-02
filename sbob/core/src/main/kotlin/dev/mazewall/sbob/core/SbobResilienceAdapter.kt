package dev.mazewall.sbob.core

import java.lang.classfile.ClassModel

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Optional `ServiceLoader`-discovered SPI contributing framework-specific proxy metadata to the
 * advisory [ResilienceInventory].
 *
 * Implementations are never consumed by policy generation or runtime enforcement.
 */
public interface SbobResilienceAdapter {
    /** Stable unique identifier for this resilience adapter (e.g., `"spring-aot"`). */
    public val id: String

    /**
     * Returns internal JVM class names of beans expected to be wrapped in framework AOP/transaction
     * proxies among [parsedClasses].
     */
    public fun proxyManagedBeanClasses(parsedClasses: Map<String, ClassModel>): Set<String>

    /** Returns the dominant proxy mode hint inferred for [parsedClasses]. */
    public fun aopProxyMode(parsedClasses: Map<String, ClassModel>): ProxyModeHint = ProxyModeHint.CGLIB_OR_UNKNOWN
}
