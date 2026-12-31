package dev.mazewall.platform

/**
 * Root runtime exception for Mazewall containment, profiling, portal, and native boundary failures.
 *
 * Callers in Java and Kotlin can catch [MazewallException] to separate Mazewall framework and
 * containment failures from application-level exceptions.
 */
public open class MazewallException
    @JvmOverloads
    constructor(
        message: String? = null,
        cause: Throwable? = null,
    ) : RuntimeException(message, cause)
