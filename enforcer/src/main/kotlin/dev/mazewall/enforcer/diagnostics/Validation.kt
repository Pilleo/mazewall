package dev.mazewall.enforcer.diagnostics

import dev.mazewall.enforcer.api.Platform

/**
 * Validates that the current thread is not a virtual thread (Loom carrier poisoning protection).
 */
public fun validateNotVirtual() {
    requirePlatformThread()
}

/**
 * Seccomp is bound to the OS thread. Installing from a virtual thread contaminates its
 * carrier for every later virtual task on that carrier.
 *
 * Intentionally enforced at runtime rather than via a compile-time `PlatformThreadProof` token:
 * JVM thread identity cannot be lexically confined, so a capturable token would create false
 * security (see `.agents/CODE_QUALITY.md`).
 */
@JvmOverloads
public fun requirePlatformThread(thread: Thread = Thread.currentThread()) {
    check(!thread.isVirtual) {
        "Cannot install seccomp from a virtual thread: the filter would permanently contaminate " +
            "its carrier and affect unrelated virtual tasks. Use a platform thread, " +
            "ManagedRuntime owned preparation, installOnProcess, or a portal worker."
    }
}

/**
 * Validates that the current environment is suitable for applying thread-scoped
 * sandboxing rules.
 */
public fun validateLinuxAndNotVirtual() {
    Platform.validateLinux()
    validateNotVirtual()
}
