package dev.mazewall.portal

/**
 * Codegen-free handler instantiated inside a pre-exec Landlock + Seccomp portal worker
 * after kernel containment is installed. Implementations must be public, concrete,
 * top-level or static-nested classes with a public no-argument constructor.
 */
public fun interface RawPortalHandler {
    public fun handle(
        toolId: String,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
    ): ByteArray
}
