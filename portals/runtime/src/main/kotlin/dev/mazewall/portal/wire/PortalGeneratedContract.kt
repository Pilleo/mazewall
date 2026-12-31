package dev.mazewall.portal.wire
import dev.mazewall.platform.lifecycle.MazewallInternal

/** Schema identity carried by a generated host stub or worker dispatcher. */
@MazewallInternal
@Target(AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
public annotation class PortalGeneratedContract(
    public val schemaId: String,
)
