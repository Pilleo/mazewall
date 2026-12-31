package dev.mazewall.portal

/** Requires a direct inbound ReadFd slot to carry this configured grant root. */
@Target(AnnotationTarget.VALUE_PARAMETER)
@Retention(AnnotationRetention.RUNTIME)
public annotation class PortalGrantFrom(
    val root: String,
)
