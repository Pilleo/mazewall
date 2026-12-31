package dev.mazewall.enforcer.api

/** Marks experimental Mazewall APIs prior to stabilization. */
@RequiresOptIn(level = RequiresOptIn.Level.ERROR, message = "Experimental Mazewall API")
@Retention(AnnotationRetention.BINARY)
public annotation class MazewallExperimental
