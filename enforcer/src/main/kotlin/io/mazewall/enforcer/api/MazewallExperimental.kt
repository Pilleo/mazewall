package io.mazewall.enforcer.api

/** Marks experimental [MazewallProcess] subprocess sandboxing APIs prior to Preview stabilization. */
@RequiresOptIn(level = RequiresOptIn.Level.ERROR, message = "Experimental MazewallProcess API")
@Retention(AnnotationRetention.BINARY)
public annotation class MazewallExperimental
