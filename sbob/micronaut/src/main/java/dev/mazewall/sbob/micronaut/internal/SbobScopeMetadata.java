package dev.mazewall.sbob.micronaut.internal;

import io.micronaut.core.annotation.Retainable;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Internal {@link Retainable} stereotype emitted by {@link SbobScopeAnnotationMapper} so Micronaut 5
 * preserves the declared {@code @SbobScope(id = ...)} identifier inside compiled bean metadata with
 * zero runtime reflection.
 */
@Retainable
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.METHOD)
public @interface SbobScopeMetadata {
    /** Logical entrypoint identifier copied from {@code @SbobScope(id = ...)}. */
    String id() default "";
}
