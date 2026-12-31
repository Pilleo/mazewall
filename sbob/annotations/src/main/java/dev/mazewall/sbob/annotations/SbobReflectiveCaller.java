package dev.mazewall.sbob.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Binds a method or constructor that performs non-constant reflective class lookup
 * (for example {@code Class.forName(name)}) to a closed set of allowed target classes.
 *
 * <p>Uses {@link RetentionPolicy#CLASS} so static bytecode analyzers read it directly from
 * compiled classfiles without imposing any runtime reflection or dependency footprint.
 */
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.METHOD, ElementType.CONSTRUCTOR})
public @interface SbobReflectiveCaller {
    /**
     * Exact compiled target classes permitted at this call site.
     */
    Class<?>[] allowedTargets();

    /**
     * Human-readable security justification for binding these targets.
     */
    String reason() default "";
}
