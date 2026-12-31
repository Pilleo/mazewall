// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Generates a zero-reflection static {@code PortalNativeDispatcher} and {@code main(String[])}
 * entrypoint for Path A GraalVM Native Image portal workers at {@code javac} time.
 *
 * <p>Apply directly to the service implementation class (leaving {@link #implementation()} at its
 * default {@code Void.class}), or apply to a lightweight Java binding class referencing a
 * separately compiled Java or Kotlin implementation via {@link #implementation()}.
 *
 * <p>The generated class is emitted in the annotated type's package and passes its compile-time
 * {@code SCHEMA_FINGERPRINT} constant to {@code PortalNativeWorker.run(args, SCHEMA_FINGERPRINT,
 * dispatcher)} so host-to-binary schema drift fails closed before containment.
 */
@Documented
@Retention(RetentionPolicy.CLASS)
@Target(ElementType.TYPE)
public @interface PortalNativeEntrypoint {
    /** Public top-level or static nested portal contract interface. */
    Class<?> contract();

    /**
     * Concrete non-generic implementation class with an accessible no-arg constructor implementing
     * {@link #contract()}. Defaults to {@link Void}, which selects the annotated type itself.
     */
    Class<?> implementation() default Void.class;

    /**
     * Simple name of the generated entrypoint class in the annotated type's package. When empty,
     * defaults to {@code <ContractSimpleName>NativeWorkerMain} (joining enclosing simple names for
     * nested contracts).
     */
    String className() default "";
}
