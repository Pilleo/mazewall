package io.mazewall.sbob.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Marks a handler method or enclave entrypoint whose bean-scoped capability subgraph
 * must be sliced into {@code scopedEntrypoints} during static SBoB analysis.
 *
 * <p>This annotation has {@link RetentionPolicy#CLASS} and serves strictly as build-time
 * metadata; there is no automatic Spring AOP interception at runtime. Confined execution
 * must dispatch explicitly via {@code SbobEnclaveDispatcher.execute(id, action)} (or
 * {@code SbobEnclaveRunner.execute(id, action)} outside Spring).
 */
@Retention(RetentionPolicy.CLASS)
@Target(ElementType.METHOD)
public @interface SbobScope {
    /**
     * Optional logical identifier overriding the default JVM method signature key.
     */
    String id() default "";

    /**
     * Optional explicit {@code JVM_EFFECT_*} allowlist ceiling asserted for this enclave.
     */
    String[] allowedEffects() default {};
}
