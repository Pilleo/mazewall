// @ref: docs/architecture/portals.md
package io.mazewall.portal.processor;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a public Java or Kotlin service interface for compile-time validation by
 * {@link PortalContractProcessor} in Maven, Gradle, or Bazel builds.
 */
@Documented
@Retention(RetentionPolicy.CLASS)
@Target(ElementType.TYPE)
public @interface PortalContract {}
