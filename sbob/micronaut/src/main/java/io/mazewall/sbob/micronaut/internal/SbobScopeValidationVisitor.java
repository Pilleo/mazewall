package io.mazewall.sbob.micronaut.internal;

import io.micronaut.annotation.processing.visitor.ElementProvider;
import io.micronaut.inject.ast.MethodElement;
import io.micronaut.inject.visitor.TypeElementVisitor;
import io.micronaut.inject.visitor.VisitorContext;
import javax.lang.model.element.AnnotationMirror;
import javax.lang.model.element.Element;
import javax.lang.model.element.TypeElement;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Compile-time Micronaut {@link TypeElementVisitor} rejecting direct {@link SbobScopeMetadata}
 * spoofing and {@code @SbobScope} declarations that Micronaut AOP cannot intercept at runtime
 * ({@code private}, {@code final}, or {@code static} methods, or methods in {@code final} classes).
 */
public final class SbobScopeValidationVisitor implements TypeElementVisitor<Object, Object> {
    private static final String SBOB_SCOPE_NAME = "io.mazewall.sbob.annotations.SbobScope";
    private static final String SBOB_SCOPE_METADATA_NAME =
            "io.mazewall.sbob.micronaut.internal.SbobScopeMetadata";

    /** Creates the compile-time {@code @SbobScope} validation visitor. */
    public SbobScopeValidationVisitor() {}

    @Override
    public VisitorKind getVisitorKind() {
        return VisitorKind.ISOLATING;
    }

    @Override
    public void visitMethod(MethodElement element, VisitorContext context) {
        if (hasDirectMetadataAnnotation(element)) {
            context.fail(
                    "@SbobScopeMetadata is internal and cannot be declared directly on method '"
                            + element.getName()
                            + "'",
                    element);
            return;
        }
        if (!element.hasDeclaredAnnotation(SBOB_SCOPE_NAME)) {
            return;
        }
        if (element.isPrivate()) {
            context.fail("@SbobScope cannot be applied to private method '" + element.getName() + "'", element);
        } else if (element.isFinal()) {
            context.fail("@SbobScope cannot be applied to final method '" + element.getName() + "'", element);
        } else if (element.isStatic()) {
            context.fail("@SbobScope cannot be applied to static method '" + element.getName() + "'", element);
        } else if (element.getDeclaringType().isFinal()) {
            context.fail(
                    "@SbobScope cannot be applied to method '"
                            + element.getName()
                            + "' in final class '"
                            + element.getDeclaringType().getName()
                            + "'",
                    element);
        }
    }

    private static boolean hasDirectMetadataAnnotation(MethodElement element) {
        Object nativeType = element.getNativeType();
        Element nativeElement =
                nativeType instanceof Element el
                        ? el
                        : (nativeType instanceof ElementProvider provider ? provider.element() : null);
        if (nativeElement != null) {
            for (AnnotationMirror mirror : nativeElement.getAnnotationMirrors()) {
                if (mirror.getAnnotationType().asElement() instanceof TypeElement typeEl
                        && typeEl.getQualifiedName().contentEquals(SBOB_SCOPE_METADATA_NAME)) {
                    return true;
                }
            }
            return false;
        }
        return !element.hasDeclaredAnnotation(SBOB_SCOPE_NAME)
                && element.hasAnnotation(SBOB_SCOPE_METADATA_NAME);
    }
}
