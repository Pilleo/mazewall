package dev.mazewall.sbob.micronaut.internal;

import io.micronaut.aop.Around;
import io.micronaut.aop.InterceptorBinding;
import io.micronaut.aop.InterceptorKind;
import io.micronaut.core.annotation.AnnotationValue;
import io.micronaut.inject.annotation.NamedAnnotationMapper;
import io.micronaut.inject.visitor.VisitorContext;
import java.lang.annotation.Annotation;
import java.util.ArrayList;
import java.util.List;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Compile-time Micronaut {@link NamedAnnotationMapper} binding {@code @SbobScope} to {@link Around}
 * AOP interception without requiring runtime reflection or modifying {@code sbob-annotations}.
 */
public final class SbobScopeAnnotationMapper implements NamedAnnotationMapper {
    private static final String SBOB_SCOPE_NAME = "dev.mazewall.sbob.annotations.SbobScope";
    private static final String SBOB_SCOPE_METADATA_NAME =
            "dev.mazewall.sbob.micronaut.internal.SbobScopeMetadata";

    /** Creates the compile-time mapper for {@code @SbobScope}. */
    public SbobScopeAnnotationMapper() {}

    @Override
    public String getName() {
        return SBOB_SCOPE_NAME;
    }

    @Override
    public List<AnnotationValue<?>> map(
            AnnotationValue<Annotation> annotation,
            VisitorContext visitorContext) {
        List<AnnotationValue<?>> mapped = new ArrayList<>(3);
        mapped.add(AnnotationValue.builder(Around.class).build());
        mapped.add(
                AnnotationValue.builder(InterceptorBinding.class)
                        .value(SBOB_SCOPE_NAME)
                        .member("kind", InterceptorKind.AROUND)
                        .build());
        annotation
                .stringValue("id")
                .map(String::trim)
                .filter(id -> !id.isEmpty())
                .ifPresent(
                        id ->
                                mapped.add(
                                        AnnotationValue.builder(SBOB_SCOPE_METADATA_NAME)
                                                .member("id", id)
                                                .build()));
        return mapped;
    }
}
