package io.mazewall.sbob.annotations;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.junit.jupiter.api.Test;

class SbobAnnotationsTest {
    @Test
    void annotationsDeclareClassRetentionAndExpectedTargets() {
        Retention refRetention = SbobReflectiveCaller.class.getAnnotation(Retention.class);
        Target refTarget = SbobReflectiveCaller.class.getAnnotation(Target.class);
        assertEquals(RetentionPolicy.CLASS, refRetention.value());
        assertArrayEquals(new ElementType[] {ElementType.METHOD, ElementType.CONSTRUCTOR}, refTarget.value());

        Retention scopeRetention = SbobScope.class.getAnnotation(Retention.class);
        Target scopeTarget = SbobScope.class.getAnnotation(Target.class);
        assertEquals(RetentionPolicy.CLASS, scopeRetention.value());
        assertArrayEquals(new ElementType[] {ElementType.METHOD}, scopeTarget.value());
    }
}
