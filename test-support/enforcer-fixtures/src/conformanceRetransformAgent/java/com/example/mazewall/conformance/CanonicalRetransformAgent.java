package com.example.mazewall.conformance;

import java.lang.instrument.Instrumentation;
import java.lang.instrument.UnmodifiableClassException;

/**
 * Minimal {@code -javaagent} JAR supporting S8 class retransformation conformance tests.
 */
public final class CanonicalRetransformAgent {
    private static volatile Instrumentation instrumentation;

    private CanonicalRetransformAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        instrumentation = inst;
    }

    public static void retransform(Class<?> target) throws UnmodifiableClassException {
        Instrumentation inst = instrumentation;
        if (inst == null) {
            throw new IllegalStateException("CanonicalRetransformAgent is not attached via -javaagent");
        }
        inst.retransformClasses(target);
    }
}
