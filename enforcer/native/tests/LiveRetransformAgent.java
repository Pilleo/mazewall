package dev.mazewall.ffi.internal;

import java.lang.instrument.Instrumentation;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/** External retransformation fixture with synchronous transformer-free premain. */
public final class LiveRetransformAgent {
    private static volatile Instrumentation instrumentation;

    private LiveRetransformAgent() {}

    public static void premain(String args, Instrumentation inst) {
        instrumentation = inst;
    }

    public static final class ControllerHandle {
        private final Thread thread;
        private final AtomicReference<Throwable> failure;

        private ControllerHandle(Thread thread, AtomicReference<Throwable> failure) {
            this.thread = thread;
            this.failure = failure;
        }

        public void await(Duration deadline) throws Throwable {
            Objects.requireNonNull(deadline, "deadline");
            if (!thread.join(deadline)) {
                thread.interrupt();
                throw new IllegalStateException("External retransform controller exceeded " + deadline);
            }
            Throwable error = failure.get();
            if (error != null) {
                throw error;
            }
        }
    }

    public static ControllerHandle startRetransformController(Class<?> target) {
        Objects.requireNonNull(target, "target");
        String name = target.getName();
        if (name.equals("dev.mazewall.ffi.internal.LiveStackBootstrap")
                || name.equals("sun.nio.fs.UnixNativeDispatcher")) {
            throw new IllegalArgumentException("Refusing protected target class: " + name);
        }
        Instrumentation inst = instrumentation;
        if (inst == null || !inst.isModifiableClass(target)) {
            throw new IllegalStateException("External retransformation unavailable for " + name);
        }
        var failure = new AtomicReference<Throwable>();
        Thread controller = Thread.ofPlatform()
                .name("live-retransform-controller")
                .start(() -> {
                    try {
                        inst.retransformClasses(target);
                    } catch (Throwable error) {
                        failure.set(error);
                    }
                });
        return new ControllerHandle(controller, failure);
    }

    public static void retransformOnController(Class<?> target) throws Throwable {
        startRetransformController(target).await(Duration.ofSeconds(10));
    }
}
