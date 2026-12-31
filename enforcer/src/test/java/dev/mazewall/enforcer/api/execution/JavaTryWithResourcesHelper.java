package dev.mazewall.enforcer.api.execution;

/** Static Java try-with-resources helper replacing runtime javac compilation in tests. */
public final class JavaTryWithResourcesHelper {
    private JavaTryWithResourcesHelper() {
    }

    public static void runThrowing(AutoCloseable resource, RuntimeException failure) throws Exception {
        try (resource) {
            throw failure;
        }
    }

    public static void runAction(AutoCloseable resource, Runnable action) throws Exception {
        try (resource) {
            action.run();
        }
    }
}
