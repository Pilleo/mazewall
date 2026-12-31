package dev.mazewall.platform.function;

/** Java-friendly checked-exception functional interface for void lambdas. */
@FunctionalInterface
public interface ThrowingRunnable {
    void run() throws Exception;
}
