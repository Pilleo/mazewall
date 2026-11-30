package preview;

import java.io.IOException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public final class ExecProbe {
    public static void verify(Runnable install) throws Exception {
        try (var existingThread = Executors.newSingleThreadExecutor()) {
            existingThread.submit(() -> {
                var child = new ProcessBuilder("/bin/true").start();
                if (!child.waitFor(5, TimeUnit.SECONDS) || child.exitValue() != 0) {
                    throw new AssertionError("baseline child failed");
                }
                return null;
            }).get(10, TimeUnit.SECONDS);
            install.run();
            requireDenied();
            existingThread.submit(() -> {
                requireDenied();
                return null;
            }).get(10, TimeUnit.SECONDS);
            System.out.println("exec denied with EPERM on installing thread and pre-existing thread");
        }
    }

    private static void requireDenied() throws IOException {
        try {
            var child = new ProcessBuilder("/bin/true").start();
            child.destroyForcibly();
            throw new AssertionError("unexpected subprocess");
        } catch (IOException failure) {
            boolean eperm = failure.getMessage().contains("error=1, Operation not permitted")
                || failure.getMessage().contains("error: 1 (Operation not permitted)");
            if (!eperm) {
                throw failure;
            }
        }
    }
}
