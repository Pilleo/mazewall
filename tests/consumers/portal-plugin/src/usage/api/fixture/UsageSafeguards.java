package fixture;

public interface UsageSafeguards {
    Observation observe(Context context);

    record Context(String correlation, boolean authorized, byte[] input) {}

    record Observation(long pid, String correlation, boolean authorized, byte[] input,
                       String staticMarker, String threadMarker, int calls, int constructions) {}

    final class Markers {
        public static String process = "worker-default";
        public static final ThreadLocal<String> THREAD = ThreadLocal.withInitial(() -> "worker-thread-default");

        private Markers() {}
    }
}
