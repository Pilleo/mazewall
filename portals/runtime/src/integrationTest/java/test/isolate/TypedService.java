package test.isolate;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public interface TypedService {
    void ping();

    String greet(String name, int number);

    byte[] echoBytes(byte[] bytes);

    long combinePrimitives(boolean flag, byte b, short s, long l, float f, double d, char c);

    Summary summarize(
        Mode mode,
        UUID id,
        Instant at,
        BigDecimal amount,
        List<String> items,
        Map<String, Integer> counts
    );

    List<Summary> batch(List<Summary> input);

    String probeContainment(String secretPath);

    void fail(String message);
}
