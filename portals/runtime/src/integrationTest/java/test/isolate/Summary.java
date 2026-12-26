package test.isolate;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public record Summary(
    Mode mode,
    UUID id,
    Instant at,
    BigDecimal amount,
    List<String> items,
    Map<String, Integer> counts
) {}
