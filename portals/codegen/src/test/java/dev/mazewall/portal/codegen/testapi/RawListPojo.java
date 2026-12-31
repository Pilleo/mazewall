package dev.mazewall.portal.codegen.testapi;

import java.util.List;

public final class RawListPojo {
    private final List<String> items;

    public RawListPojo(List<String> items) {
        this.items = items;
    }

    // SUPPRESSION-RATIONALE: [type-erasure-proof] Negative-control Java fixture intentionally returns raw List for BoundaryTypes rejection test.
    @SuppressWarnings("rawtypes")
    public List getItems() {
        return items;
    }
}
