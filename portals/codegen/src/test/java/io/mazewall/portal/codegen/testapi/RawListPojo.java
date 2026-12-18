package io.mazewall.portal.codegen.testapi;

import java.util.List;

public final class RawListPojo {
    private final List<String> items;

    public RawListPojo(List<String> items) {
        this.items = items;
    }

    @SuppressWarnings("rawtypes")
    public List getItems() {
        return items;
    }
}
