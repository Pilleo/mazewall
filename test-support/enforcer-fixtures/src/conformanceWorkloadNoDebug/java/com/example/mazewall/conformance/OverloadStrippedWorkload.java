package com.example.mazewall.conformance;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Pure-JDK workload compiled with {@code -g:none} (no line-number table) to verify
 * overload disambiguation (S4b) when bytecode debug information is stripped.
 */
public final class OverloadStrippedWorkload {
    private OverloadStrippedWorkload() {}

    public static void runStripped(Path p) throws IOException {
        openStripped(p);
        openStripped(p, 1);
    }

    public static String openStripped(Path p) throws IOException {
        return readChannel(p);
    }

    public static String openStripped(Path p, int tag) throws IOException {
        if (tag < 0) {
            throw new IllegalArgumentException("tag must be non-negative: " + tag);
        }
        return readChannel(p);
    }

    private static String readChannel(Path p) throws IOException {
        try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) {
            ByteBuffer buf = ByteBuffer.allocate((int) Math.min(Math.max(ch.size(), 1L), 65536L));
            ch.read(buf);
            buf.flip();
            return StandardCharsets.UTF_8.decode(buf).toString();
        }
    }
}
