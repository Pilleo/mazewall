package demo.portal.parser;

/**
 * Immutable summary returned across the Portal boundary after parsing an image payload
 * inside the isolated worker JVM.
 */
public record ParsedDocument(
        String format,
        int width,
        int height,
        String sha256Hex,
        long scratchBytesWritten) {}
