package dev.mazewall.sbob.maven.internal;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Locale;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Fail-closed archive extractor for self-contained {@code sbob-cli} {@code .tar.gz} and {@code .zip} distributions.
 */
public final class SbobArchiveExtractor {
    public static final int MAX_ENTRIES = 10_000;
    public static final long MAX_TOTAL_BYTES = 512L * 1024L * 1024L;

    private static final int TAR_BLOCK_SIZE = 512;
    private static final int TAR_NAME_OFFSET = 0;
    private static final int TAR_NAME_LEN = 100;
    private static final int TAR_SIZE_OFFSET = 124;
    private static final int TAR_SIZE_LEN = 12;
    private static final int TAR_CHECKSUM_OFFSET = 148;
    private static final int TAR_CHECKSUM_LEN = 8;
    private static final int TAR_TYPEFLAG_OFFSET = 156;
    private static final int TAR_PREFIX_OFFSET = 345;
    private static final int TAR_PREFIX_LEN = 155;
    private static final int MAX_TAR_LONG_NAME_BYTES = 16 * 1024;
    private static final int MAX_PAX_HEADER_BYTES = 64 * 1024;
    private static final int COPY_BUFFER_SIZE = 8192;

    private static final Set<PosixFilePermission> EXEC_PERMISSIONS = PosixFilePermissions.fromString("rwxr-xr-x");
    private static final Set<PosixFilePermission> NON_EXEC_PERMISSIONS = PosixFilePermissions.fromString("rw-r--r--");

    private final int maxEntries;
    private final long maxTotalBytes;

    public SbobArchiveExtractor() {
        this(MAX_ENTRIES, MAX_TOTAL_BYTES);
    }

    public SbobArchiveExtractor(int maxEntries, long maxTotalBytes) {
        if (maxEntries <= 0 || maxTotalBytes <= 0L) {
            throw new IllegalArgumentException("Archive limits must be positive");
        }
        this.maxEntries = maxEntries;
        this.maxTotalBytes = maxTotalBytes;
    }

    /**
     * Extracts a {@code .zip}, {@code .tar.gz}, or {@code .tgz} archive into {@code destDir}.
     */
    public void extract(Path archiveFile, Path destDir) throws IOException {
        if (archiveFile == null || destDir == null) {
            throw new IllegalArgumentException("Archive path and destination directory are required");
        }
        if (Files.isSymbolicLink(archiveFile) || !Files.isRegularFile(archiveFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("CLI archive must be a regular non-symlink file: " + archiveFile);
        }
        if (Files.isSymbolicLink(destDir)) {
            throw new IOException("Refusing extraction into symlinked destination directory: " + destDir);
        }
        if (Files.exists(destDir, LinkOption.NOFOLLOW_LINKS)
                && !Files.isDirectory(destDir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Extraction destination is not a directory: " + destDir);
        }
        Files.createDirectories(destDir);
        if (Files.isSymbolicLink(destDir) || !Files.isDirectory(destDir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Refusing extraction into non-directory or symlinked destination: " + destDir);
        }
        Path destRoot = destDir.toRealPath();
        String lowerName = archiveFile.getFileName().toString().toLowerCase(Locale.ROOT);
        if (lowerName.endsWith(".zip")) {
            extractZip(archiveFile, destRoot);
        } else if (lowerName.endsWith(".tar.gz") || lowerName.endsWith(".tgz")) {
            extractTarGz(archiveFile, destRoot);
        } else {
            throw new IOException("Unsupported CLI archive format: " + archiveFile.getFileName());
        }
    }

    private void extractZip(Path archiveFile, Path destRoot) throws IOException {
        int entries = 0;
        long totalBytes = 0L;
        byte[] buffer = new byte[COPY_BUFFER_SIZE];
        try (InputStream raw = Files.newInputStream(archiveFile, LinkOption.NOFOLLOW_LINKS);
                ZipInputStream zis = new ZipInputStream(new BufferedInputStream(raw))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                entries = incrementAndCheckEntries(entries);
                String entryName = entry.getName();
                ResolvedEntry resolved = resolveSafeEntry(destRoot, entryName);
                if (resolved == null) {
                    zis.closeEntry();
                    continue;
                }
                if (entry.isDirectory()) {
                    ensureSafeDirectoryChain(destRoot, resolved.absolutePath());
                } else {
                    ensureSafeDirectoryChain(destRoot, resolved.absolutePath().getParent());
                    totalBytes = copyStreamBounded(zis, resolved.absolutePath(), Long.MAX_VALUE, totalBytes, buffer);
                    applyPosixPermissions(resolved.relativePath(), resolved.absolutePath());
                }
                zis.closeEntry();
            }
        }
    }

    private void extractTarGz(Path archiveFile, Path destRoot) throws IOException {
        int entries = 0;
        long totalBytes = 0L;
        byte[] header = new byte[TAR_BLOCK_SIZE];
        byte[] buffer = new byte[COPY_BUFFER_SIZE];
        String pendingLongName = null;
        String pendingPaxPath = null;
        try (InputStream raw = Files.newInputStream(archiveFile, LinkOption.NOFOLLOW_LINKS);
                GZIPInputStream gzis = new GZIPInputStream(new BufferedInputStream(raw))) {
            while (readTarHeader(gzis, header)) {
                if (isAllZero(header)) {
                    break;
                }
                verifyTarChecksum(header);
                byte typeFlag = header[TAR_TYPEFLAG_OFFSET];
                long size = parseTarSize(header);
                entries = incrementAndCheckEntries(entries);
                if (typeFlag == 'L') {
                    totalBytes = addAndCheckTotalBytes(totalBytes, size);
                    pendingLongName = decodeNullTrimmedUtf8(
                            readBoundedMetadataBytes(gzis, size, MAX_TAR_LONG_NAME_BYTES, "GNU LongName"));
                    skipTarPadding(gzis, size);
                    continue;
                }
                if (typeFlag == 'x') {
                    totalBytes = addAndCheckTotalBytes(totalBytes, size);
                    byte[] paxPayload = readBoundedMetadataBytes(gzis, size, MAX_PAX_HEADER_BYTES, "PAX header");
                    String parsedPaxPath = parsePaxPath(paxPayload);
                    if (parsedPaxPath != null) {
                        pendingPaxPath = parsedPaxPath;
                    }
                    skipTarPadding(gzis, size);
                    continue;
                }
                if (typeFlag == 'g') {
                    totalBytes = addAndCheckTotalBytes(totalBytes, size);
                    readBoundedMetadataBytes(gzis, size, MAX_PAX_HEADER_BYTES, "global PAX header");
                    skipTarPadding(gzis, size);
                    continue;
                }
                String rawName = selectTarEntryName(header, pendingPaxPath, pendingLongName);
                pendingPaxPath = null;
                pendingLongName = null;
                if (typeFlag == '1' || typeFlag == '2') {
                    throw new IOException("Refusing link entry in tar archive: " + rawName);
                }
                if (typeFlag != '0' && typeFlag != 0 && typeFlag != '5') {
                    throw new IOException("Refusing unsupported tar entry type '" + (char) typeFlag + "': " + rawName);
                }
                ResolvedEntry resolved = resolveSafeEntry(destRoot, rawName);
                if (typeFlag == '5') {
                    totalBytes = addAndCheckTotalBytes(totalBytes, size);
                    if (resolved != null) {
                        ensureSafeDirectoryChain(destRoot, resolved.absolutePath());
                    }
                    skipExactBytes(gzis, size);
                    skipTarPadding(gzis, size);
                } else {
                    if (resolved == null) {
                        throw new IOException("Invalid regular file path in tar archive: " + rawName);
                    }
                    ensureSafeDirectoryChain(destRoot, resolved.absolutePath().getParent());
                    totalBytes = copyStreamBounded(gzis, resolved.absolutePath(), size, totalBytes, buffer);
                    skipTarPadding(gzis, size);
                    applyPosixPermissions(resolved.relativePath(), resolved.absolutePath());
                }
            }
        }
    }

    private int incrementAndCheckEntries(int current) throws IOException {
        int next = current + 1;
        if (next > maxEntries) {
            throw new IOException("Archive exceeds maximum entry count limit (" + maxEntries + ")");
        }
        return next;
    }

    private long addAndCheckTotalBytes(long totalSoFar, long added) throws IOException {
        if (added < 0L || added > maxTotalBytes - totalSoFar) {
            throw new IOException("Archive exceeds maximum extracted byte limit (" + maxTotalBytes + ")");
        }
        return totalSoFar + added;
    }

    private long copyStreamBounded(
            InputStream input,
            Path destination,
            long exactOrMaxBytes,
            long totalSoFar,
            byte[] buffer) throws IOException {
        if (Files.isSymbolicLink(destination)) {
            throw new IOException("Refusing extraction over symbolic link: " + destination);
        }
        if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)
                && !Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Refusing extraction over non-regular file: " + destination);
        }
        long total = totalSoFar;
        long remaining = exactOrMaxBytes;
        try (OutputStream out = Files.newOutputStream(
                destination,
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS)) {
            while (remaining > 0L) {
                int toRead = (int) Math.min(buffer.length, remaining);
                int read = input.read(buffer, 0, toRead);
                if (read < 0) {
                    if (exactOrMaxBytes != Long.MAX_VALUE) {
                        throw new EOFException("Unexpected end of tar entry while extracting " + destination.getFileName());
                    }
                    break;
                }
                total += read;
                if (total > maxTotalBytes) {
                    throw new IOException("Archive exceeds maximum extracted byte limit (" + maxTotalBytes + ")");
                }
                out.write(buffer, 0, read);
                if (exactOrMaxBytes != Long.MAX_VALUE) {
                    remaining -= read;
                }
            }
        }
        return total;
    }

    private static boolean readTarHeader(InputStream input, byte[] header) throws IOException {
        int offset = 0;
        while (offset < header.length) {
            int read = input.read(header, offset, header.length - offset);
            if (read < 0) {
                if (offset == 0) {
                    return false;
                }
                throw new EOFException("Truncated tar header block");
            }
            offset += read;
        }
        return true;
    }

    private static boolean isAllZero(byte[] block) {
        for (byte b : block) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static void verifyTarChecksum(byte[] header) throws IOException {
        long stored = parseTarOctal(header, TAR_CHECKSUM_OFFSET, TAR_CHECKSUM_LEN, "checksum");
        long computed = 0L;
        for (int i = 0; i < header.length; i++) {
            if (i >= TAR_CHECKSUM_OFFSET && i < TAR_CHECKSUM_OFFSET + TAR_CHECKSUM_LEN) {
                computed += ' ';
            } else {
                computed += header[i] & 0xFF;
            }
        }
        if (stored != computed) {
            throw new IOException("Invalid tar header checksum (stored=" + stored + ", computed=" + computed + ")");
        }
    }

    private static long parseTarSize(byte[] header) throws IOException {
        return parseTarOctal(header, TAR_SIZE_OFFSET, TAR_SIZE_LEN, "size");
    }

    private static long parseTarOctal(byte[] header, int offset, int length, String fieldName) throws IOException {
        int end = offset + length;
        int start = offset;
        while (start < end && (header[start] == ' ' || header[start] == 0)) {
            start++;
        }
        if (start == end) {
            return 0L;
        }
        long value = 0L;
        for (int i = start; i < end; i++) {
            byte b = header[i];
            if (b == 0 || b == ' ') {
                break;
            }
            if (b < '0' || b > '7') {
                throw new IOException("Invalid octal tar " + fieldName + " field");
            }
            if (value > (Long.MAX_VALUE >>> 3)) {
                throw new IOException("Overflow in tar " + fieldName + " field");
            }
            value = (value << 3) + (b - '0');
        }
        return value;
    }

    private static String selectTarEntryName(byte[] header, String pendingPaxPath, String pendingLongName) {
        if (pendingPaxPath != null && !pendingPaxPath.isEmpty()) {
            return pendingPaxPath;
        }
        if (pendingLongName != null && !pendingLongName.isEmpty()) {
            return pendingLongName;
        }
        String name = extractNullTerminatedString(header, TAR_NAME_OFFSET, TAR_NAME_LEN);
        String prefix = extractNullTerminatedString(header, TAR_PREFIX_OFFSET, TAR_PREFIX_LEN);
        return prefix.isEmpty() ? name : prefix + "/" + name;
    }

    private static String extractNullTerminatedString(byte[] bytes, int offset, int maxLen) {
        int end = offset;
        int limit = offset + maxLen;
        while (end < limit && bytes[end] != 0) {
            end++;
        }
        return new String(bytes, offset, end - offset, StandardCharsets.UTF_8);
    }

    private static byte[] readBoundedMetadataBytes(InputStream input, long size, int maxBytes, String label)
            throws IOException {
        if (size < 0L || size > maxBytes) {
            throw new IOException("Tar " + label + " size exceeds limit (" + maxBytes + " bytes): " + size);
        }
        int expected = (int) size;
        ByteArrayOutputStream out = new ByteArrayOutputStream(expected);
        byte[] chunk = new byte[Math.min(expected, COPY_BUFFER_SIZE)];
        int remaining = expected;
        while (remaining > 0) {
            int read = input.read(chunk, 0, Math.min(chunk.length, remaining));
            if (read < 0) {
                throw new EOFException("Truncated tar " + label);
            }
            out.write(chunk, 0, read);
            remaining -= read;
        }
        return out.toByteArray();
    }

    private static String decodeNullTrimmedUtf8(byte[] data) {
        int len = data.length;
        while (len > 0 && data[len - 1] == 0) {
            len--;
        }
        return new String(data, 0, len, StandardCharsets.UTF_8);
    }

    private static String parsePaxPath(byte[] paxBytes) throws IOException {
        int idx = 0;
        String lastPath = null;
        while (idx < paxBytes.length) {
            int space = idx;
            while (space < paxBytes.length && paxBytes[space] != ' ') {
                byte b = paxBytes[space];
                if (b < '0' || b > '9') {
                    throw new IOException("Invalid length prefix in PAX header");
                }
                space++;
            }
            if (space == idx || space >= paxBytes.length) {
                throw new IOException("Malformed PAX header record");
            }
            int recordLen;
            try {
                recordLen = Integer.parseInt(new String(paxBytes, idx, space - idx, StandardCharsets.US_ASCII));
            } catch (NumberFormatException ex) {
                throw new IOException("Overflow in PAX header record length", ex);
            }
            int recordEnd = idx + recordLen;
            if (recordLen <= (space - idx) + 1 || recordEnd <= idx || recordEnd > paxBytes.length) {
                throw new IOException("Out-of-bounds PAX header record length: " + recordLen);
            }
            if (paxBytes[recordEnd - 1] != '\n') {
                throw new IOException("PAX header record missing trailing newline");
            }
            int payloadStart = space + 1;
            int payloadLen = (recordEnd - 1) - payloadStart;
            String record = new String(paxBytes, payloadStart, payloadLen, StandardCharsets.UTF_8);
            if (record.startsWith("path=")) {
                lastPath = record.substring("path=".length());
            }
            idx = recordEnd;
        }
        return lastPath;
    }

    private static void skipTarPadding(InputStream input, long entrySize) throws IOException {
        long remainder = entrySize % TAR_BLOCK_SIZE;
        if (remainder != 0L) {
            skipExactBytes(input, TAR_BLOCK_SIZE - remainder);
        }
    }

    private static void skipExactBytes(InputStream input, long count) throws IOException {
        long remaining = count;
        byte[] discard = new byte[COPY_BUFFER_SIZE];
        while (remaining > 0L) {
            int read = input.read(discard, 0, (int) Math.min(discard.length, remaining));
            if (read < 0) {
                throw new EOFException("Truncated tar stream while skipping entry data");
            }
            remaining -= read;
        }
    }

    private static ResolvedEntry resolveSafeEntry(Path destRoot, String rawName) throws IOException {
        if (rawName == null || rawName.isEmpty() || rawName.indexOf('\0') >= 0) {
            throw new IOException("Invalid archive entry name");
        }
        if (rawName.startsWith("/") || rawName.startsWith("\\")) {
            throw new IOException("Refusing absolute archive entry path: " + rawName);
        }
        String normalized = rawName.replace('\\', '/');
        if (normalized.length() >= 2 && Character.isLetter(normalized.charAt(0)) && normalized.charAt(1) == ':') {
            throw new IOException("Refusing drive-qualified archive entry path: " + rawName);
        }
        StringBuilder relBuilder = new StringBuilder(normalized.length());
        String[] parts = normalized.split("/");
        for (String part : parts) {
            if (part.isEmpty() || ".".equals(part)) {
                continue;
            }
            if ("..".equals(part) || part.indexOf(':') >= 0) {
                throw new IOException("Refusing unsafe archive entry path: " + rawName);
            }
            if (relBuilder.length() > 0) {
                relBuilder.append('/');
            }
            relBuilder.append(part);
        }
        if (relBuilder.length() == 0) {
            return null;
        }
        String relativePath = relBuilder.toString();
        Path resolved = destRoot.resolve(relativePath).normalize();
        if (!resolved.startsWith(destRoot) || resolved.equals(destRoot)) {
            throw new IOException("Refusing path-traversal archive entry: " + rawName);
        }
        return new ResolvedEntry(relativePath, resolved);
    }

    private static void ensureSafeDirectoryChain(Path destRoot, Path targetDir) throws IOException {
        if (targetDir == null || targetDir.equals(destRoot)) {
            return;
        }
        Path current = destRoot;
        for (Path segment : destRoot.relativize(targetDir)) {
            current = current.resolve(segment);
            if (Files.isSymbolicLink(current)) {
                throw new IOException("Refusing extraction through symlinked directory: " + current);
            }
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                Files.createDirectory(current);
            } else if (!Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Refusing extraction through non-directory path: " + current);
            }
        }
    }

    private static void applyPosixPermissions(String relativePath, Path target) throws IOException {
        PosixFileAttributeView view = Files.getFileAttributeView(target, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            return;
        }
        if (isWindowsBatchInBin(relativePath)) {
            view.setPermissions(NON_EXEC_PERMISSIONS);
        } else if (isExecutableRuntimeEntry(relativePath)) {
            view.setPermissions(EXEC_PERMISSIONS);
        }
    }

    private static boolean isWindowsBatchInBin(String relativePath) {
        String lower = relativePath.toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".bat")) {
            return false;
        }
        String[] parts = relativePath.split("/");
        return parts.length >= 2 && "bin".equals(parts[parts.length - 2]);
    }

    private static boolean isExecutableRuntimeEntry(String relativePath) {
        String[] parts = relativePath.split("/");
        if (parts.length < 2) {
            return false;
        }
        String parent = parts[parts.length - 2];
        String name = parts[parts.length - 1];
        return "bin".equals(parent) || ("lib".equals(parent) && "jspawnhelper".equals(name));
    }

    private record ResolvedEntry(String relativePath, Path absolutePath) {}
}
