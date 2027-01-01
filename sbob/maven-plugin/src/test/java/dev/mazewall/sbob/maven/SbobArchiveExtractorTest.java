package dev.mazewall.sbob.maven;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.mazewall.sbob.maven.internal.SbobArchiveExtractor;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SbobArchiveExtractorTest {
    @TempDir
    Path tempDir;

    @Test
    void rejectsInvalidLimitsAndInputs() throws IOException {
        assertThrows(IllegalArgumentException.class, () -> new SbobArchiveExtractor(0, 100L));
        assertThrows(IllegalArgumentException.class, () -> new SbobArchiveExtractor(10, 0L));
        SbobArchiveExtractor extractor = new SbobArchiveExtractor();
        assertThrows(IllegalArgumentException.class, () -> extractor.extract(null, tempDir));
        assertThrows(IllegalArgumentException.class, () -> extractor.extract(tempDir, null));

        Path badExt = tempDir.resolve("bundle.rar");
        Files.writeString(badExt, "x");
        assertThrows(IOException.class, () -> extractor.extract(badExt, tempDir.resolve("out")));

        Path link = tempDir.resolve("link.zip");
        Files.createSymbolicLink(link, badExt);
        assertThrows(IOException.class, () -> extractor.extract(link, tempDir.resolve("out2")));
    }

    @Test
    void extractsValidZipAndRestoresPosixBits() throws IOException {
        Path zip = tempDir.resolve("sbob.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("pkg/bin/"));
            zos.closeEntry();
            writeZipEntry(zos, "pkg/bin/sbob", "#!/bin/sh\necho ok\n");
            writeZipEntry(zos, "pkg/bin/sbob.bat", "@echo off\r\n");
            writeZipEntry(zos, "pkg/lib/jspawnhelper", "helper");
            writeZipEntry(zos, "pkg/lib/sbob-cli-all.jar", "jarbytes");
            writeZipEntry(zos, "./", "");
        }
        Path dest = tempDir.resolve("zip-out");
        new SbobArchiveExtractor().extract(zip, dest);
        assertEquals("#!/bin/sh\necho ok\n", Files.readString(dest.resolve("pkg/bin/sbob")));
        assertEquals("jarbytes", Files.readString(dest.resolve("pkg/lib/sbob-cli-all.jar")));
        if (Files.getFileStore(dest).supportsFileAttributeView("posix")) {
            Set<PosixFilePermission> sbobPerms = Files.getPosixFilePermissions(dest.resolve("pkg/bin/sbob"));
            Set<PosixFilePermission> batPerms = Files.getPosixFilePermissions(dest.resolve("pkg/bin/sbob.bat"));
            Set<PosixFilePermission> helperPerms = Files.getPosixFilePermissions(dest.resolve("pkg/lib/jspawnhelper"));
            assertTrue(sbobPerms.contains(PosixFilePermission.OWNER_EXECUTE));
            assertTrue(helperPerms.contains(PosixFilePermission.OWNER_EXECUTE));
            assertFalse(batPerms.contains(PosixFilePermission.OWNER_EXECUTE));
        }
    }

    @Test
    void rejectsUnsafeZipEntriesAndCaps() throws IOException {
        SbobArchiveExtractor extractor = new SbobArchiveExtractor(2, 10L);
        assertThrows(IOException.class, () -> extractor.extract(singleZip("../escape.txt", "x"), tempDir.resolve("z1")));
        assertThrows(IOException.class, () -> extractor.extract(singleZip("/etc/passwd", "x"), tempDir.resolve("z2")));
        assertThrows(IOException.class, () -> extractor.extract(singleZip("C:/evil.txt", "x"), tempDir.resolve("z3")));
        assertThrows(IOException.class, () -> extractor.extract(singleZip("a\0b.txt", "x"), tempDir.resolve("z4")));

        Path tooLarge = singleZip("a.txt", "0123456789ABCDEF");
        assertThrows(IOException.class, () -> extractor.extract(tooLarge, tempDir.resolve("z5")));

        Path tooMany = tempDir.resolve("many.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(tooMany))) {
            writeZipEntry(zos, "1.txt", "a");
            writeZipEntry(zos, "2.txt", "b");
            writeZipEntry(zos, "3.txt", "c");
        }
        assertThrows(IOException.class, () -> extractor.extract(tooMany, tempDir.resolve("z6")));
    }

    @Test
    void extractsValidTarGzWithPrefixLongNameAndPaxPath() throws IOException {
        Path tarGz = tempDir.resolve("sbob.tar.gz");
        try (GZIPOutputStream gzos = new GZIPOutputStream(Files.newOutputStream(tarGz))) {
            writeTarEntry(gzos, "root/bin/", "", (byte) '5', new byte[0]);
            writeTarEntry(gzos, "sbob", "root/bin", (byte) '0', "#!/bin/sh\n".getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gzos, "sbob.bat", "root/bin", (byte) '0', "@echo off\r\n".getBytes(StandardCharsets.UTF_8));
            String longName = "root/lib/" + "a".repeat(20) + ".txt";
            writeTarEntry(gzos, "././@LongLink", "", (byte) 'L', (longName + "\0").getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gzos, "ignored", "", (byte) '0', "long".getBytes(StandardCharsets.UTF_8));
            String paxEntry = "21 path=root/pax.txt\n";
            writeTarEntry(gzos, "pax", "", (byte) 'x', paxEntry.getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gzos, "ignored2", "", (byte) '0', "paxdata".getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gzos, "global", "", (byte) 'g', "9 a=b\n".getBytes(StandardCharsets.UTF_8));
            gzos.write(new byte[1024]);
        }
        Path dest = tempDir.resolve("tar-out");
        new SbobArchiveExtractor().extract(tarGz, dest);
        assertEquals("#!/bin/sh\n", Files.readString(dest.resolve("root/bin/sbob")));
        assertEquals("@echo off\r\n", Files.readString(dest.resolve("root/bin/sbob.bat")));
        assertEquals("long", Files.readString(dest.resolve("root/lib/" + "a".repeat(20) + ".txt")));
        assertEquals("paxdata", Files.readString(dest.resolve("root/pax.txt")));
        if (Files.getFileStore(dest).supportsFileAttributeView("posix")) {
            assertTrue(Files.getPosixFilePermissions(dest.resolve("root/bin/sbob")).contains(PosixFilePermission.OWNER_EXECUTE));
            assertFalse(Files.getPosixFilePermissions(dest.resolve("root/bin/sbob.bat")).contains(PosixFilePermission.OWNER_EXECUTE));
        }
    }

    @Test
    void parsesPosixPaxByteLengthsPreservesPendingPathAndUsesLastPath() throws IOException {
        Path tarGz = tempDir.resolve("pax-utf8.tar.gz");
        String pax1 = paxRecord("comment=line1\npath=root/fake.txt\n")
                + paxRecord("path=root/first.txt\n")
                + paxRecord("path=root/café.txt\n");
        String pax2 = paxRecord("comment=no-path-here\n");
        try (GZIPOutputStream gzos = new GZIPOutputStream(Files.newOutputStream(tarGz))) {
            writeTarEntry(gzos, "pax1", "", (byte) 'x', pax1.getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gzos, "pax2", "", (byte) 'x', pax2.getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gzos, "fallback", "", (byte) '0', "bonjour".getBytes(StandardCharsets.UTF_8));
            gzos.write(new byte[1024]);
        }
        Path dest = tempDir.resolve("pax-utf8-out");
        new SbobArchiveExtractor().extract(tarGz, dest);
        assertEquals("bonjour", Files.readString(dest.resolve("root/café.txt")));
        assertFalse(Files.exists(dest.resolve("root/first.txt")));
        assertFalse(Files.exists(dest.resolve("root/fake.txt")));

        // Malformed PAX records fail closed
        assertThrows(IOException.class, () -> new SbobArchiveExtractor().extract(
                singleTar("bad-pax-len", (byte) 'x', "xx path=a\n".getBytes(StandardCharsets.UTF_8)), tempDir.resolve("p1")));
        assertThrows(IOException.class, () -> new SbobArchiveExtractor().extract(
                singleTar("bad-pax-oob", (byte) 'x', "99 path=a\n".getBytes(StandardCharsets.UTF_8)), tempDir.resolve("p2")));
        assertThrows(IOException.class, () -> new SbobArchiveExtractor().extract(
                singleTar("bad-pax-nl", (byte) 'x', "10 path=ax".getBytes(StandardCharsets.UTF_8)), tempDir.resolve("p3")));
    }

    @Test
    void countsTarMetadataAndDirectoryEntriesAgainstLimits() throws IOException {
        Path metaEntries = tempDir.resolve("meta-entries.tar.gz");
        try (GZIPOutputStream gzos = new GZIPOutputStream(Files.newOutputStream(metaEntries))) {
            writeTarEntry(gzos, "global", "", (byte) 'g', "6 a=b\n".getBytes(StandardCharsets.UTF_8));
            writeTarEntry(gzos, "file.txt", "", (byte) '0', "x".getBytes(StandardCharsets.UTF_8));
            gzos.write(new byte[1024]);
        }
        assertThrows(IOException.class, () -> new SbobArchiveExtractor(1, 1024L).extract(metaEntries, tempDir.resolve("m1")));

        Path metaBytes = tempDir.resolve("meta-bytes.tar.gz");
        try (GZIPOutputStream gzos = new GZIPOutputStream(Files.newOutputStream(metaBytes))) {
            writeTarEntry(gzos, "global", "", (byte) 'g', paxRecord("comment=0123456789abcdef\n").getBytes(StandardCharsets.UTF_8));
            gzos.write(new byte[1024]);
        }
        assertThrows(IOException.class, () -> new SbobArchiveExtractor(10, 10L).extract(metaBytes, tempDir.resolve("m2")));

        Path dirBytes = tempDir.resolve("dir-bytes.tar.gz");
        try (GZIPOutputStream gzos = new GZIPOutputStream(Files.newOutputStream(dirBytes))) {
            writeTarEntry(gzos, "dir/", "", (byte) '5', new byte[12]);
            gzos.write(new byte[1024]);
        }
        assertThrows(IOException.class, () -> new SbobArchiveExtractor(10, 10L).extract(dirBytes, tempDir.resolve("m3")));
    }

    private static String paxRecord(String body) {
        int bodyBytes = body.getBytes(StandardCharsets.UTF_8).length;
        int total = bodyBytes + 2; // space + at least 1 digit
        while (total != bodyBytes + 1 + Integer.toString(total).length()) {
            total = bodyBytes + 1 + Integer.toString(total).length();
        }
        return total + " " + body;
    }

    @Test
    void rejectsTarLinksInvalidTypesAndBadChecksum() throws IOException {
        SbobArchiveExtractor extractor = new SbobArchiveExtractor();
        assertThrows(IOException.class, () -> extractor.extract(singleTar("evil", (byte) '2', new byte[0]), tempDir.resolve("t1")));
        assertThrows(IOException.class, () -> extractor.extract(singleTar("hard", (byte) '1', new byte[0]), tempDir.resolve("t2")));
        assertThrows(IOException.class, () -> extractor.extract(singleTar("fifo", (byte) '6', new byte[0]), tempDir.resolve("t3")));
        assertThrows(IOException.class, () -> extractor.extract(singleTar("../bad", (byte) '0', new byte[1]), tempDir.resolve("t4")));

        Path badChecksum = tempDir.resolve("bad-csum.tar.gz");
        byte[] header = buildTarHeader("ok.txt", "", (byte) '0', 0);
        header[148] = '1';
        header[149] = '7';
        try (GZIPOutputStream gzos = new GZIPOutputStream(Files.newOutputStream(badChecksum))) {
            gzos.write(header);
            gzos.write(new byte[1024]);
        }
        assertThrows(IOException.class, () -> extractor.extract(badChecksum, tempDir.resolve("t5")));
    }

    @Test
    void rejectsPreExistingSymlinksAndSymlinkedDestDir() throws IOException {
        SbobArchiveExtractor extractor = new SbobArchiveExtractor();
        Path outsideDir = Files.createDirectories(tempDir.resolve("outside"));
        Path outsideLive = Files.writeString(outsideDir.resolve("live.txt"), "keep-me");
        Path outsideDangling = outsideDir.resolve("dangling.txt");
        Path outsideNestedDir = Files.createDirectories(outsideDir.resolve("nested"));

        Path zipFile = tempDir.resolve("file.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipFile))) {
            writeZipEntry(zos, "entry.txt", "pwned");
        }
        Path zipDirArchive = tempDir.resolve("dir.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipDirArchive))) {
            zos.putNextEntry(new ZipEntry("sub/nested/"));
            zos.closeEntry();
            writeZipEntry(zos, "sub/nested/inside.txt", "pwned");
        }
        Path tarFile = singleTar("entry.txt", (byte) '0', "pwned".getBytes(StandardCharsets.UTF_8));
        Path tarDirArchive = tempDir.resolve("dir.tar.gz");
        try (GZIPOutputStream gzos = new GZIPOutputStream(Files.newOutputStream(tarDirArchive))) {
            writeTarEntry(gzos, "sub/nested/", "", (byte) '5', new byte[0]);
            writeTarEntry(gzos, "sub/nested/inside.txt", "", (byte) '0', "pwned".getBytes(StandardCharsets.UTF_8));
            gzos.write(new byte[1024]);
        }

        // a) Pre-existing live leaf symlink (ZIP and TAR.GZ)
        Path destZipLive = Files.createDirectories(tempDir.resolve("dest-zip-live"));
        Files.createSymbolicLink(destZipLive.resolve("entry.txt"), outsideLive);
        assertThrows(IOException.class, () -> extractor.extract(zipFile, destZipLive));
        assertEquals("keep-me", Files.readString(outsideLive));

        Path destTarLive = Files.createDirectories(tempDir.resolve("dest-tar-live"));
        Files.createSymbolicLink(destTarLive.resolve("entry.txt"), outsideLive);
        assertThrows(IOException.class, () -> extractor.extract(tarFile, destTarLive));
        assertEquals("keep-me", Files.readString(outsideLive));

        // b) Pre-existing dangling leaf symlink (ZIP and TAR.GZ)
        Path destZipDangle = Files.createDirectories(tempDir.resolve("dest-zip-dangle"));
        Files.createSymbolicLink(destZipDangle.resolve("entry.txt"), outsideDangling);
        assertThrows(IOException.class, () -> extractor.extract(zipFile, destZipDangle));
        assertFalse(Files.exists(outsideDangling));

        Path destTarDangle = Files.createDirectories(tempDir.resolve("dest-tar-dangle"));
        Files.createSymbolicLink(destTarDangle.resolve("entry.txt"), outsideDangling);
        assertThrows(IOException.class, () -> extractor.extract(tarFile, destTarDangle));
        assertFalse(Files.exists(outsideDangling));

        // c) Pre-existing symlinked directory at a directory entry (ZIP and TAR.GZ)
        Path destZipDir = Files.createDirectories(tempDir.resolve("dest-zip-dir"));
        Files.createDirectories(destZipDir.resolve("sub"));
        Files.createSymbolicLink(destZipDir.resolve("sub/nested"), outsideNestedDir);
        assertThrows(IOException.class, () -> extractor.extract(zipDirArchive, destZipDir));
        assertFalse(Files.exists(outsideNestedDir.resolve("inside.txt")));

        Path destTarDir = Files.createDirectories(tempDir.resolve("dest-tar-dir"));
        Files.createDirectories(destTarDir.resolve("sub"));
        Files.createSymbolicLink(destTarDir.resolve("sub/nested"), outsideNestedDir);
        assertThrows(IOException.class, () -> extractor.extract(tarDirArchive, destTarDir));
        assertFalse(Files.exists(outsideNestedDir.resolve("inside.txt")));

        // d) Symlinked destDir itself (ZIP and TAR.GZ)
        Path linkedDest = tempDir.resolve("linked-dest");
        Files.createSymbolicLink(linkedDest, outsideDir);
        assertThrows(IOException.class, () -> extractor.extract(zipFile, linkedDest));
        assertThrows(IOException.class, () -> extractor.extract(tarFile, linkedDest));
        assertFalse(Files.exists(outsideDir.resolve("entry.txt")));
    }

    private Path singleZip(String name, String content) throws IOException {
        Path file = tempDir.resolve("s-" + Math.abs(name.hashCode()) + ".zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(file))) {
            writeZipEntry(zos, name, content);
        }
        return file;
    }

    private Path singleTar(String name, byte typeFlag, byte[] data) throws IOException {
        Path file = tempDir.resolve("t-" + Math.abs(name.hashCode()) + "-" + typeFlag + ".tar.gz");
        try (GZIPOutputStream gzos = new GZIPOutputStream(Files.newOutputStream(file))) {
            writeTarEntry(gzos, name, "", typeFlag, data);
            gzos.write(new byte[1024]);
        }
        return file;
    }

    private static void writeZipEntry(ZipOutputStream zos, String name, String content) throws IOException {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    private static void writeTarEntry(
            GZIPOutputStream gzos,
            String name,
            String prefix,
            byte typeFlag,
            byte[] data) throws IOException {
        gzos.write(buildTarHeader(name, prefix, typeFlag, data.length));
        if (data.length > 0) {
            gzos.write(data);
            int remainder = data.length % 512;
            if (remainder != 0) {
                gzos.write(new byte[512 - remainder]);
            }
        }
    }

    private static byte[] buildTarHeader(String name, String prefix, byte typeFlag, int size) {
        byte[] header = new byte[512];
        writeAscii(header, 0, 100, name);
        writeAscii(header, 100, 8, "0000755\0");
        writeAscii(header, 108, 8, "0000000\0");
        writeAscii(header, 116, 8, "0000000\0");
        writeAscii(header, 124, 12, String.format("%011o\0", size));
        writeAscii(header, 136, 12, "00000000000\0");
        for (int i = 148; i < 156; i++) {
            header[i] = ' ';
        }
        header[156] = typeFlag;
        writeAscii(header, 257, 6, "ustar\0");
        writeAscii(header, 263, 2, "00");
        writeAscii(header, 345, 155, prefix);
        long checksum = 0L;
        for (byte b : header) {
            checksum += b & 0xFF;
        }
        byte[] csumBytes = String.format("%06o\0 ", checksum).getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(csumBytes, 0, header, 148, csumBytes.length);
        return header;
    }

    private static void writeAscii(byte[] dest, int offset, int maxLen, String value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.write(bytes, 0, Math.min(bytes.length, maxLen));
        byte[] copied = out.toByteArray();
        System.arraycopy(copied, 0, dest, offset, copied.length);
    }
}
