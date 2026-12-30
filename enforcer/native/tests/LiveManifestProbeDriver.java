import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;

public final class LiveManifestProbeDriver {
    private static native void dump0();

    public static void main(String[] args) throws Exception {
        // Trigger both open0 and openat0 so libnio.so lazy PLT slots are resolved.
        try (var in = Files.newInputStream(Path.of("/dev/null"))) {
            in.read();
        }
        try (var dir = Files.newDirectoryStream(Path.of("/tmp"))) {
            dir.iterator().hasNext();
        }
        // Trigger FileInputStream, FileOutputStream, and RandomAccessFile so libjava.so slots resolve.
        try (var fis = new FileInputStream("/dev/null")) {
            fis.read();
        }
        try (var fos = new FileOutputStream("/dev/null")) {
            fos.write(new byte[0]);
        }
        try (var raf = new RandomAccessFile("/dev/null", "r")) {
            raf.read();
        }
        // Trigger guaranteed ENOENT opens so error-path __errno_location PLT slots resolve in both libnio and libjava.
        try {
            Files.newInputStream(Path.of("/dev/.mazewall-nonexistent-warmup-probe")).close();
        } catch (NoSuchFileException ignored) {
            // Expected ENOENT during warmup.
        }
        try {
            new FileInputStream("/dev/.mazewall-nonexistent-warmup-probe").close();
        } catch (FileNotFoundException ignored) {
            // Expected ENOENT during warmup.
        }
        for (String name : args) {
            Class.forName(name, false, ClassLoader.getSystemClassLoader());
        }
        dump0();
    }
}
