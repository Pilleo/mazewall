package dev.mazewall.sbob.annotations;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.io.InputStream;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import org.junit.jupiter.api.Test;

class SbobAnnotationsTest {
    private static final int JAVA_17_MAJOR_VERSION = 61;

    @Test
    void annotationsDeclareClassRetentionAndExpectedTargets() {
        Retention refRetention = SbobReflectiveCaller.class.getAnnotation(Retention.class);
        Target refTarget = SbobReflectiveCaller.class.getAnnotation(Target.class);
        assertEquals(RetentionPolicy.CLASS, refRetention.value());
        assertArrayEquals(new ElementType[] {ElementType.METHOD, ElementType.CONSTRUCTOR}, refTarget.value());

        Retention scopeRetention = SbobScope.class.getAnnotation(Retention.class);
        Target scopeTarget = SbobScope.class.getAnnotation(Target.class);
        assertEquals(RetentionPolicy.CLASS, scopeRetention.value());
        assertArrayEquals(new ElementType[] {ElementType.METHOD}, scopeTarget.value());
    }

    @Test
    void compiledClassesAndModuleInfoTargetJava17() throws IOException, URISyntaxException {
        Path codeSource = Path.of(SbobScope.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        for (String entryName : new String[] {
            "dev/mazewall/sbob/annotations/SbobScope.class",
            "dev/mazewall/sbob/annotations/SbobReflectiveCaller.class",
            "module-info.class",
        }) {
            byte[] classBytes = readClassBytes(codeSource, entryName);
            int majorVersion = ((classBytes[6] & 0xFF) << 8) | (classBytes[7] & 0xFF);
            assertEquals(JAVA_17_MAJOR_VERSION, majorVersion, "Unexpected classfile major version for " + entryName);
        }
    }

    private static byte[] readClassBytes(Path codeSource, String entryName) throws IOException {
        if (Files.isDirectory(codeSource)) {
            return Files.readAllBytes(codeSource.resolve(entryName));
        }
        try (JarFile jar = new JarFile(codeSource.toFile())) {
            JarEntry entry = jar.getJarEntry(entryName);
            if (entry == null) {
                throw new IOException("Missing class entry " + entryName + " in " + codeSource);
            }
            try (InputStream in = jar.getInputStream(entry)) {
                return in.readAllBytes();
            }
        }
    }
}
