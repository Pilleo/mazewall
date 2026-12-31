package dev.mazewall.build;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import org.gradle.api.GradleException;
import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.provider.ValueSource;
import org.gradle.api.provider.ValueSourceParameters;

/**
 * Fingerprints the host C compiler version and preprocessed ABI oracle translation unit
 * (capturing system headers, shared native ABI headers, and compiler built-in macros).
 */
public abstract class CAbiOracleFingerprint implements ValueSource<String, CAbiOracleFingerprint.Parameters> {
    public interface Parameters extends ValueSourceParameters {
        RegularFileProperty getSourceFile();

        DirectoryProperty getIncludeDirectory();
    }

    @Override
    public String obtain() {
        String source = getParameters().getSourceFile().get().getAsFile().getAbsolutePath();
        String includeDir = getParameters().getIncludeDirectory().get().getAsFile().getAbsolutePath();
        MessageDigest digest = sha256();
        hashCommandOutput(digest, List.of("cc", "--version"));
        digest.update((byte) '\0');
        hashCommandOutput(digest, List.of("cc", "-std=c11", "-E", "-P", "-I" + includeDir, source));
        return toHex(digest.digest());
    }

    private static void hashCommandOutput(MessageDigest digest, List<String> command) {
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        try {
            Process process = builder.start();
            byte[] output = process.getInputStream().readAllBytes();
            int exitCode = process.waitFor();
            if (exitCode != 0) {
                throw new GradleException(
                    "Command failed with exit code " + exitCode + ": " + String.join(" ", command)
                        + "\n" + new String(output, StandardCharsets.UTF_8)
                );
            }
            digest.update(output);
        } catch (IOException error) {
            throw new GradleException("Failed to run " + String.join(" ", command), error);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new GradleException("Interrupted while running " + String.join(" ", command), error);
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 unavailable", error);
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder hex = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            hex.append(Character.forDigit((value >>> 4) & 0xF, 16));
            hex.append(Character.forDigit(value & 0xF, 16));
        }
        return hex.toString();
    }
}
