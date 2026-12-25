package io.mazewall.portal

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.mismatch.EchoService
import java.io.File
import java.lang.module.FindException
import java.lang.module.ModuleFinder
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

@Execution(ExecutionMode.SAME_THREAD)
internal class PortalScratchDirIntegrationTest {
    @Test
    fun `ephemeral scratch dir allows temp file io confines writes rejects symlink and hardlink escapes and wipes with nofollow`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val privateDirAttr = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val scratchParent = Files.createDirectory(tempDir.resolve("scratch-parent"), privateDirAttr)
        val outsideDir = Files.createDirectory(tempDir.resolve("outside"))
        val outsideSecret = Files.writeString(outsideDir.resolve("secret.txt"), "top-secret")
        val victimDir = Files.createDirectory(tempDir.resolve("victim"))
        val victimFile = Files.writeString(victimDir.resolve("keep.txt"), "do-not-delete")

        val contractJar = compileJar(tempDir, "scratch-contract.jar", echoContractSources(), classpath = "")
        val implJar = compileJar(tempDir, "scratch-impl.jar", scratchImplSources(), classpath = contractJar.toString())

        val scratchDir: Path
        Portals
            .isolate(
                contract = EchoService::class.java,
                implementationClassName = "test.mismatch.ScratchProbeImpl",
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        limits = PortalRuntimeLimits(workers = 1),
                        scratch =
                            PortalScratchPolicy.EphemeralDir(
                                maxBytes = 16L * 1024L * 1024L,
                                parentDirectory = scratchParent,
                            ),
                    ),
            ).use { portal ->
                val report = portal.service.echo("$outsideDir\n$outsideSecret")
                val entries = parseReport(report)

                scratchDir = Path.of(requireNotNull(entries["tmpdir"]) { report })
                assertTrue(scratchDir.startsWith(scratchParent.toRealPath()), report)
                assertFalse(Files.isSymbolicLink(scratchDir), report)
                assertEquals(
                    PosixFilePermissions.fromString("rwx------"),
                    Files.getPosixFilePermissions(scratchDir, LinkOption.NOFOLLOW_LINKS),
                    report,
                )

                assertEquals("ok", entries["temp_file_zip_seek_rename_delete"], report)
                assertEquals("ok", entries["subdir_rmdir"], report)
                assertEquals("ok", entries["utimensat"], report)
                assertTrue(entries["write_outside"].orEmpty().startsWith("denied:EACCES"), report)
                assertTrue(entries["read_outside"].orEmpty().startsWith("denied:EACCES"), report)
                assertTrue(entries["move_outside"].orEmpty().startsWith("denied:"), report)
                assertTrue(entries["symlink_inside"].orEmpty().startsWith("denied:EPERM"), report)
                assertTrue(entries["hardlink_inside"].orEmpty().startsWith("denied:EPERM"), report)
                assertTrue(entries["chmod_inside"].orEmpty().startsWith("denied:EPERM"), report)
                assertTrue(entries["tcp_socket"].orEmpty().startsWith("denied:"), report)
                assertTrue(entries["fork_exec"].orEmpty().startsWith("denied:"), report)

                // Plant a symlink pointing at an external victim dir plus a nested directory to verify NOFOLLOW_LINKS wipe.
                val nested = Files.createDirectory(scratchDir.resolve("nested"))
                Files.writeString(nested.resolve("leftover.tmp"), "cleanup-me")
                Files.createSymbolicLink(scratchDir.resolve("victim-link"), victimDir)
                assertTrue(Files.isSymbolicLink(scratchDir.resolve("victim-link")))
            }

        assertTrue(Files.notExists(scratchDir, LinkOption.NOFOLLOW_LINKS), "scratchDir must be deleted on retirement: $scratchDir")
        assertTrue(Files.isDirectory(victimDir, LinkOption.NOFOLLOW_LINKS), "victimDir must survive NOFOLLOW_LINKS wipe")
        assertEquals("do-not-delete", Files.readString(victimFile))
    }

    @Test
    fun `disabled scratch policy denies temp file creation in java io tmpdir`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "disabled-contract.jar", echoContractSources(), classpath = "")
        val implJar = compileJar(tempDir, "disabled-impl.jar", disabledProbeImplSources(), classpath = contractJar.toString())

        Portals
            .isolate(
                contract = EchoService::class.java,
                implementationClassName = "test.mismatch.DisabledScratchImpl",
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        limits = PortalRuntimeLimits(workers = 1),
                        scratch = PortalScratchPolicy.Disabled,
                    ),
            ).use { portal ->
                val result = portal.service.echo("check")
                assertTrue(result.startsWith("denied:EACCES"), result)
            }
    }

    @Test
    fun `startup rollback deletes ephemeral scratch dir and validation rejects invalid policies`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        assertThrows(IllegalArgumentException::class.java) {
            PortalScratchPolicy.EphemeralDir(maxBytes = 0L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalScratchPolicy.EphemeralDir(maxBytes = 1024L, parentDirectory = Path.of("relative/dir"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ProcessBroker(
                policy =
                    io.mazewall.portal.internal.PortalBrokerPolicy(
                        scratchPolicy = PortalScratchPolicy.EphemeralDir(maxBytes = 1024L),
                    ),
                launchProfile = PortalLaunchProfile.isolated(tempDir.resolve("launcher.sock")),
            ).close()
        }

        val runtimeCp = workerRuntimeClasspath()
        val rollbackParent =
            Files.createDirectory(
                tempDir.resolve("rollback-parent"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")),
            )
        val badContractJar =
            compileJar(
                tempDir,
                "bad-contract.jar",
                mapOf(
                    "test.mismatch.EchoService" to
                        """
                        package test.mismatch;
                        public interface EchoService {
                            int echo(String value);
                        }
                        """.trimIndent(),
                ),
                classpath = "",
            )
        val badImplJar =
            compileJar(
                tempDir,
                "bad-impl.jar",
                mapOf(
                    "test.mismatch.BadImpl" to
                        """
                        package test.mismatch;
                        public class BadImpl implements EchoService {
                            @Override public int echo(String value) { return value.length(); }
                        }
                        """.trimIndent(),
                ),
                classpath = badContractJar.toString(),
            )

        val startupFailure =
            assertThrows(Exception::class.java) {
                Portals
                    .isolate(
                        contract = EchoService::class.java,
                        implementationClassName = "test.mismatch.BadImpl",
                        config =
                            PortalIsolateConfig(
                                workerClasspath = runtimeCp + listOf(badContractJar, badImplJar),
                                limits = PortalRuntimeLimits(workers = 1),
                                scratch =
                                    PortalScratchPolicy.EphemeralDir(
                                        maxBytes = 4L * 1024L * 1024L,
                                        parentDirectory = rollbackParent,
                                    ),
                            ),
                    ).use { it.warmUp() }
            }
        assertFalse(
            startupFailure.stackTraceToString().contains("untrusted ancestor chain"),
            "Expected startup rollback failure, not ancestor validation: ${startupFailure.message}",
        )
        val remaining = Files.list(rollbackParent).use { it.toList() }
        assertTrue(remaining.isEmpty(), "Expected startup rollback to wipe scratch dir, found: $remaining")
    }

    @Test
    fun `rejects untrusted symlinked writable and traversal scratch parent ancestor chains`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val privateDirAttr = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val realParent = Files.createDirectory(tempDir.resolve("real-parent"), privateDirAttr)
        val childUnderReal = Files.createDirectory(realParent.resolve("child"), privateDirAttr)
        val symlinkParent = Files.createSymbolicLink(tempDir.resolve("symlink-parent"), realParent)
        val groupWritableAncestor = Files.createDirectory(tempDir.resolve("gw-parent"))
        Files.setPosixFilePermissions(groupWritableAncestor, PosixFilePermissions.fromString("rwxrwxr-x"))
        val childUnderWritable = Files.createDirectory(groupWritableAncestor.resolve("child"), privateDirAttr)

        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "ancestor-contract.jar", echoContractSources(), classpath = "")
        val implJar = compileJar(tempDir, "ancestor-impl.jar", disabledProbeImplSources(), classpath = contractJar.toString())

        val badParents =
            listOf(
                symlinkParent,
                symlinkParent.resolve("child"),
                symlinkParent.resolve("..").resolve("real-parent"),
                childUnderWritable,
                childUnderReal.resolve("..").resolve("child"),
            )
        for (badParent in badParents) {
            val failure =
                assertThrows(IllegalArgumentException::class.java, {
                    Portals
                        .isolate(
                            contract = EchoService::class.java,
                            implementationClassName = "test.mismatch.DisabledScratchImpl",
                            config =
                                PortalIsolateConfig(
                                    workerClasspath = runtimeCp + listOf(contractJar, implJar),
                                    limits = PortalRuntimeLimits(workers = 1),
                                    scratch =
                                        PortalScratchPolicy.EphemeralDir(
                                            maxBytes = 4L * 1024L * 1024L,
                                            parentDirectory = badParent,
                                        ),
                                ),
                        ).close()
                }, "Expected untrusted scratch parent to be rejected: $badParent")
            val msg = failure.message.orEmpty()
            assertTrue(
                "untrusted ancestor chain" in msg || "relative traversal" in msg,
                "Unexpected rejection reason for $badParent: $msg",
            )
        }
    }

    private fun parseReport(report: String): Map<String, String> =
        report
            .lineSequence()
            .filter { '=' in it }
            .associate { line -> line.substringBefore('=') to line.substringAfter('=') }

    private fun echoContractSources(): Map<String, String> =
        mapOf(
            "test.mismatch.EchoService" to
                """
                package test.mismatch;
                public interface EchoService {
                    String echo(String value);
                }
                """.trimIndent(),
        )

    private fun disabledProbeImplSources(): Map<String, String> =
        mapOf(
            "test.mismatch.DisabledScratchImpl" to
                """
                package test.mismatch;
                import java.nio.file.AccessDeniedException;
                import java.nio.file.Files;
                import java.nio.file.Path;
                public class DisabledScratchImpl implements EchoService {
                    @Override
                    public String echo(String value) {
                        try {
                            Path tmp = Files.createTempFile("disabled-", ".tmp");
                            Files.deleteIfExists(tmp);
                            return "allowed";
                        } catch (AccessDeniedException e) {
                            return "denied:EACCES:" + e.getMessage();
                        } catch (Throwable t) {
                            return "other:" + t.getClass().getSimpleName() + ":" + t.getMessage();
                        }
                    }
                }
                """.trimIndent(),
        )

    private fun scratchImplSources(): Map<String, String> = mapOf("test.mismatch.ScratchProbeImpl" to SCRATCH_PROBE_IMPL_JAVA)

    private fun compileJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        classpath: String,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "scratch-compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqcn, code) ->
                val file = srcDir.resolve(fqcn.replace('.', '/') + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val units = fm.getJavaFileObjectsFromPaths(srcFiles)
            val options =
                buildList {
                    add("-d")
                    add(outDir.toString())
                    add("-parameters")
                    if (classpath.isNotEmpty()) {
                        add("-classpath")
                        add(classpath)
                    }
                }
            val ok = compiler.getTask(null, fm, null, options, null, units).call()
            assertTrue(ok, "javac failed for $jarName")
        }
        val entries = LinkedHashMap<String, ByteArray>()
        Files.walk(outDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                val rel = outDir.relativize(file).toString().replace(File.separatorChar, '/')
                entries[rel] = Files.readAllBytes(file)
            }
        }
        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            for ((name, bytes) in entries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        Files.setPosixFilePermissions(jarPath, PosixFilePermissions.fromString("rw-r--r--"))
        return jarPath
    }

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("io.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)
            .filter { path ->
                val descriptor =
                    try {
                        ModuleFinder
                            .of(path)
                            .findAll()
                            .singleOrNull()
                            ?.descriptor()
                    } catch (_: FindException) {
                        null
                    }
                descriptor != null &&
                    !descriptor.isAutomatic &&
                    descriptor.name() in
                    setOf(
                        "io.mazewall.platform",
                        "io.mazewall.enforcer",
                        "io.mazewall.portal.runtime",
                        "io.mazewall.portal.worker",
                        "kotlin.stdlib",
                    )
            }

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux")

    private companion object {
        val SCRATCH_PROBE_IMPL_JAVA =
            """
            package test.mismatch;
            import java.io.IOException;
            import java.net.InetSocketAddress;
            import java.net.Socket;
            import java.nio.ByteBuffer;
            import java.nio.channels.FileChannel;
            import java.nio.charset.StandardCharsets;
            import java.nio.file.AccessDeniedException;
            import java.nio.file.FileSystemException;
            import java.nio.file.Files;
            import java.nio.file.Path;
            import java.nio.file.StandardCopyOption;
            import java.nio.file.StandardOpenOption;
            import java.nio.file.attribute.FileTime;
            import java.nio.file.attribute.PosixFilePermissions;
            import java.time.Instant;
            import java.util.zip.ZipEntry;
            import java.util.zip.ZipFile;
            import java.util.zip.ZipOutputStream;
            public class ScratchProbeImpl implements EchoService {
                @Override
                public String echo(String value) {
                    String[] parts = value.split("\n", 2);
                    Path outsideDir = Path.of(parts[0]);
                    Path outsideSecret = Path.of(parts[1]);
                    Path tmpdir = Path.of(System.getProperty("java.io.tmpdir"));
                    StringBuilder sb = new StringBuilder();
                    sb.append("tmpdir=").append(tmpdir).append('\n');
                    sb.append("temp_file_zip_seek_rename_delete=").append(probeTempZipSeekRenameDelete(tmpdir)).append('\n');
                    sb.append("subdir_rmdir=").append(probeSubdir(tmpdir)).append('\n');
                    sb.append("utimensat=").append(probeUtimensat(tmpdir)).append('\n');
                    sb.append("write_outside=").append(probeWriteOutside(outsideDir)).append('\n');
                    sb.append("read_outside=").append(probeReadOutside(outsideSecret)).append('\n');
                    sb.append("move_outside=").append(probeMoveOutside(tmpdir, outsideDir)).append('\n');
                    sb.append("symlink_inside=").append(probeSymlink(tmpdir, outsideSecret)).append('\n');
                    sb.append("hardlink_inside=").append(probeHardlink(tmpdir)).append('\n');
                    sb.append("chmod_inside=").append(probeChmod(tmpdir)).append('\n');
                    sb.append("tcp_socket=").append(probeSocket()).append('\n');
                    sb.append("fork_exec=").append(probeFork()).append('\n');
                    return sb.toString();
                }

                private static String probeTempZipSeekRenameDelete(Path tmpdir) {
                    try {
                        Path zipTmp = Files.createTempFile(tmpdir, "mw-", ".zip");
                        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zipTmp))) {
                            zos.putNextEntry(new ZipEntry("hello.txt"));
                            zos.write("portal-scratch-ok".getBytes(StandardCharsets.UTF_8));
                            zos.closeEntry();
                        }
                        Path renamedZip = tmpdir.resolve("renamed.zip");
                        Files.move(zipTmp, renamedZip, StandardCopyOption.REPLACE_EXISTING);
                        try (ZipFile zf = new ZipFile(renamedZip.toFile())) {
                            String body = new String(zf.getInputStream(zf.getEntry("hello.txt")).readAllBytes(), StandardCharsets.UTF_8);
                            if (!"portal-scratch-ok".equals(body)) return "mismatch:" + body;
                        }
                        Files.delete(renamedZip);

                        Path seekTmp = Files.createTempFile(tmpdir, "seek-", ".bin");
                        try (FileChannel ch = FileChannel.open(seekTmp, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
                            ch.write(ByteBuffer.wrap("0123456789".getBytes(StandardCharsets.US_ASCII)));
                            ch.position(4);
                            ch.write(ByteBuffer.wrap("ABCD".getBytes(StandardCharsets.US_ASCII)));
                            ch.truncate(8);
                        }
                        String content = Files.readString(seekTmp, StandardCharsets.US_ASCII);
                        Files.delete(seekTmp);
                        return "0123ABCD".equals(content) ? "ok" : "seek-mismatch:" + content;
                    } catch (Throwable t) {
                        return "err:" + t.getClass().getSimpleName() + ":" + t.getMessage();
                    }
                }

                private static String probeSubdir(Path tmpdir) {
                    try {
                        Path sub = Files.createDirectory(tmpdir.resolve("sub-dir"));
                        Path nested = Files.writeString(sub.resolve("f.txt"), "ok");
                        Files.delete(nested);
                        Files.delete(sub);
                        return "ok";
                    } catch (Throwable t) {
                        return "err:" + t.getClass().getSimpleName() + ":" + t.getMessage();
                    }
                }

                private static String probeUtimensat(Path tmpdir) {
                    try {
                        Path f = Files.createTempFile(tmpdir, "time-", ".tmp");
                        Files.setLastModifiedTime(f, FileTime.from(Instant.ofEpochSecond(1_700_000_000L)));
                        Files.delete(f);
                        return "ok";
                    } catch (Throwable t) {
                        return "err:" + t.getClass().getSimpleName() + ":" + t.getMessage();
                    }
                }

                private static String probeWriteOutside(Path outsideDir) {
                    try {
                        Files.writeString(outsideDir.resolve("escape.txt"), "boom");
                        return "allowed";
                    } catch (AccessDeniedException e) {
                        return "denied:EACCES:" + e.getMessage();
                    } catch (Throwable t) {
                        return classifyDenial(t);
                    }
                }

                private static String probeReadOutside(Path outsideSecret) {
                    try {
                        Files.readString(outsideSecret);
                        return "allowed";
                    } catch (AccessDeniedException e) {
                        return "denied:EACCES:" + e.getMessage();
                    } catch (Throwable t) {
                        return classifyDenial(t);
                    }
                }

                private static String probeMoveOutside(Path tmpdir, Path outsideDir) {
                    Path src = null;
                    try {
                        src = Files.createTempFile(tmpdir, "mv-", ".tmp");
                        Files.move(src, outsideDir.resolve("moved.tmp"));
                        return "allowed";
                    } catch (Throwable t) {
                        return classifyDenial(t);
                    } finally {
                        if (src != null) {
                            try { Files.deleteIfExists(src); } catch (IOException ignored) {}
                        }
                    }
                }

                private static String probeSymlink(Path tmpdir, Path target) {
                    try {
                        Files.createSymbolicLink(tmpdir.resolve("evil-sym"), target);
                        return "allowed";
                    } catch (Throwable t) {
                        return classifyDenial(t);
                    }
                }

                private static String probeHardlink(Path tmpdir) {
                    Path src = null;
                    try {
                        src = Files.createTempFile(tmpdir, "lnk-", ".tmp");
                        Files.createLink(tmpdir.resolve("evil-link"), src);
                        return "allowed";
                    } catch (Throwable t) {
                        return classifyDenial(t);
                    } finally {
                        if (src != null) {
                            try { Files.deleteIfExists(src); } catch (IOException ignored) {}
                        }
                    }
                }

                private static String probeChmod(Path tmpdir) {
                    Path src = null;
                    try {
                        src = Files.createTempFile(tmpdir, "chm-", ".tmp");
                        Files.setPosixFilePermissions(src, PosixFilePermissions.fromString("rwxrwxrwx"));
                        return "allowed";
                    } catch (Throwable t) {
                        return classifyDenial(t);
                    } finally {
                        if (src != null) {
                            try { Files.deleteIfExists(src); } catch (IOException ignored) {}
                        }
                    }
                }

                private static String probeSocket() {
                    try (Socket s = new Socket()) {
                        s.connect(new InetSocketAddress("127.0.0.1", 1), 200);
                        return "allowed";
                    } catch (Throwable t) {
                        return "denied:" + t.getClass().getSimpleName();
                    }
                }

                private static String probeFork() {
                    try {
                        new ProcessBuilder("/bin/true").start();
                        return "allowed";
                    } catch (Throwable t) {
                        return "denied:" + t.getClass().getSimpleName();
                    }
                }

                private static String classifyDenial(Throwable t) {
                    String msg = String.valueOf(t.getMessage());
                    if (t instanceof AccessDeniedException || msg.contains("Permission denied")) {
                        return "denied:EACCES:" + msg;
                    }
                    if (t instanceof FileSystemException && msg.contains("Operation not permitted")) {
                        return "denied:EPERM:" + msg;
                    }
                    if (t instanceof FileSystemException && msg.contains("Invalid cross-device link")) {
                        return "denied:EXDEV:" + msg;
                    }
                    return "other:" + t.getClass().getSimpleName() + ":" + msg;
                }
            }
            """.trimIndent()
    }
}
