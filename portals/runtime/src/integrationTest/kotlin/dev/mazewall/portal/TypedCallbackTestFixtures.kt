@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal

import test.typedcallbacks.AssetResolver
import test.typedcallbacks.DocumentWorkerContract
import test.typedcallbacks.EchoCallback
import test.typedcallbacks.KeyDeniedException
import test.typedcallbacks.SigningMonitor
import java.io.File
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

internal object TypedCallbackTestFixtures {
    const val DOCUMENT_WORKER_IMPL: String = "test.typedcallbacks.DocumentWorkerImpl"
    const val SIMPLE_HANDLE_CALLBACK_IMPL: String = "test.typedcallbacks.SimpleHandleCallbackImpl"

    fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("dev.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)

    fun packageContractsJar(
        tempDir: Path,
        jarName: String = "typed-callback-contracts.jar",
        classes: List<Class<*>> =
            listOf(
                KeyDeniedException::class.java,
                AssetResolver::class.java,
                SigningMonitor::class.java,
                EchoCallback::class.java,
                DocumentWorkerContract::class.java,
                test.typedcallbacks.SimpleHandleCallbackContract::class.java,
            ),
    ): Path {
        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            for (cls in classes) {
                val resourcePath = cls.name.replace('.', '/') + ".class"
                val bytes =
                    requireNotNull(cls.classLoader.getResourceAsStream(resourcePath)) {
                        "missing compiled class resource $resourcePath"
                    }.use { it.readAllBytes() }
                out.putNextEntry(JarEntry(resourcePath))
                out.write(bytes)
                out.closeEntry()
            }
        }
        setReadablePermissions(jarPath)
        return jarPath
    }

    fun compileDocumentWorkerImplJar(
        tempDir: Path,
        contractJar: Path,
    ): Path =
        compileJavaJar(
            tempDir = tempDir,
            jarName = "typed-callback-doc-impl.jar",
            sources = mapOf(DOCUMENT_WORKER_IMPL to DOCUMENT_WORKER_JAVA_SOURCE),
            classpath = workerRuntimeClasspath() + listOf(contractJar),
        )

    fun compileSimpleHandleCallbackImplJar(
        tempDir: Path,
        contractJar: Path,
    ): Path =
        compileJavaJar(
            tempDir = tempDir,
            jarName = "typed-callback-simple-impl.jar",
            sources = mapOf(SIMPLE_HANDLE_CALLBACK_IMPL to SIMPLE_HANDLE_CALLBACK_JAVA_SOURCE),
            classpath = workerRuntimeClasspath() + listOf(contractJar),
        )

    private fun compileJavaJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        classpath: List<Path>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "cb-compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqn, content) ->
                val file = srcDir.resolve(fqn.replace('.', File.separatorChar) + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, content)
                file
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val options =
                listOf(
                    "-d",
                    outDir.toString(),
                    "-parameters",
                    "-classpath",
                    classpath.joinToString(File.pathSeparator),
                )
            val errors = java.io.StringWriter()
            val ok = compiler.getTask(errors, fm, null, options, null, fm.getJavaFileObjectsFromPaths(srcFiles)).call()
            check(ok) { "javac failed for $jarName:\n$errors" }
        }
        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            Files.walk(outDir).use { stream ->
                stream.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    val rel = outDir.relativize(file).toString().replace(File.separatorChar, '/')
                    out.putNextEntry(JarEntry(rel))
                    out.write(Files.readAllBytes(file))
                    out.closeEntry()
                }
            }
        }
        setReadablePermissions(jarPath)
        return jarPath
    }

    private fun setReadablePermissions(path: Path) {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        }
    }

    private val SIMPLE_HANDLE_CALLBACK_JAVA_SOURCE =
        """
        package test.typedcallbacks;
        public final class SimpleHandleCallbackImpl implements SimpleHandleCallbackContract {
            public SimpleHandleCallbackImpl() {}
            @Override
            public String askTwo(String first, String second, EchoCallback callback) {
                return callback.ask(first) + "|" + callback.ask(second);
            }
            @Override
            public String askOne(String item, EchoCallback callback) {
                return "ok:" + callback.ask(item);
            }
            @Override
            public String ping(String value) {
                return "pong:" + value;
            }
        }
        """.trimIndent()

    private val DOCUMENT_WORKER_JAVA_SOURCE =
        """
        package test.typedcallbacks;
        import dev.mazewall.portal.PortalBlob;
        import java.net.InetSocketAddress;
        import java.net.Socket;
        import java.nio.charset.StandardCharsets;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.security.MessageDigest;
        import java.util.concurrent.CountDownLatch;
        import java.util.concurrent.TimeUnit;
        import java.util.concurrent.atomic.AtomicReference;
        import kotlin.coroutines.Continuation;

        public final class DocumentWorkerImpl implements DocumentWorkerContract {
            private static final AtomicReference<AssetResolver> LEAKED_RESOLVER = new AtomicReference<>();

            public DocumentWorkerImpl() {}

            @Override
            public String renderAndSign(
                String docId,
                String keyId,
                String ungrantedPath,
                AssetResolver resolver,
                SigningMonitor monitor
            ) {
                String containment = probeContainment(ungrantedPath);
                byte[] asset = resolver.resolve(docId);
                monitor.onProgress(50);
                byte[] digest;
                try {
                    digest = MessageDigest.getInstance("SHA-256").digest(asset);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                if (!monitor.isKeyAllowed(keyId)) {
                    try {
                        monitor.signDigest(keyId, digest);
                        return "unexpected-allow";
                    } catch (KeyDeniedException denied) {
                        return containment + "|denied:" + denied.getMessage();
                    }
                }
                try {
                    byte[] sig = monitor.signDigest(keyId, digest);
                    monitor.onProgress(100);
                    return containment + "|signed:" + new String(sig, StandardCharsets.UTF_8);
                } catch (KeyDeniedException denied) {
                    return containment + "|denied:" + denied.getMessage();
                }
            }

            @Override
            public int multiHop(int count, int payloadSize, AssetResolver resolver) {
                StringBuilder sb = new StringBuilder(payloadSize);
                for (int i = 0; i < payloadSize; i++) sb.append('a');
                String pad = sb.toString();
                int total = 0;
                for (int i = 1; i <= count; i++) {
                    byte[] resp = resolver.resolve(i + ":" + pad);
                    total += resp.length;
                }
                return total;
            }

            @Override
            public String swallowHostAbort(AssetResolver resolver) {
                try {
                    byte[] data = resolver.resolve("abort-check");
                    return "ok:" + new String(data, StandardCharsets.UTF_8);
                } catch (Throwable t) {
                    String msg = t.getMessage() == null ? "" : t.getMessage();
                    if (msg.contains("SECRET_DB_PASSWORD_XYZ")) {
                        return "LEAKED_SECRET:" + msg;
                    }
                    return "forged-after-catch:" + t.getClass().getSimpleName();
                }
            }

            @Override
            public PortalBlob produceBlobWithCallback(String tag, AssetResolver resolver) {
                byte[] data = resolver.resolve(tag);
                return PortalBlob.fromBytes(data);
            }

            @Override
            public String escapeCallback(String mode, AssetResolver resolver) {
                if ("capture".equals(mode)) {
                    LEAKED_RESOLVER.set(resolver);
                    return new String(resolver.resolve("live"), StandardCharsets.UTF_8);
                }
                if ("replay".equals(mode)) {
                    AssetResolver cached = LEAKED_RESOLVER.get();
                    if (cached == null) throw new IllegalStateException("no leaked resolver");
                    try {
                        cached.resolve("stale");
                        return "unexpected-escape-ok";
                    } catch (IllegalStateException expected) {
                        return "blocked:" + expected.getMessage();
                    }
                }
                throw new IllegalArgumentException("unknown mode: " + mode);
            }

            @Override
            public String sleepMs(long ms) {
                try {
                    new CountDownLatch(1).await(ms, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return "slept:" + ms;
            }

            @Override
            public String ping(String value) {
                return "pong:" + value;
            }

            @Override
            public Object suspendPing(String value, Continuation<? super String> completion) {
                return "suspend-pong:" + value;
            }

            @Override
            public Object suspendAsk(String item, EchoCallback callback, Continuation<? super String> completion) {
                return "suspend-ask:" + callback.ask(item);
            }

            private static String probeContainment(String ungrantedPath) {
                if (ungrantedPath == null || ungrantedPath.isEmpty()) {
                    return "no-probe";
                }
                String fsStatus;
                try {
                    Files.readString(Path.of(ungrantedPath));
                    fsStatus = "FS_ALLOWED";
                } catch (Throwable e) {
                    fsStatus = "FS_DENIED";
                }
                String netStatus;
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress("127.0.0.1", 1), 100);
                    netStatus = "NET_ALLOWED";
                } catch (Throwable e) {
                    netStatus = "NET_DENIED";
                }
                return fsStatus + "," + netStatus;
            }
        }
        """.trimIndent()
}
