package io.mazewall.sbob.runtime

import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

class BytecodeGuardAndGateTest {
    @Test
    fun `detects FAT_JAR and EXTRACTED_LAUNCHER cleanly while rejecting multi-entry and flat classpaths`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildBoot4AotJar(tmp.resolve("orders-raw.jar"))
        val sealedJar = tmp.resolve("orders-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar, GeneratorOptions(containerJarPath = "/app/orders.jar"))

        val bundle = ArchiveLayoutDetector.loadAndVerifyFromClasspath(sealedJar.toString())
        assertEquals(PackagingLayout.FAT_JAR, bundle.layout)
        assertTrue(bundle.springPropertiesContent?.contains("spring.aot.enabled=true") == true)

        val extractedMismatch = tmp.resolve("extracted-fat")
        unzipToDir(sealedJar, extractedMismatch)
        val layoutMismatch =
            assertThrows<SbobFailureException> {
                ArchiveLayoutDetector.loadAndVerifyFromClasspath(
                    classpath = extractedMismatch.toString(),
                    requireReadOnlyMountOverride = false,
                )
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, layoutMismatch.exitCode)

        val extractedSealJar = tmp.resolve("orders-extracted-sealed.jar")
        JarSealer.sealFatJar(
            rawJar,
            extractedSealJar,
            GeneratorOptions(packagingLayout = PackagingLayout.EXTRACTED_LAUNCHER, containerJarPath = "/app/orders.jar"),
        )
        val extracted = tmp.resolve("extracted")
        unzipToDir(extractedSealJar, extracted)
        val extractedBundle =
            ArchiveLayoutDetector.loadAndVerifyFromClasspath(
                classpath = extracted.toString(),
                requireReadOnlyMountOverride = false,
            )
        assertEquals(PackagingLayout.EXTRACTED_LAUNCHER, extractedBundle.layout)

        val multiCp = listOf(sealedJar.toString(), rawJar.toString()).joinToString(File.pathSeparator)
        val multiEx = assertThrows<SbobFailureException> { ArchiveLayoutDetector.detectFromClasspath(multiCp) }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, multiEx.exitCode)

        val flatDir = tmp.resolve("flat-classes")
        Files.createDirectories(flatDir)
        val flatEx = assertThrows<SbobFailureException> { ArchiveLayoutDetector.detectFromPath(flatDir) }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, flatEx.exitCode)
    }

    @Test
    fun `enforces allowlist, loader SHA-256, proxy tuples, redefinition ban, re-entrancy, and loadable poison bytecode`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildBoot4AotJar(tmp.resolve("guard-raw.jar"))
        val sealedJar = tmp.resolve("guard-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val baseBundle = ArchiveLayoutDetector.loadAndVerifyFromClasspath(sealedJar.toString())
        val updatedUniverse =
            baseBundle.jvmProfile.classUniverse.copy(
                hiddenClassLambdaHosts = listOf("com/acme/orders/OrderApplication"),
            )
        val bundle =
            baseBundle.copy(
                allowedClasses = baseBundle.allowedClasses + "com/acme/orders/OrderApplication",
                allowedProxyTuples = setOf(listOf("com/acme/orders/OrderApi", "java/io/Serializable")),
                jvmProfile = baseBundle.jvmProfile.copy(classUniverse = updatedUniverse),
            )

        val engine = BytecodeGuardEngine(bundle)
        assertEquals(
            ClassLoadDecision.Allow,
            engine.evaluate(ClassLoadRequest(LoaderKind.LAUNCHED_CLASSLOADER, "com/acme/orders/OrderApplication", ByteArray(4))),
        )
        assertEquals(
            ClassLoadDecision.Allow,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.LAUNCHED_CLASSLOADER,
                    internalClassName = "jdk/proxy2/\$Proxy1",
                    classfileBytes = ByteArray(4),
                    proxyInterfaces = listOf("java.io.Serializable", "com.acme.orders.OrderApi"),
                ),
            ),
        )

        val launcherBytes =
            ZipFile(sealedJar.toFile()).use { zf ->
                zf.getInputStream(zf.getEntry("org/springframework/boot/loader/launch/JarLauncher.class")).use { it.readAllBytes() }
            }
        assertEquals(
            ClassLoadDecision.Allow,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "org/springframework/boot/loader/launch/JarLauncher",
                    classfileBytes = launcherBytes,
                ),
            ),
        )

        val tamperedLoader =
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "org/springframework/boot/loader/launch/JarLauncher",
                    classfileBytes = "tampered".toByteArray(),
                ),
            )
        assertInstanceOf(ClassLoadDecision.RejectWithPoison::class.java, tamperedLoader)

        val redef =
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.LAUNCHED_CLASSLOADER,
                    internalClassName = "com/acme/orders/OrderApplication",
                    classfileBytes = ByteArray(4),
                    isRedefinition = true,
                ),
            )
        assertInstanceOf(ClassLoadDecision.RejectWithPoison::class.java, redef)

        val hiddenOk =
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.LAUNCHED_CLASSLOADER,
                    internalClassName = "com/acme/orders/OrderApplication\$\$Lambda/0x01",
                    classfileBytes = byteArrayOf(1, 2, 3),
                    isHiddenClass = true,
                    hiddenLookupCallerInternal = "java/lang/invoke/InnerClassLambdaMetafactory",
                    hiddenNestHostInternal = "com/acme/orders/OrderApplication",
                ),
            )
        assertEquals(ClassLoadDecision.Allow, hiddenOk)

        val hiddenBad =
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.LAUNCHED_CLASSLOADER,
                    internalClassName = "com/evil/Hidden\$\$Lambda",
                    classfileBytes = byteArrayOf(1),
                    isHiddenClass = true,
                    hiddenLookupCallerInternal = "com/evil/Injector",
                    hiddenNestHostInternal = "com/acme/orders/OrderApplication",
                ),
            )
        assertInstanceOf(ClassLoadDecision.RejectWithPoison::class.java, hiddenBad)

        engine.withTransformInProgress {
            assertEquals(
                ClassLoadDecision.Allow,
                engine.evaluate(ClassLoadRequest(LoaderKind.BOOTSTRAP, "java/lang/String", ByteArray(2))),
            )
            assertInstanceOf(
                ClassLoadDecision.RejectWithPoison::class.java,
                engine.evaluate(ClassLoadRequest(LoaderKind.LAUNCHED_CLASSLOADER, "com/evil/Reentrant", ByteArray(2))),
            )
        }

        val evilDecision =
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.LAUNCHED_CLASSLOADER,
                    internalClassName = "com/evil/Backdoor",
                    classfileBytes = emptyClass(ClassFile.of(), "com/evil/Backdoor"),
                ),
            ) as ClassLoadDecision.RejectWithPoison
        assertTrue(Sha256.hex(evilDecision.poisonBytes).length == 64)
        val parsedPoison = ClassFile.of().parse(evilDecision.poisonBytes)
        assertEquals("com/evil/Backdoor", parsedPoison.thisClass().asInternalName())
        val poisonLoader = ByteClassLoader(BytecodeGuardEngine::class.java.classLoader, "com.evil.Backdoor", evilDecision.poisonBytes)
        val initError = assertThrows<ExceptionInInitializerError> { Class.forName("com.evil.Backdoor", true, poisonLoader) }
        assertTrue(initError.cause is SecurityException)
    }

    @Test
    fun `allows BOOTSTRAP JDK internal hidden classes while rejecting non-JDK hosts or non-bootstrap null hosts`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildBoot4AotJar(tmp.resolve("hidden-raw.jar"))
        val sealedJar = tmp.resolve("hidden-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val engine = BytecodeGuardEngine(SealVerifier.loadVerifiedFatJar(sealedJar))
        val validCaller = "java/lang/invoke/InnerClassLambdaMetafactory"

        assertEquals(
            ClassLoadDecision.Allow,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.BOOTSTRAP,
                    internalClassName = null,
                    classfileBytes = byteArrayOf(1, 2, 3),
                    isHiddenClass = true,
                    hiddenLookupCallerInternal = validCaller,
                    hiddenNestHostInternal = null,
                ),
            ),
        )
        assertEquals(
            ClassLoadDecision.Allow,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.BOOTSTRAP,
                    internalClassName = null,
                    classfileBytes = byteArrayOf(1, 2, 3),
                    isHiddenClass = true,
                    hiddenLookupCallerInternal = validCaller,
                    hiddenNestHostInternal = "jdk/internal/misc/Unsafe",
                ),
            ),
        )
        assertInstanceOf(
            ClassLoadDecision.RejectWithPoison::class.java,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.BOOTSTRAP,
                    internalClassName = null,
                    classfileBytes = byteArrayOf(1, 2, 3),
                    isHiddenClass = true,
                    hiddenLookupCallerInternal = validCaller,
                    hiddenNestHostInternal = "com/evil/Host",
                ),
            ),
        )
        assertInstanceOf(
            ClassLoadDecision.RejectWithPoison::class.java,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.BOOTSTRAP,
                    internalClassName = null,
                    classfileBytes = byteArrayOf(1, 2, 3),
                    isHiddenClass = true,
                    hiddenLookupCallerInternal = "com/evil/Injector",
                    hiddenNestHostInternal = "java/lang/String",
                ),
            ),
        )
        assertInstanceOf(
            ClassLoadDecision.RejectWithPoison::class.java,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.LAUNCHED_CLASSLOADER,
                    internalClassName = null,
                    classfileBytes = byteArrayOf(1, 2, 3),
                    isHiddenClass = true,
                    hiddenLookupCallerInternal = validCaller,
                    hiddenNestHostInternal = null,
                ),
            ),
        )
    }

    private class ByteClassLoader(
        parent: ClassLoader,
        private val targetName: String,
        private val bytes: ByteArray,
    ) : ClassLoader(parent) {
        override fun findClass(name: String): Class<*> = if (name == targetName) defineClass(name, bytes, 0, bytes.size) else super.findClass(name)
    }

    private fun buildBoot4AotJar(dest: Path): Path {
        val cf = ClassFile.of()
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.OrderApplication",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            putEntry(jos, "META-INF/MANIFEST.MF", manifest)
            putEntry(jos, "org/springframework/boot/loader/launch/JarLauncher.class", emptyClass(cf, "org/springframework/boot/loader/launch/JarLauncher"))
            putEntry(jos, "BOOT-INF/classes/com/acme/orders/OrderApplication.class", emptyClass(cf, "com/acme/orders/OrderApplication"))
            putEntry(
                jos,
                "BOOT-INF/classes/com/acme/orders/OrderApplication__ApplicationContextInitializer.class",
                emptyClass(cf, "com/acme/orders/OrderApplication__ApplicationContextInitializer"),
            )
        }
        return dest
    }

    private fun emptyClass(
        cf: ClassFile,
        internalName: String,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            if (internalName.endsWith("OrderApplication")) {
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) {
                    it.return_()
                }
            }
        }

    private fun putEntry(
        jos: JarOutputStream,
        path: String,
        bytes: ByteArray,
    ) {
        jos.putNextEntry(JarEntry(path))
        jos.write(bytes)
        jos.closeEntry()
    }

    private fun unzipToDir(
        zipPath: Path,
        dest: Path,
    ) {
        Files.createDirectories(dest)
        ZipFile(zipPath.toFile()).use { zf ->
            val enum = zf.entries()
            while (enum.hasMoreElements()) {
                val e = enum.nextElement()
                if (!e.isDirectory) {
                    val target = dest.resolve(e.name)
                    Files.createDirectories(target.parent)
                    zf.getInputStream(e).use { Files.copy(it, target) }
                }
            }
        }
    }
}
