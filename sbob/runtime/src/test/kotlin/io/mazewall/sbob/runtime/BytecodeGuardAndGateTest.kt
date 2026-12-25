package io.mazewall.sbob.runtime

import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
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
import java.nio.file.StandardCopyOption
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile

class BytecodeGuardAndGateTest {
    @Test
    fun `detects FAT_JAR and EXTRACTED_LAUNCHER cleanly while rejecting multi-entry and flat classpaths`(
        @TempDir tmp: Path,
    ) {
        val rawJar = tmp.resolve("orders-raw.jar")
        Files.copy(sharedRawJar, rawJar, StandardCopyOption.REPLACE_EXISTING)
        val sealedJar = tmp.resolve("orders-sealed.jar")
        Files.copy(sharedContainerSealedFatJar, sealedJar, StandardCopyOption.REPLACE_EXISTING)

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
        Files.copy(sharedExtractedSealedJar, extractedSealJar, StandardCopyOption.REPLACE_EXISTING)
        val extracted = tmp.resolve("extracted")
        unzipToDir(extractedSealJar, extracted)
        val extractedBundle =
            ArchiveLayoutDetector.loadAndVerifyFromClasspath(
                classpath = extracted.toString(),
                requireReadOnlyMountOverride = false,
            )
        assertEquals(PackagingLayout.EXTRACTED_LAUNCHER, extractedBundle.layout)

        val roDefaultErr =
            assertThrows<SbobFailureException> {
                ArchiveLayoutDetector.loadAndVerifyFromClasspath(
                    classpath = extracted.toString(),
                    requireReadOnlyMountOverride = null,
                )
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, roDefaultErr.exitCode)

        val extractedWritable = tmp.resolve("extracted-writable")
        unzipToDir(extractedSealJar, extractedWritable)
        rewriteSealWithWritableAppRoot(extractedWritable)
        val writableBundle =
            ArchiveLayoutDetector.loadAndVerifyFromClasspath(
                classpath = extractedWritable.toString(),
                requireReadOnlyMountOverride = null,
            )
        assertEquals(PackagingLayout.EXTRACTED_LAUNCHER, writableBundle.layout)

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
        val sealedJar = tmp.resolve("guard-sealed.jar")
        Files.copy(sharedDefaultSealedFatJar, sealedJar, StandardCopyOption.REPLACE_EXISTING)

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

        val unauthorizedAppLoader =
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "com/evil/RootClass",
                    classfileBytes = "bytes".toByteArray(),
                ),
            )
        assertInstanceOf(ClassLoadDecision.RejectWithPoison::class.java, unauthorizedAppLoader)

        assertEquals(
            ClassLoadDecision.Allow,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "jdk/proxy2/\$Proxy9",
                    classfileBytes = ByteArray(4),
                    proxyInterfaces = listOf("java.io.Serializable", "com.acme.orders.OrderApi"),
                ),
            ),
        )
        assertInstanceOf(
            ClassLoadDecision.RejectWithPoison::class.java,
            engine.evaluate(
                ClassLoadRequest(
                    loaderKind = LoaderKind.APP_CLASSLOADER,
                    internalClassName = "jdk/proxy2/\$Proxy10",
                    classfileBytes = ByteArray(4),
                    proxyInterfaces = listOf("java.lang.Runnable"),
                ),
            ),
        )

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
            engine.withTransformInProgress {
                assertInstanceOf(
                    ClassLoadDecision.RejectWithPoison::class.java,
                    engine.evaluate(ClassLoadRequest(LoaderKind.LAUNCHED_CLASSLOADER, "com/evil/NestedReentrant", ByteArray(2))),
                )
            }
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
        val sealedJar = tmp.resolve("hidden-sealed.jar")
        Files.copy(sharedDefaultSealedFatJar, sealedJar, StandardCopyOption.REPLACE_EXISTING)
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

    private fun rewriteSealWithWritableAppRoot(extractedDir: Path) {
        val jvmPath = extractedDir.resolve(io.mazewall.sbob.schema.SbobSealManifest.PATH_JVM_YAML)
        val updatedProfile =
            io.mazewall.sbob.schema.SbobJvmProfile
                .fromYaml(Files.readString(jvmPath, StandardCharsets.UTF_8))
                .let { p ->
                    p.copy(runtimeInvariants = p.runtimeInvariants.copy(requireReadOnlyAppRootMount = false))
                }
        val newJvmBytes = updatedProfile.toYaml().toByteArray(StandardCharsets.UTF_8)
        val newJvmSha = Sha256.hex(newJvmBytes)
        Files.write(jvmPath, newJvmBytes)
        val basePath = extractedDir.resolve(io.mazewall.sbob.schema.SbobSealManifest.PATH_BASE_YAML)
        val oldBase =
            io.mazewall.sbob.schema.RuntimeProfileCodec
                .fromYaml(Files.readString(basePath, StandardCharsets.UTF_8))
        val newBaseAnnotations =
            oldBase.metadata.annotations +
                (io.mazewall.sbob.schema.RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256 to newJvmSha)
        val newBaseBytes =
            io.mazewall.sbob.schema.RuntimeProfileCodec
                .toYaml(oldBase.copy(metadata = oldBase.metadata.copy(annotations = newBaseAnnotations)))
                .toByteArray(StandardCharsets.UTF_8)
        Files.write(basePath, newBaseBytes)
        val sealPath = extractedDir.resolve(io.mazewall.sbob.schema.SbobSealManifest.PATH_SEAL_YAML)
        val oldSeal =
            io.mazewall.sbob.schema.SbobSealManifest
                .fromYaml(Files.readString(sealPath, StandardCharsets.UTF_8))
        val newArtifacts =
            oldSeal.artifacts.map { entry ->
                when (entry.path) {
                    io.mazewall.sbob.schema.SbobSealManifest.PATH_JVM_YAML ->
                        entry.copy(sizeBytes = newJvmBytes.size.toLong(), sha256 = newJvmSha)
                    io.mazewall.sbob.schema.SbobSealManifest.PATH_BASE_YAML ->
                        entry.copy(sizeBytes = newBaseBytes.size.toLong(), sha256 = Sha256.hex(newBaseBytes))
                    else -> entry
                }
            }
        Files.writeString(sealPath, oldSeal.copy(artifacts = newArtifacts).toYaml(), StandardCharsets.UTF_8)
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

    companion object {
        @JvmStatic
        @TempDir
        lateinit var sharedTmp: Path

        private lateinit var sharedRawJar: Path
        private lateinit var sharedDefaultSealedFatJar: Path
        private lateinit var sharedContainerSealedFatJar: Path
        private lateinit var sharedExtractedSealedJar: Path

        @JvmStatic
        @BeforeAll
        fun setUpSharedFixtures() {
            sharedRawJar = buildBoot4AotJar(sharedTmp.resolve("shared-raw.jar"))
            sharedDefaultSealedFatJar = sharedTmp.resolve("shared-default-sealed.jar")
            JarSealer.sealFatJar(sharedRawJar, sharedDefaultSealedFatJar)
            sharedContainerSealedFatJar = sharedTmp.resolve("shared-container-sealed.jar")
            JarSealer.sealFatJar(
                sharedRawJar,
                sharedContainerSealedFatJar,
                GeneratorOptions(containerJarPath = "/app/orders.jar"),
            )
            sharedExtractedSealedJar = sharedTmp.resolve("shared-extracted-sealed.jar")
            JarSealer.sealFatJar(
                sharedRawJar,
                sharedExtractedSealedJar,
                GeneratorOptions(packagingLayout = PackagingLayout.EXTRACTED_LAUNCHER, containerJarPath = "/app/orders.jar"),
            )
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
    }
}
