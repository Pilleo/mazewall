package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.OciImageReader
import dev.mazewall.sbob.core.internal.XrayArtifactLoader
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.SourceFileAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayAutoReachabilityTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `spring boot fat jar enables zero-config auto-reachability and populates readiness breakdown`() {
        val depAJar =
            jarBytes(
                mapOf(
                    "META-INF/maven/com.dep/active/pom.properties" to pomProps("com.dep", "active", "1.0.0"),
                    "com/dep/ActiveNet.class" to buildNetClass("com/dep/ActiveNet", "ActiveNet.java", "ping"),
                ),
            )
        val depBJar =
            jarBytes(
                mapOf(
                    "META-INF/maven/com.dep/dormant/pom.properties" to pomProps("com.dep", "dormant", "1.0.0"),
                    "com/dep/DormantExec.class" to buildExecClass("com/dep/DormantExec", "DormantExec.java", "run"),
                ),
            )
        val bootJar = tempDir.resolve("demo-boot.jar")
        writeJar(
            bootJar,
            mapOf(
                "META-INF/MANIFEST.MF" to
                    (
                        "Manifest-Version: 1.0\r\n" +
                            "Main-Class: org.springframework.boot.loader.launch.JarLauncher\r\n" +
                            "Start-Class: com.acme.boot.DemoApp\r\n\r\n"
                    ).toByteArray(StandardCharsets.UTF_8),
                "org/springframework/boot/loader/launch/JarLauncher.class" to buildBenignClass("org/springframework/boot/loader/launch/JarLauncher"),
                "BOOT-INF/classes/com/acme/boot/DemoApp.class" to buildBenignClass("com/acme/boot/DemoApp"),
                "BOOT-INF/classes/com/acme/boot/web/PingController.class" to
                    buildCallerClass("com/acme/boot/web/PingController", "PingController.java", "handle", "com/dep/ActiveNet", "ping"),
                "BOOT-INF/lib/active-1.0.0.jar" to depAJar,
                "BOOT-INF/lib/dormant-1.0.0.jar" to depBJar,
            ),
        )

        val report = DependencyXrayScanner.scanJar(bootJar)
        assertEquals(listOf("com/acme/boot/"), report.appPackagePrefixes)
        val active = report.artifacts.single { it.id == "com.dep:active" }
        val dormant = report.artifacts.single { it.id == "com.dep:dormant" }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in active.appReachableEffects)
        assertTrue(active.witnesses.any { it.reachability == XrayReachability.APP_REACHABLE })
        assertTrue(dormant.appReachableEffects.isEmpty())
        assertTrue(dormant.witnesses.any { it.reachability == XrayReachability.PRESENT_IN_JAR_ONLY })

        val approx = report.guaranteeGaps.single { it.code == XrayGuaranteeGapCode.APP_REACHABILITY_APPROXIMATE }
        assertEquals(XrayGuaranteeGapSeverity.LIMITATION, approx.severity)
        assertTrue("BOOT-INF/classes" in approx.why)

        val readiness = report.enforcementReadiness()
        val netStatus = readiness.statusFor(EnforcementControl.NO_NETWORK)
        assertEquals(ControlReadinessTier.LIBRARY_ONLY_BLOCKED, netStatus.tier)
        assertEquals(listOf("com.dep:active"), netStatus.appReachableBlockingArtifacts)
        assertTrue(netStatus.jarOnlyBlockingArtifacts.isEmpty())

        val execStatus = readiness.statusFor(EnforcementControl.NO_EXEC)
        assertEquals(ControlReadinessTier.LIBRARY_ONLY_BLOCKED, execStatus.tier)
        assertTrue(execStatus.appReachableBlockingArtifacts.isEmpty())
        assertEquals(listOf("com.dep:dormant"), execStatus.jarOnlyBlockingArtifacts)
        assertEquals(report, XrayReport.fromJson(report.toJson()))
    }

    @Test
    fun `honors custom Spring-Boot-Classes and Spring-Boot-Lib headers and external Start-Class`() {
        val extStartJar =
            jarBytes(
                mapOf(
                    "META-INF/maven/com.ext/launcher/pom.properties" to pomProps("com.ext", "launcher", "1.0.0"),
                    "com/ext/ExternalStart.class" to buildMainCallerClass("com/ext/ExternalStart", "com/dep/NetSink", "call"),
                ),
            )
        val depJar =
            jarBytes(
                mapOf(
                    "META-INF/maven/com.dep/net/pom.properties" to pomProps("com.dep", "net", "1.0.0"),
                    "com/dep/NetSink.class" to buildNetClass("com/dep/NetSink", "NetSink.java", "call"),
                ),
            )
        val customJar = tempDir.resolve("custom-boot.jar")
        writeJar(
            customJar,
            mapOf(
                "META-INF/MANIFEST.MF" to
                    (
                        "Manifest-Version: 1.0\r\n" +
                            "Spring-Boot-Classes: APP-INF/classes/\r\n" +
                            "Spring-Boot-Lib: APP-INF/lib/\r\n" +
                            "Start-Class: com.ext.ExternalStart\r\n\r\n"
                    ).toByteArray(StandardCharsets.UTF_8),
                "APP-INF/classes/com/acme/Marker.class" to buildBenignClass("com/acme/Marker"),
                "APP-INF/lib/launcher-1.0.0.jar" to extStartJar,
                "APP-INF/lib/net-1.0.0.jar" to depJar,
            ),
        )

        val report = DependencyXrayScanner.scanJar(customJar)
        assertEquals(listOf("com/acme/", "com/ext/"), report.appPackagePrefixes)
        val net = report.artifacts.single { it.id == "com.dep:net" }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in net.appReachableEffects)
        assertTrue(report.artifacts.any { it.location.endsWith("!/APP-INF/classes") })
    }

    @Test
    fun `quarkus fast-jar expands Class-Path across jar dir and image modes and runs auto-reachability`() {
        val quarkusDir = Files.createDirectories(tempDir.resolve("quarkus-app"))
        Files.createDirectories(quarkusDir.resolve("lib/boot"))
        Files.createDirectories(quarkusDir.resolve("lib/main"))
        Files.createDirectories(quarkusDir.resolve("app"))
        Files.createDirectories(quarkusDir.resolve("quarkus"))

        writeJar(
            quarkusDir.resolve("lib/boot/boot-1.0.jar"),
            mapOf(
                "META-INF/maven/io.quarkus/boot/pom.properties" to pomProps("io.quarkus", "boot", "1.0"),
                "io/quarkus/boot/BootHelper.class" to buildBenignClass("io/quarkus/boot/BootHelper"),
            ),
        )
        writeJar(
            quarkusDir.resolve("lib/main/active-1.0.jar"),
            mapOf(
                "META-INF/maven/com.qdep/active/pom.properties" to pomProps("com.qdep", "active", "1.0"),
                "com/qdep/ActiveClient.class" to buildNetClass("com/qdep/ActiveClient", "ActiveClient.java", "send"),
            ),
        )
        writeJar(
            quarkusDir.resolve("lib/main/unused-1.0.jar"),
            mapOf(
                "META-INF/maven/com.qdep/unused/pom.properties" to pomProps("com.qdep", "unused", "1.0"),
                "com/qdep/UnusedExec.class" to buildExecClass("com/qdep/UnusedExec", "UnusedExec.java", "exec"),
            ),
        )
        writeJar(
            quarkusDir.resolve("app/my-app-1.0.jar"),
            mapOf(
                "META-INF/maven/com.myq/app/pom.properties" to pomProps("com.myq", "app", "1.0"),
                "com/myq/Service.class" to buildCallerClass("com/myq/Service", "Service.java", "serve", "com/qdep/ActiveClient", "send"),
            ),
        )
        writeJar(
            quarkusDir.resolve("quarkus/generated-bytecode.jar"),
            mapOf(
                "com/myq/gen/Generated.class" to buildBenignClass("com/myq/gen/Generated"),
            ),
        )
        val runJar = quarkusDir.resolve("quarkus-run.jar")
        val manifest =
            "Manifest-Version: 1.0\r\n" +
                "Main-Class: io.quarkus.bootstrap.runner.QuarkusEntryPoint\r\n" +
                "Class-Path: lib/boot/boot-1.0.jar lib/main/active-1.0.jar lib/main/un\r\n" +
                " used-1.0.jar app/my-app-1.0.jar quarkus/generated-bytecode.jar\r\n" +
                "  ./quarkus-run.jar\r\n\r\n"
        writeJar(
            runJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest.toByteArray(StandardCharsets.UTF_8),
                "io/quarkus/bootstrap/runner/QuarkusEntryPoint.class" to buildBenignClass("io/quarkus/bootstrap/runner/QuarkusEntryPoint"),
            ),
        )

        val jarReport = DependencyXrayScanner.scanJar(runJar)
        assertEquals(listOf(XrayArtifactRole.APP_ARCHIVE), jarReport.artifacts.single { it.id == "com.myq:app" }.roles)
        assertTrue(
            jarReport.artifacts
                .single { it.location == "quarkus/generated-bytecode.jar" }
                .roles
                .contains(XrayArtifactRole.APP_ARCHIVE),
        )
        assertEquals(listOf(XrayArtifactRole.LIBRARY), jarReport.artifacts.single { it.id == "com.qdep:active" }.roles)
        assertEquals(listOf(XrayArtifactRole.LIBRARY), jarReport.artifacts.single { it.location == "quarkus-run.jar" }.roles)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in jarReport.artifacts.single { it.id == "com.qdep:active" }.appReachableEffects)
        assertTrue(
            jarReport.artifacts
                .single { it.id == "com.qdep:unused" }
                .appReachableEffects
                .isEmpty(),
        )
        assertTrue("com/myq/" in jarReport.appPackagePrefixes)

        val dirLoaded = XrayArtifactLoader.loadFromDirectory(quarkusDir, Runtime.version().feature())
        assertTrue(dirLoaded.units.single { it.id == "com.myq:app" }.isAutoAppRootCandidate)
        assertTrue(dirLoaded.units.single { it.location == "quarkus/generated-bytecode.jar" }.isAutoAppRootCandidate)
        assertFalse(dirLoaded.units.single { it.location == "quarkus-run.jar" }.isAutoAppRootCandidate)
        assertFalse(dirLoaded.units.single { it.id == "com.qdep:active" }.isAutoAppRootCandidate)

        val rootfs = Files.createDirectories(tempDir.resolve("q-rootfs"))
        val deployDir = Files.createDirectories(rootfs.resolve("deployments"))
        Files.walk(quarkusDir).forEach { src ->
            val target = deployDir.resolve(quarkusDir.relativize(src))
            if (Files.isDirectory(src)) {
                Files.createDirectories(target)
            } else {
                Files.copy(src, target)
            }
        }
        val imageLoaded = OciImageReader.readRootfsDir(rootfs).use { staged -> XrayArtifactLoader.loadFromStagedImage(staged, Runtime.version().feature()) }
        assertTrue(imageLoaded.units.single { it.id == "com.myq:app" }.isAutoAppRootCandidate)
        assertTrue(imageLoaded.units.single { it.location == "/deployments/quarkus/generated-bytecode.jar" }.isAutoAppRootCandidate)
        assertFalse(imageLoaded.units.single { it.location == "/deployments/quarkus-run.jar" }.isAutoAppRootCandidate)
    }

    @Test
    fun `manifest Class-Path rejects url schemes absolute paths traversal symlinks missing files and respects budget`() {
        val outside = tempDir.resolve("outside.jar")
        writeJar(outside, mapOf("com/evil/Out.class" to buildBenignClass("com/evil/Out")))

        val dir = Files.createDirectories(tempDir.resolve("cp-sec"))
        val realDep = dir.resolve("real.jar")
        writeJar(realDep, mapOf("com/ok/Real.class" to buildBenignClass("com/ok/Real")))
        val symFile = dir.resolve("sym.jar")
        Files.createSymbolicLink(symFile, outside)
        val dangleFile = dir.resolve("dangle.jar")
        Files.createSymbolicLink(dangleFile, tempDir.resolve("absent-outside.jar"))
        val symDir = dir.resolve("symdir")
        Files.createSymbolicLink(symDir, tempDir)
        Files.writeString(dir.resolve("notes.txt"), "not a jar")

        val mainJar = dir.resolve("main.jar")
        val manifest =
            "Manifest-Version: 1.0\r\n" +
                "Class-Path: https://evil.example/a.jar file:///etc/passwd /abs.jar\r\n" +
                "  ../outside.jar sym.jar dangle.jar symdir/outside.jar missing.jar notes.txt\r\n" +
                "  bad\u0007ctrl.jar real.jar real.jar\r\n\r\n"
        writeJar(
            mainJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest.toByteArray(StandardCharsets.UTF_8),
                "com/main/Main.class" to buildBenignClass("com/main/Main"),
            ),
        )

        val loaded = XrayArtifactLoader.loadFromJar(mainJar, Runtime.version().feature())
        val gapSubjects =
            loaded.globalGaps
                .filter { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
                .map { it.subject }
                .toSet()
        assertTrue("https://evil.example/a.jar" in gapSubjects)
        assertTrue("file:///etc/passwd" in gapSubjects)
        assertTrue("/abs.jar" in gapSubjects)
        assertTrue("../outside.jar" in gapSubjects)
        assertTrue("sym.jar" in gapSubjects)
        assertTrue("dangle.jar" in gapSubjects)
        assertTrue(loaded.globalGaps.any { it.subject == "dangle.jar" && it.why.contains("resolves through a symbolic link") })
        assertTrue("symdir/outside.jar" in gapSubjects)
        assertTrue("missing.jar" in gapSubjects)
        assertTrue("notes.txt" in gapSubjects)
        assertTrue("bad\u0007ctrl.jar" in gapSubjects)
        assertTrue(loaded.globalGaps.all { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE })
        assertEquals(1, loaded.units.count { it.location == "real.jar" })

        val budgetLoaded =
            XrayArtifactLoader.loadFromJar(
                mainJar,
                Runtime.version().feature(),
                budgets = XrayArtifactLoader.LoaderBudgets(maxClassPathEntries = 0),
            )
        assertTrue(budgetLoaded.globalGaps.any { it.why.contains("entry count exceeded limit") })

        val manyMissingJar = dir.resolve("many-missing.jar")
        val missingTokens = (1..15).joinToString(" ") { "missing-$it.jar" }
        writeJar(
            manyMissingJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\r\nClass-Path: $missingTokens\r\n\r\n".toByteArray(StandardCharsets.UTF_8),
                "com/main/Main.class" to buildBenignClass("com/main/Main"),
            ),
        )
        val cappedMissing =
            XrayArtifactLoader.loadFromJar(
                manyMissingJar,
                Runtime.version().feature(),
                budgets = XrayArtifactLoader.LoaderBudgets(maxClassPathEntries = 3),
            )
        val missingGaps = cappedMissing.globalGaps.filter { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT }
        assertEquals(4, missingGaps.size)
        assertEquals(1, missingGaps.count { it.why.contains("entry count exceeded limit (3)") })
        assertTrue(missingGaps.all { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE })
    }

    @Test
    fun `quarkus fast-jar does not promote nested jars inside app archives to APP_ARCHIVE`() {
        val quarkusDir = Files.createDirectories(tempDir.resolve("quarkus-nested"))
        Files.createDirectories(quarkusDir.resolve("app/sub"))
        val nestedDepBytes =
            jarBytes(
                mapOf(
                    "META-INF/maven/com.thirdparty/dep/pom.properties" to pomProps("com.thirdparty", "dep", "1.0"),
                    "com/thirdparty/Dep.class" to buildExecClass("com/thirdparty/Dep", "Dep.java", "run"),
                ),
            )
        writeJar(
            quarkusDir.resolve("app/direct.jar"),
            mapOf(
                "META-INF/maven/com.myq/direct/pom.properties" to pomProps("com.myq", "direct", "1.0"),
                "com/myq/Direct.class" to buildBenignClass("com/myq/Direct"),
            ),
        )
        writeJar(
            quarkusDir.resolve("app/foo.jar"),
            mapOf(
                "META-INF/maven/com.myq/foo/pom.properties" to pomProps("com.myq", "foo", "1.0"),
                "com/myq/Foo.class" to buildBenignClass("com/myq/Foo"),
                "lib/dep.jar" to nestedDepBytes,
            ),
        )
        writeJar(
            quarkusDir.resolve("app/sub/subdep.jar"),
            mapOf(
                "META-INF/maven/com.thirdparty/subdep/pom.properties" to pomProps("com.thirdparty", "subdep", "1.0"),
                "com/thirdparty/SubDep.class" to buildBenignClass("com/thirdparty/SubDep"),
            ),
        )
        val runJar = quarkusDir.resolve("quarkus-run.jar")
        val manifest =
            "Manifest-Version: 1.0\r\n" +
                "Main-Class: io.quarkus.bootstrap.runner.QuarkusEntryPoint\r\n" +
                "Class-Path: app/direct.jar app/foo.jar app/sub/subdep.jar\r\n\r\n"
        writeJar(
            runJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest.toByteArray(StandardCharsets.UTF_8),
                "io/quarkus/bootstrap/runner/QuarkusEntryPoint.class" to buildBenignClass("io/quarkus/bootstrap/runner/QuarkusEntryPoint"),
            ),
        )

        val loaded = XrayArtifactLoader.loadFromJar(runJar, Runtime.version().feature())
        val directApp = loaded.units.single { it.location == "app/direct.jar" }
        assertTrue(directApp.isAutoAppRootCandidate)
        assertTrue(XrayArtifactRole.APP_ARCHIVE in directApp.roles)

        val outerClasses = loaded.units.single { it.location == "app/foo.jar!/classes" }
        assertFalse(outerClasses.isAutoAppRootCandidate)

        val nestedDep = loaded.units.single { it.location == "app/foo.jar!/lib/dep.jar" }
        assertFalse(nestedDep.isAutoAppRootCandidate)
        assertFalse(XrayArtifactRole.APP_ARCHIVE in nestedDep.roles)
        val subDep = loaded.units.single { it.location == "app/sub/subdep.jar" }
        assertFalse(subDep.isAutoAppRootCandidate)
        assertFalse(XrayArtifactRole.APP_ARCHIVE in subDep.roles)
    }

    @Test
    fun `standalone library jar and un-decomposed shaded uber-jar stay un-auto-seeded`() {
        val libJar = tempDir.resolve("solo-lib.jar")
        writeJar(
            libJar,
            mapOf(
                "META-INF/maven/com.solo/lib/pom.properties" to pomProps("com.solo", "lib", "1.0.0"),
                "com/solo/Helper.class" to buildExecClass("com/solo/Helper", "Helper.java", "run"),
            ),
        )
        val libReport = DependencyXrayScanner.scanJar(libJar)
        assertTrue(libReport.appPackagePrefixes.isEmpty())
        assertFalse(libReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.APP_REACHABILITY_APPROXIMATE })
        assertTrue(
            libReport
                .enforcementReadiness()
                .statusFor(EnforcementControl.NO_EXEC)
                .jarOnlyBlockingArtifacts
                .isEmpty(),
        )

        val shadedJar = tempDir.resolve("shaded-uber.jar")
        writeJar(
            shadedJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\r\nMain-Class: com.uber.Main\r\n\r\n".toByteArray(StandardCharsets.UTF_8),
                "META-INF/maven/com.uber/app/pom.properties" to pomProps("com.uber", "app", "1.0.0"),
                "META-INF/maven/com.dep/exec/pom.properties" to pomProps("com.dep", "exec", "1.0.0"),
                "com/uber/Main.class" to buildExecClass("com/uber/Main", "Main.java", "main"),
            ),
        )
        val shadedReport = DependencyXrayScanner.scanJar(shadedJar)
        assertTrue(shadedReport.appPackagePrefixes.isEmpty())
        assertFalse(shadedReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.APP_REACHABILITY_APPROXIMATE })
    }

    private fun buildBenignClass(owner: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.withMethodBody(ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void))
                code.return_()
            }
        }

    private fun buildCallerClass(
        owner: String,
        sourceFile: String,
        methodName: String,
        targetOwner: String,
        targetMethod: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            cb.withMethodBody(methodName, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                code.lineNumber(12)
                code.invokestatic(ClassDesc.ofInternalName(targetOwner), targetMethod, MethodTypeDesc.of(ConstantDescs.CD_void))
                code.return_()
            }
        }

    private fun buildMainCallerClass(
        owner: String,
        targetOwner: String,
        targetMethod: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            val mainDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String.arrayType())
            cb.withMethodBody("main", mainDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.invokestatic(ClassDesc.ofInternalName(targetOwner), targetMethod, MethodTypeDesc.of(ConstantDescs.CD_void))
                code.return_()
            }
        }

    private fun buildNetClass(
        owner: String,
        sourceFile: String,
        methodName: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            val socketDesc = ClassDesc.ofInternalName("java/net/Socket")
            val ctorDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String, ConstantDescs.CD_int)
            cb.withMethodBody(methodName, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.lineNumber(9)
                code.new_(socketDesc)
                code.dup()
                code.ldc(code.constantPool().stringEntry("example.com"))
                code.bipush(80)
                code.invokespecial(socketDesc, ConstantDescs.INIT_NAME, ctorDesc)
                code.pop()
                code.return_()
            }
        }

    private fun buildExecClass(
        owner: String,
        sourceFile: String,
        methodName: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            val pbDesc = ClassDesc.ofInternalName("java/lang/ProcessBuilder")
            val ctorDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String.arrayType())
            val startDesc = MethodTypeDesc.of(ClassDesc.ofInternalName("java/lang/Process"))
            cb.withMethodBody(methodName, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.lineNumber(21)
                code.new_(pbDesc)
                code.dup()
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokespecial(pbDesc, ConstantDescs.INIT_NAME, ctorDesc)
                code.invokevirtual(pbDesc, "start", startDesc)
                code.pop()
                code.return_()
            }
        }

    private fun pomProps(
        groupId: String,
        artifactId: String,
        version: String,
    ): ByteArray = "groupId=$groupId\nartifactId=$artifactId\nversion=$version\n".toByteArray(StandardCharsets.UTF_8)

    private fun jarBytes(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            entries.forEach { (name, bytes) ->
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private fun writeJar(
        target: Path,
        entries: Map<String, ByteArray>,
    ) {
        Files.write(target, jarBytes(entries))
    }
}
