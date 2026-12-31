package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class OfflineMetadataRepoTest {
    @Test
    fun `resolves git metadata catalog with tested-versions default-for latest and transitive requires`(
        @TempDir tmp: Path,
    ) {
        val jar =
            buildAppWithMavenLibs(
                dest = tmp.resolve("catalog-app.jar"),
                libs =
                    listOf(
                        LibSpec("com.example", "exact-lib", "1.2.3"),
                        LibSpec("com.example", "regex-lib", "2.4.1"),
                        LibSpec("com.example", "latest-lib", "9.9.9"),
                    ),
                extraClasses =
                    listOf(
                        "com/example/ExactTarget",
                        "com/example/RegexTarget",
                        "com/example/LatestTarget",
                        "com/example/TransitiveTarget",
                    ),
            )
        val repo = tmp.resolve("graalvm-metadata-repo")
        val metadata = repo.resolve("metadata")
        writeText(
            metadata.resolve("index.json"),
            """
            [
              {"directory": "com.example/exact-lib", "module": "com.example:exact-lib", "requires": ["com.example:dep-lib"]},
              {"directory": "com.example/regex-lib", "module": "com.example:regex-lib"},
              {"directory": "com.example/latest-lib", "module": "com.example:latest-lib"},
              {"directory": "com.example/dep-lib", "module": "com.example:dep-lib", "requires": ["com.example:exact-lib"]}
            ]
            """.trimIndent(),
        )
        writeModuleVersioned(
            metadata.resolve("com.example/exact-lib"),
            indexJson =
                """
                [
                  {"metadata-version": "1.2.3", "tested-versions": ["1.2.3"]},
                  {"metadata-version": "1.0.0", "latest": true}
                ]
                """.trimIndent(),
            versionDir = "1.2.3",
            filename = "reachability-metadata.json",
            content = """{"reflection": [{"type": "com.example.ExactTarget"}]}""",
        )
        writeModuleVersioned(
            metadata.resolve("com.example/regex-lib"),
            indexJson =
                """
                [
                  {"metadata-version": "2.x", "default-for": "2\\..*"},
                  {"metadata-version": "1.x", "latest": true}
                ]
                """.trimIndent(),
            versionDir = "2.x",
            filename = "reflect-config.json",
            content = """[{"name": "com.example.RegexTarget"}]""",
        )
        writeModuleVersioned(
            metadata.resolve("com.example/latest-lib"),
            indexJson =
                """
                [
                  {"metadata-version": "1.0.0", "tested-versions": ["1.0.0"]},
                  {"metadata-version": "3.0.0", "latest": true}
                ]
                """.trimIndent(),
            versionDir = "3.0.0",
            filename = "reachability-metadata.json",
            content = """{"reflection": [{"type": "com.example.LatestTarget"}]}""",
        )
        writeText(
            metadata.resolve("com.example/dep-lib/reachability-metadata.json"),
            """{"reflection": [{"type": "com.example.TransitiveTarget"}]}""",
        )

        val options = GeneratorOptions(metadataRepos = listOf(repo))
        val first = SbobGenerator.analyze(FatJarUniverse.open(jar), options)
        val second = SbobGenerator.analyze(FatJarUniverse.open(jar), options)
        assertEquals(first.classesAllow, second.classesAllow)
        assertEquals(first.canonicalContentSha256, second.canonicalContentSha256)

        val allowed = first.classesAllow.lines().toSet()
        assertTrue("com/example/ExactTarget" in allowed, "Expected ExactTarget from tested-versions")
        assertTrue("com/example/RegexTarget" in allowed, "Expected RegexTarget from default-for")
        assertTrue("com/example/LatestTarget" in allowed, "Expected LatestTarget from latest")
        assertTrue("com/example/TransitiveTarget" in allowed, "Expected TransitiveTarget from cyclic requires closure")
    }

    @Test
    fun `supports unpacked release archive root index and flat overlay directory`(
        @TempDir tmp: Path,
    ) {
        val jar =
            buildAppWithMavenLibs(
                dest = tmp.resolve("overlay-app.jar"),
                libs = listOf(LibSpec("org.demo", "widget", "4.0.0")),
                extraClasses = listOf("org/demo/ReleaseTarget", "org/demo/FlatTarget"),
            )
        val releaseRepo = tmp.resolve("release-archive")
        writeText(
            releaseRepo.resolve("index.json"),
            """[{"directory": "org.demo/widget", "module": "org.demo:widget"}]""",
        )
        writeModuleVersioned(
            releaseRepo.resolve("org.demo/widget"),
            indexJson = """[{"metadata-version": "4.0.0", "tested-versions": ["4.0.0"]}]""",
            versionDir = "4.0.0",
            filename = "reachability-metadata.json",
            content = """{"reflection": [{"type": "org.demo.ReleaseTarget"}]}""",
        )
        val flatRepo = tmp.resolve("flat-overlay")
        writeText(
            flatRepo.resolve("nested/reflect-config.json"),
            """[{"name": "org.demo.FlatTarget"}]""",
        )

        val res =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(metadataRepos = listOf(releaseRepo, flatRepo)),
            )
        val allowed = res.classesAllow.lines().toSet()
        assertTrue("org/demo/ReleaseTarget" in allowed)
        assertTrue("org/demo/FlatTarget" in allowed)
    }

    @Test
    fun `fails closed on missing directory symlink escape and invalid json`(
        @TempDir tmp: Path,
    ) {
        val jar = buildAppWithMavenLibs(tmp.resolve("fail-app.jar"), libs = emptyList(), extraClasses = emptyList())
        val missing = tmp.resolve("does-not-exist")
        val missingErr =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(missing)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missingErr.exitCode)

        val outside = writeText(tmp.resolve("outside/reflect-config.json"), """[]""")
        val escapeRepo = Files.createDirectories(tmp.resolve("escape-repo"))
        Files.createSymbolicLink(escapeRepo.resolve("reflect-config.json"), outside)
        val escapeErr =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(escapeRepo)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, escapeErr.exitCode)

        val badJsonRepo = tmp.resolve("bad-json-repo")
        writeText(badJsonRepo.resolve("index.json"), "{not-valid-json")
        val jsonErr =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(badJsonRepo)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, jsonErr.exitCode)
    }

    @Test
    fun `fails closed on cross-module traversal ReDoS regex malformed index entry and missing declared dir`(
        @TempDir tmp: Path,
    ) {
        val jar =
            buildAppWithMavenLibs(
                tmp.resolve("repo-hardening.jar"),
                libs = listOf(LibSpec("com.example", "target", "1.0.0")),
                extraClasses = emptyList(),
            )
        val travRepo = tmp.resolve("trav-repo")
        writeText(
            travRepo.resolve("metadata/index.json"),
            """[{"directory": "com.example/target", "module": "com.example:target"}]""",
        )
        writeText(
            travRepo.resolve("metadata/com.example/target/index.json"),
            """[{"metadata-version": "../../other/mod/1.0", "latest": true}]""",
        )
        val travErr =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(travRepo)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, travErr.exitCode)

        val redosRepo = tmp.resolve("redos-repo")
        writeText(
            redosRepo.resolve("metadata/index.json"),
            """[{"directory": "com.example/target", "module": "com.example:target"}]""",
        )
        writeText(
            redosRepo.resolve("metadata/com.example/target/index.json"),
            """[{"metadata-version": "1.0", "default-for": "(a+)+$"}]""",
        )
        val redosErr =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(redosRepo)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, redosErr.exitCode)

        val badEntryRepo = tmp.resolve("bad-entry-repo")
        writeText(badEntryRepo.resolve("index.json"), """[{"directory": "a/b", "module": 123}]""")
        val badEntryErr =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(badEntryRepo)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, badEntryErr.exitCode)

        val missingDirRepo = tmp.resolve("missing-dir-repo")
        writeText(
            missingDirRepo.resolve("metadata/index.json"),
            """[{"directory": "com.example/target", "module": "com.example:target"}]""",
        )
        val missingDirErr =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(missingDirRepo)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missingDirErr.exitCode)
    }

    @Test
    fun `matches Gradle-built nested jar without pom_properties only when group is corroborated`(
        @TempDir tmp: Path,
    ) {
        val jar =
            buildAppWithGradleNestedJar(
                dest = tmp.resolve("gradle-lib-app.jar"),
                nestedJarName = "hibernate-core-7.4.15.Final.jar",
                manifestModuleName = "org.hibernate.orm.core",
                nestedClasses = listOf("org/hibernate/persister/entity/SingleTableEntityPersister"),
                extraAppClasses = listOf("com/unrelated/FakeTarget"),
            )
        val repo = tmp.resolve("hibernate-metadata-repo")
        val metadata = repo.resolve("metadata")
        writeText(
            metadata.resolve("index.json"),
            """
            [
              {"directory": "org.hibernate.orm/hibernate-core", "module": "org.hibernate.orm:hibernate-core"},
              {"directory": "com.unrelated/hibernate-core", "module": "com.unrelated:hibernate-core"}
            ]
            """.trimIndent(),
        )
        writeModuleVersioned(
            metadata.resolve("org.hibernate.orm/hibernate-core"),
            indexJson = """[{"metadata-version": "7.x", "default-for": "7\\..*", "latest": true}]""",
            versionDir = "7.x",
            filename = "reachability-metadata.json",
            content = """{"reflection": [{"type": "org.hibernate.persister.entity.SingleTableEntityPersister", "allPublicConstructors": true}]}""",
        )
        writeModuleVersioned(
            metadata.resolve("com.unrelated/hibernate-core"),
            indexJson = """[{"metadata-version": "7.x", "default-for": "7\\..*", "latest": true}]""",
            versionDir = "7.x",
            filename = "reachability-metadata.json",
            content = """{"reflection": [{"type": "com.unrelated.FakeTarget", "allPublicConstructors": true}]}""",
        )

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(repo)))
        val allowed = res.classesAllow.lines().toSet()
        assertTrue("org/hibernate/persister/entity/SingleTableEntityPersister" in allowed)
        org.junit.jupiter.api.Assertions
            .assertFalse("com/unrelated/FakeTarget" in allowed)
    }

    private fun buildAppWithGradleNestedJar(
        dest: Path,
        nestedJarName: String,
        manifestModuleName: String,
        nestedClasses: List<String>,
        extraAppClasses: List<String> = emptyList(),
    ): Path {
        val cf = ClassFile.of()
        val nestedBytes =
            java.io
                .ByteArrayOutputStream()
                .also { baos ->
                    JarOutputStream(baos).use { nested ->
                        val nestedManifest =
                            listOf("Manifest-Version: 1.0", "Automatic-Module-Name: $manifestModuleName")
                                .joinToString("\r\n", postfix = "\r\n\r\n")
                                .toByteArray(StandardCharsets.UTF_8)
                        put(nested, "META-INF/MANIFEST.MF", nestedManifest)
                        for (cls in nestedClasses) {
                            put(nested, "$cls.class", emptyClass(cf, cls))
                        }
                    }
                }.toByteArray()
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.OrderApp",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            put(jos, "META-INF/MANIFEST.MF", manifest)
            put(jos, "org/springframework/boot/loader/launch/JarLauncher.class", emptyClass(cf, "org/springframework/boot/loader/launch/JarLauncher"))
            put(jos, "BOOT-INF/classes/com/acme/OrderApp.class", emptyClass(cf, "com/acme/OrderApp"))
            put(jos, "BOOT-INF/classes/com/acme/OrderApp__ApplicationContextInitializer.class", emptyClass(cf, "com/acme/OrderApp__ApplicationContextInitializer"))
            for (cls in extraAppClasses) {
                put(jos, "BOOT-INF/classes/$cls.class", emptyClass(cf, cls))
            }
            put(jos, "BOOT-INF/lib/$nestedJarName", nestedBytes)
        }
        return dest
    }

    private data class LibSpec(
        val groupId: String,
        val artifactId: String,
        val version: String,
    )

    private fun writeModuleVersioned(
        moduleDir: Path,
        indexJson: String,
        versionDir: String,
        filename: String,
        content: String,
    ) {
        writeText(moduleDir.resolve("index.json"), indexJson)
        writeText(moduleDir.resolve(versionDir).resolve(filename), content)
    }

    private fun writeText(
        path: Path,
        content: String,
    ): Path {
        Files.createDirectories(path.parent)
        Files.writeString(path, content, StandardCharsets.UTF_8)
        return path
    }

    private fun buildAppWithMavenLibs(
        dest: Path,
        libs: List<LibSpec>,
        extraClasses: List<String>,
    ): Path {
        val cf = ClassFile.of()
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.OrderApp",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)

        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            put(jos, "META-INF/MANIFEST.MF", manifest)
            put(jos, "org/springframework/boot/loader/launch/JarLauncher.class", emptyClass(cf, "org/springframework/boot/loader/launch/JarLauncher"))
            put(jos, "BOOT-INF/classes/com/acme/OrderApp.class", emptyClass(cf, "com/acme/OrderApp"))
            put(jos, "BOOT-INF/classes/com/acme/OrderApp__ApplicationContextInitializer.class", emptyClass(cf, "com/acme/OrderApp__ApplicationContextInitializer"))
            for (extra in extraClasses) {
                put(jos, "BOOT-INF/classes/$extra.class", emptyClass(cf, extra))
            }
            for (lib in libs) {
                val props = "groupId=${lib.groupId}\nartifactId=${lib.artifactId}\nversion=${lib.version}\n"
                put(jos, "BOOT-INF/classes/META-INF/maven/${lib.groupId}/${lib.artifactId}/pom.properties", props.toByteArray(StandardCharsets.UTF_8))
            }
        }
        return dest
    }

    private fun emptyClass(
        cf: ClassFile,
        internalName: String,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(CLASSFILE_MAJOR_25, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            if (internalName.endsWith("OrderApp")) {
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.return_()
                }
            }
        }

    private fun put(
        jos: JarOutputStream,
        path: String,
        bytes: ByteArray,
    ) {
        jos.putNextEntry(JarEntry(path))
        jos.write(bytes)
        jos.closeEntry()
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
