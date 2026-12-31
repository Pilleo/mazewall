package dev.mazewall.portal.codegen

import org.gradle.api.plugins.JavaPlugin
import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

class PortalNativeWorkerPluginSupportTest {
    @Test
    fun `wires codegen, Java compilation, -parameters, and build tasks for nativeWorkers`(
        @TempDir tempDir: Path,
    ) {
        val project = ProjectBuilder.builder().withProjectDir(tempDir.toFile()).build()
        project.pluginManager.apply(JavaPlugin::class.java)
        project.pluginManager.apply(PortalCodegenPlugin::class.java)

        val ext = project.extensions.getByType(PortalCodegenConventionsExtension::class.java) as DefaultPortalCodegenExtension
        ext.nativeWorkers { workers ->
            workers.register("math-service") { spec ->
                spec.contractClass.set("example.MathService")
                spec.implementationClass.set("example.impl.MathServiceImpl")
                spec.binaryName.set("math-worker-bin")
                spec.allowedDependencies.add("libzstd.so.1")
                spec.extraNativeImageArgs.add("-Ob")
                spec.nativeLinkerOptions.add("-Wl,--as-needed")
                spec.cCompiler.set("/usr/bin/gcc")
                spec.nativeImageExecutable.set("/opt/graalvm/bin/native-image")
            }
            workers.register("custom_entry") { spec ->
                spec.contractClass.set("example.EchoService")
                spec.implementationClass.set("example.EchoServiceImpl")
                spec.entrypointClassName.set("custom.pkg.EchoMain")
            }
            workers.register("prebuilt") { spec ->
                spec.entrypointClassName.set("prebuilt.PrebuiltMain")
            }
        }

        val generateTaskProvider = project.tasks.named("generatePortalNativeWorkers", GeneratePortalNativeWorkersTask::class.java)
        wireConfiguredNativeWorkers(project, ext, generateTaskProvider)

        val genTask = generateTaskProvider.get()
        assertEquals(
            mapOf("math-service" to "example.MathService", "custom_entry" to "example.EchoService"),
            genTask.contractClasses.get(),
        )
        assertEquals(
            mapOf("math-service" to "example.impl.MathServiceImpl", "custom_entry" to "example.EchoServiceImpl"),
            genTask.implementationClasses.get(),
        )
        assertEquals(mapOf("custom_entry" to "custom.pkg.EchoMain"), genTask.entrypointClassNames.get())

        val compileJava = project.tasks.named("compileJava", JavaCompile::class.java).get()
        assertTrue("-parameters" in compileJava.options.compilerArgs)

        val compileGenerated = project.tasks.named("compilePortalNativeWorkersJava", JavaCompile::class.java).get()
        assertEquals("UTF-8", compileGenerated.options.encoding)
        assertTrue("-parameters" in compileGenerated.options.compilerArgs)

        val mathBuild = project.tasks.named("buildPortalNativeWorkerMathService", PortalNativeWorkerBuildTask::class.java).get()
        assertEquals("example.impl.MathServiceNativeWorkerMain", mathBuild.mainClassName.get())
        assertEquals(setOf("libzstd.so.1"), mathBuild.allowedDependencies.get())
        assertEquals(listOf("-Ob"), mathBuild.extraNativeImageArgs.get())
        assertEquals(listOf("-Wl,--as-needed"), mathBuild.nativeLinkerOptions.get())
        assertEquals("/usr/bin/gcc", mathBuild.cCompiler.get())
        assertEquals("/opt/graalvm/bin/native-image", mathBuild.nativeImageExecutable.get())
        val mathBinaryFile = mathBuild.outputBinary.get().asFile
        val mathDigestFile = mathBuild.digestFile.get().asFile
        assertEquals("math-worker-bin", mathBinaryFile.name)
        assertEquals("math-worker-bin.sha256", mathDigestFile.name)

        val customBuild = project.tasks.named("buildPortalNativeWorkerCustomEntry", PortalNativeWorkerBuildTask::class.java).get()
        assertEquals("custom.pkg.EchoMain", customBuild.mainClassName.get())
        assertEquals("gcc", customBuild.cCompiler.get())

        val prebuiltBuild = project.tasks.named("buildPortalNativeWorkerPrebuilt", PortalNativeWorkerBuildTask::class.java).get()
        assertEquals("prebuilt.PrebuiltMain", prebuiltBuild.mainClassName.get())
        val prebuiltFile = prebuiltBuild.outputBinary.get().asFile
        assertEquals("prebuilt", prebuiltFile.name)
    }

    @Test
    fun `skips compilePortalNativeWorkersJava when only pre-existing entrypoints or empty specs are configured`(
        @TempDir tempDir: Path,
    ) {
        val emptyProj = ProjectBuilder.builder().withProjectDir(tempDir.resolve("empty").toFile()).build()
        emptyProj.pluginManager.apply(JavaPlugin::class.java)
        emptyProj.pluginManager.apply(PortalCodegenPlugin::class.java)
        val emptyExt = emptyProj.extensions.getByType(PortalCodegenConventionsExtension::class.java) as DefaultPortalCodegenExtension
        wireConfiguredNativeWorkers(
            emptyProj,
            emptyExt,
            emptyProj.tasks.named("generatePortalNativeWorkers", GeneratePortalNativeWorkersTask::class.java),
        )
        assertNull(emptyProj.tasks.findByName("compilePortalNativeWorkersJava"))

        val prebuiltProj = ProjectBuilder.builder().withProjectDir(tempDir.resolve("prebuilt").toFile()).build()
        prebuiltProj.pluginManager.apply(JavaPlugin::class.java)
        prebuiltProj.pluginManager.apply(PortalCodegenPlugin::class.java)
        val prebuiltExt =
            prebuiltProj.extensions.getByType(PortalCodegenConventionsExtension::class.java) as DefaultPortalCodegenExtension
        prebuiltExt.nativeWorkers.register("existing") { spec ->
            spec.entrypointClassName.set("example.ExistingEntrypoint")
        }
        wireConfiguredNativeWorkers(
            prebuiltProj,
            prebuiltExt,
            prebuiltProj.tasks.named("generatePortalNativeWorkers", GeneratePortalNativeWorkersTask::class.java),
        )
        assertNull(prebuiltProj.tasks.findByName("compilePortalNativeWorkersJava"))
        assertNotNull(prebuiltProj.tasks.findByName("buildPortalNativeWorkerExisting"))
    }

    @Test
    fun `fails closed on invalid nativeWorkers specs, missing source sets, and task or binary collisions`(
        @TempDir tempDir: Path,
    ) {
        // Missing implementationClass in codegen mode.
        assertFailsWiring(tempDir.resolve("missing-impl")) { ext ->
            ext.nativeWorkers.register("onlyContract") { it.contractClass.set("example.Foo") }
        }
        // Missing contractClass in codegen mode.
        assertFailsWiring(tempDir.resolve("missing-contract")) { ext ->
            ext.nativeWorkers.register("onlyImpl") { it.implementationClass.set("example.FooImpl") }
        }
        // Neither codegen nor entrypointClassName set.
        assertFailsWiring(tempDir.resolve("empty-spec")) { ext ->
            ext.nativeWorkers.register("blank") { }
        }
        // Unknown sourceSetName.
        assertFailsWiring(tempDir.resolve("bad-sourceset")) { ext ->
            ext.nativeWorkers.register("badSs") { spec ->
                spec.entrypointClassName.set("example.Main")
                spec.sourceSetName.set("nonExistent")
            }
        }
        // Task name collision (foo-bar vs foo_bar -> buildPortalNativeWorkerFooBar).
        val taskCollision =
            assertFailsWiring(tempDir.resolve("task-collision")) { ext ->
                ext.nativeWorkers.register("foo-bar") { it.entrypointClassName.set("example.One") }
                ext.nativeWorkers.register("foo_bar") { it.entrypointClassName.set("example.Two") }
            }
        assertTrue("task name collision" in taskCollision.message.orEmpty(), taskCollision.message)

        // Binary name collision.
        val binaryCollision =
            assertFailsWiring(tempDir.resolve("binary-collision")) { ext ->
                ext.nativeWorkers.register("alpha") { spec ->
                    spec.entrypointClassName.set("example.One")
                    spec.binaryName.set("shared-bin")
                }
                ext.nativeWorkers.register("beta") { spec ->
                    spec.entrypointClassName.set("example.Two")
                    spec.binaryName.set("shared-bin")
                }
            }
        assertTrue("binaryName collision" in binaryCollision.message.orEmpty(), binaryCollision.message)
    }

    @Test
    fun `PortalNativeWorkerNaming resolves defaults, overrides, and rejects unsafe identifiers and filenames`() {
        assertEquals(
            "example.impl" to "OuterInnerNativeWorkerMain",
            PortalNativeWorkerNaming.resolveEntrypointTarget("api.Outer\$Inner", "example.impl.Impl", null),
        )
        assertEquals(
            "example.impl" to "CustomSimple",
            PortalNativeWorkerNaming.resolveEntrypointTarget("api.Svc", "example.impl.Impl", "CustomSimple"),
        )
        assertEquals(
            "other.pkg" to "CustomQualified",
            PortalNativeWorkerNaming.resolveEntrypointTarget("api.Svc", "example.impl.Impl", "other.pkg.CustomQualified"),
        )
        assertEquals(
            "RootSvcNativeWorkerMain",
            PortalNativeWorkerNaming.resolveEntrypointQualifiedName("RootSvc", "RootImpl", "   "),
        )
        assertEquals("a.b.CustomMain", PortalNativeWorkerNaming.resolveEntrypointQualifiedName("api.Svc", "impl.SvcImpl", "a.b.CustomMain"))

        PortalNativeWorkerNaming.validateQualifiedClassName("SimpleTopLevel", "test")
        PortalNativeWorkerNaming.validateQualifiedClassName("com.example.Main", "test")
        for (badClass in listOf("", "  ", "com.example.class", "com.int.Main", "123Bad", "a.\u0000b")) {
            assertThrows(IllegalArgumentException::class.java, {
                PortalNativeWorkerNaming.validateQualifiedClassName(badClass, "test")
            }, "Expected invalid class name '$badClass'")
        }

        assertEquals("my-worker_1.0", PortalNativeWorkerNaming.validateBinaryName("my-worker_1.0", "spec"))
        for (badBin in listOf("", ".", "..", "../escape", "a/b", "bad..name", "-leading-dash")) {
            assertThrows(IllegalArgumentException::class.java, {
                PortalNativeWorkerNaming.validateBinaryName(badBin, "spec")
            }, "Expected invalid binary name '$badBin'")
        }

        assertEquals("FooBar2", PortalNativeWorkerNaming.toPascalCase("foo-bar_2"))
        assertEquals("AlreadyUpper", PortalNativeWorkerNaming.toPascalCase("AlreadyUpper"))
        assertThrows(IllegalArgumentException::class.java) {
            PortalNativeWorkerNaming.toPascalCase("---")
        }
    }

    private fun assertFailsWiring(
        dir: Path,
        configure: (DefaultPortalCodegenExtension) -> Unit,
    ): IllegalArgumentException {
        val project = ProjectBuilder.builder().withProjectDir(dir.toFile()).build()
        project.pluginManager.apply(JavaPlugin::class.java)
        project.pluginManager.apply(PortalCodegenPlugin::class.java)
        val ext = project.extensions.getByType(PortalCodegenConventionsExtension::class.java) as DefaultPortalCodegenExtension
        configure(ext)
        return assertThrows(IllegalArgumentException::class.java) {
            wireConfiguredNativeWorkers(
                project,
                ext,
                project.tasks.named("generatePortalNativeWorkers", GeneratePortalNativeWorkersTask::class.java),
            )
        }
    }
}
