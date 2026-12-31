import dev.mazewall.build.FocusedTestTasks
import dev.mazewall.build.PortalNativeWorkerBinaryArgProvider
import dev.mazewall.build.PortalWorkerClasspathArgProvider
import dev.mazewall.build.configureJpmsModule
import dev.mazewall.build.registerKernelSourceSet
import org.gradle.api.attributes.LibraryElements
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
}

description = "Restricted process-side worker entrypoint, Landlock/Seccomp containment, and Path A native worker SPI for Mazewall Portals"

base {
    archivesName.set("portals-${project.name}")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "portals-${project.name}"
            from(components["java"])
        }
    }
}

configureJpmsModule("dev.mazewall.portal.worker")

kotlin {
    explicitApi()
    jvmToolchain(25)
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("dev.mazewall.platform.lifecycle.MazewallInternal")
            }
        }
    }
}

registerKernelSourceSet("integrationTest")

val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
val profileDiagnostics = sourceSets.create("profileDiagnostics")
kotlinCompilations.named(profileDiagnostics.name) {
    associateWith(kotlinCompilations.getByName("main"))
}

val portalWorkerRuntimeJars: FileCollection =
    files(
        configurations.named("runtimeClasspath").map { cfg ->
            cfg.incoming
                .artifactView {
                    attributes.attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
                }.files
        },
    )

val portalWorkerJarFiles: FileCollection = portalWorkerRuntimeJars + files(tasks.named<Jar>("jar").flatMap { it.archiveFile })

val portalWorkerCpArgProvider =
    objects.newInstance(PortalWorkerClasspathArgProvider::class.java).apply {
        workerCp.from(portalWorkerJarFiles)
    }

dependencies {
    api(project(":portals:runtime"))
    implementation(project(":platform"))
    implementation(project(":enforcer"))
    add(profileDiagnostics.implementationConfigurationName, project(":profiler"))
    "integrationTestImplementation"(project(":portals:processor"))
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(kotlin("test"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.jupiter.engine)
}

tasks.test {
    useJUnitPlatform()
}

val nativeWorkerBinary: Provider<RegularFile> = layout.buildDirectory.file("native/portal-native-worker")
val nativeWorkerTestBinary: Provider<RegularFile> = layout.buildDirectory.file("native/portal-native-worker-test")

fun findGraalNativeImageExecutable(): String? {
    val userHome = System.getProperty("user.home")
    val candidates =
        listOfNotNull(
            System.getenv("GRAALVM_HOME")?.let { "$it/bin/native-image" },
            System.getenv("JAVA_HOME")?.let { "$it/bin/native-image" },
            userHome?.let { "$it/.sdkman/candidates/java/current/bin/native-image" },
        )
    return candidates.firstOrNull { File(it).canExecute() }
        ?: System
            .getenv("PATH")
            ?.split(File.pathSeparator)
            ?.map { "$it/native-image" }
            ?.firstOrNull { File(it).canExecute() }
}

val pthreadEntrySource = layout.projectDirectory.file("src/nativeImage/c/portal_native_pthread_entry.c")
val pthreadEntryObject = layout.buildDirectory.file("native/portal_native_pthread_entry.o")

tasks.named<Copy>("processResources") {
    from(pthreadEntrySource) {
        into("META-INF/mazewall/native")
    }
}

val compileNativePthreadEntry =
    tasks.register<Exec>("compileNativePthreadEntry") {
        group = "build"
        description = "Compiles the pthread __wrap_main trampoline for GraalVM native worker under ProcAccess.NONE."
        notCompatibleWithConfigurationCache("Compiles host C trampoline for opt-in GraalVM native-image.")
        inputs.file(pthreadEntrySource)
        outputs.file(pthreadEntryObject)
        val srcPath = pthreadEntrySource.asFile.absolutePath
        val objFile = pthreadEntryObject.get().asFile
        doFirst {
            objFile.parentFile.mkdirs()
        }
        commandLine("gcc", "-c", "-O2", "-fPIC", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong", srcPath, "-o", objFile.absolutePath)
    }

val nativeImageJavaSources = fileTree("src/nativeImage/java") { include("**/*.java") }
val nativeImageClassesDir = layout.buildDirectory.dir("native/classes")
val nativeImageResourcesDir = layout.projectDirectory.dir("src/nativeImage/resources")
val nativeImageTestJavaSources = fileTree("src/nativeImageTest/java") { include("**/*.java") }
val nativeImageTestClassesDir = layout.buildDirectory.dir("native/test-classes")
val nativeImageTestResourcesDir = layout.projectDirectory.dir("src/nativeImageTest/resources")

val compileNativeImageJava =
    tasks.register<Exec>("compileNativeImageJava") {
        group = "build"
        description = "Compiles opt-in GraalVM Native Image Isolate executor sources with GraalVM javac."
        notCompatibleWithConfigurationCache("Compiles opt-in GraalVM native-image Java sources with host GraalVM javac.")
        dependsOn(tasks.named("jar"))
        inputs.files(portalWorkerJarFiles, nativeImageJavaSources)
        outputs.dir(nativeImageClassesDir)
        doFirst {
            val nativeImageBin =
                findGraalNativeImageExecutable()
                    ?: throw GradleException("GraalVM native-image executable not found in GRAALVM_HOME, JAVA_HOME, SDKMAN, or PATH")
            val graalJavac = File(nativeImageBin).parentFile.resolve("javac")
            if (!graalJavac.canExecute()) {
                throw GradleException("GraalVM javac executable not found next to native-image at ${graalJavac.absolutePath}")
            }
            val outDir = nativeImageClassesDir.get().asFile
            outDir.deleteRecursively()
            outDir.mkdirs()
            val cp = portalWorkerJarFiles.files.joinToString(File.pathSeparator) { it.absolutePath }
            val sources = nativeImageJavaSources.files.map { it.absolutePath }.sorted()
            commandLine(
                listOf(graalJavac.absolutePath, "--add-modules", "org.graalvm.nativeimage", "-cp", cp, "-d", outDir.absolutePath) + sources,
            )
        }
    }

tasks.register<Exec>("nativeWorkerImage") {
    group = "build"
    description = "Builds the opt-in GraalVM 25 Native Image portal worker binary with strict W^X Seccomp."
    notCompatibleWithConfigurationCache("Opt-in GraalVM native-image build resolves host GraalVM binary dynamically.")
    dependsOn(tasks.named("jar"), compileNativePthreadEntry, compileNativeImageJava)
    inputs.files(portalWorkerJarFiles, pthreadEntryObject, nativeImageClassesDir, fileTree(nativeImageResourcesDir))
    val outputFile = nativeWorkerBinary.get().asFile
    outputs.file(outputFile)
    doFirst {
        val nativeImageBin =
            findGraalNativeImageExecutable()
                ?: throw GradleException("GraalVM native-image executable not found in GRAALVM_HOME, JAVA_HOME, SDKMAN, or PATH")
        val objFile = pthreadEntryObject.get().asFile
        outputFile.parentFile.mkdirs()
        val cpEntries =
            portalWorkerJarFiles.files.map { it.absolutePath } +
                listOf(nativeImageClassesDir.get().asFile.absolutePath, nativeImageResourcesDir.asFile.absolutePath)
        val cp = cpEntries.joinToString(File.pathSeparator)
        commandLine(
            nativeImageBin,
            "--enable-native-access=ALL-UNNAMED",
            "--initialize-at-build-time=dev.mazewall.portal.worker.nativeimage.GraalNativeIsolateExecutor",
            "-H:+UnlockExperimentalVMOptions",
            "-H:-UseContainerSupport",
            "-H:NativeLinkerOption=${objFile.absolutePath}",
            "-H:NativeLinkerOption=-Wl,--wrap=main",
            "-H:NativeLinkerOption=-Wl,-z,noexecstack",
            "-H:NativeLinkerOption=-lpthread",
            "-cp",
            cp,
            "-o",
            outputFile.absolutePath,
            "dev.mazewall.portal.worker.PortalNativeWorkerMain",
        )
    }
}

val compileNativeImageTestJava =
    tasks.register<Exec>("compileNativeImageTestJava") {
        group = "build"
        description = "Compiles test-only GraalVM Native Image probe sources with GraalVM javac."
        notCompatibleWithConfigurationCache("Compiles opt-in GraalVM native-image test probe sources with host GraalVM javac.")
        dependsOn(tasks.named("jar"), compileNativeImageJava)
        inputs.files(portalWorkerJarFiles, nativeImageClassesDir, nativeImageTestJavaSources)
        outputs.dir(nativeImageTestClassesDir)
        doFirst {
            val nativeImageBin =
                findGraalNativeImageExecutable()
                    ?: throw GradleException("GraalVM native-image executable not found in GRAALVM_HOME, JAVA_HOME, SDKMAN, or PATH")
            val graalJavac = File(nativeImageBin).parentFile.resolve("javac")
            if (!graalJavac.canExecute()) {
                throw GradleException("GraalVM javac executable not found next to native-image at ${graalJavac.absolutePath}")
            }
            val outDir = nativeImageTestClassesDir.get().asFile
            outDir.deleteRecursively()
            outDir.mkdirs()
            val cp =
                (portalWorkerJarFiles.files.map { it.absolutePath } + listOf(nativeImageClassesDir.get().asFile.absolutePath))
                    .joinToString(File.pathSeparator)
            val sources = nativeImageTestJavaSources.files.map { it.absolutePath }.sorted()
            commandLine(
                listOf(graalJavac.absolutePath, "--add-modules", "org.graalvm.nativeimage", "-cp", cp, "-d", outDir.absolutePath) + sources,
            )
        }
    }

tasks.register<Exec>("nativeWorkerTestImage") {
    group = "build"
    description = "Builds the test-only GraalVM 25 Native Image portal worker binary with negative probe IDs."
    notCompatibleWithConfigurationCache("Opt-in GraalVM native-image test build resolves host GraalVM binary dynamically.")
    dependsOn(tasks.named("jar"), compileNativePthreadEntry, compileNativeImageJava, compileNativeImageTestJava)
    inputs.files(portalWorkerJarFiles, pthreadEntryObject, nativeImageClassesDir, nativeImageTestClassesDir, fileTree(nativeImageTestResourcesDir))
    val outputFile = nativeWorkerTestBinary.get().asFile
    outputs.file(outputFile)
    doFirst {
        val nativeImageBin =
            findGraalNativeImageExecutable()
                ?: throw GradleException("GraalVM native-image executable not found in GRAALVM_HOME, JAVA_HOME, SDKMAN, or PATH")
        val objFile = pthreadEntryObject.get().asFile
        outputFile.parentFile.mkdirs()
        val cpEntries =
            portalWorkerJarFiles.files.map { it.absolutePath } +
                listOf(
                    nativeImageClassesDir.get().asFile.absolutePath,
                    nativeImageTestClassesDir.get().asFile.absolutePath,
                    nativeImageTestResourcesDir.asFile.absolutePath,
                )
        val cp = cpEntries.joinToString(File.pathSeparator)
        commandLine(
            nativeImageBin,
            "--enable-native-access=ALL-UNNAMED",
            "--initialize-at-build-time=dev.mazewall.portal.worker.nativeimage.GraalNativeIsolateExecutor,dev.mazewall.portal.worker.nativeimage.TestProbeGraalNativeIsolateExecutor",
            "-H:+UnlockExperimentalVMOptions",
            "-H:-UseContainerSupport",
            "-H:NativeLinkerOption=${objFile.absolutePath}",
            "-H:NativeLinkerOption=-Wl,--wrap=main",
            "-H:NativeLinkerOption=-Wl,-z,noexecstack",
            "-H:NativeLinkerOption=-lpthread",
            "-cp",
            cp,
            "-o",
            outputFile.absolutePath,
            "dev.mazewall.portal.worker.nativeimage.PortalNativeWorkerTestMain",
        )
    }
}

val portalNativeWorkerBinaryArgProvider =
    objects.newInstance(PortalNativeWorkerBinaryArgProvider::class.java).apply {
        workerBinary.set(nativeWorkerBinary)
        workerTestBinary.set(nativeWorkerTestBinary)
        existingBinaries.from(
            fileTree(layout.buildDirectory.dir("native")) {
                include("portal-native-worker", "portal-native-worker-test")
            },
        )
    }

fun Test.configureWorkerIntegrationSuite() {
    group = "verification"
    description = "Runs Linux Landlock and Seccomp worker isolation kernel tests."
    testClassesDirs = sourceSets["integrationTest"].output.classesDirs
    classpath = sourceSets["integrationTest"].runtimeClasspath
    useJUnitPlatform()
    forkEvery = 0
    maxParallelForks = 1
    jvmArgumentProviders.add(portalWorkerCpArgProvider)
    jvmArgumentProviders.add(portalNativeWorkerBinaryArgProvider)
}

tasks.register<Test>("integrationTest") {
    configureWorkerIntegrationSuite()
}

if (FocusedTestTasks.requested(gradle.startParameter)) {
    tasks.register<Test>("integrationTestFocused") {
        configureWorkerIntegrationSuite()
    }
}

val profileDiagnosticsJar =
    tasks.register<Jar>("profileDiagnosticsJar") {
        archiveClassifier.set("profile-diagnostics")
        from(profileDiagnostics.output)
    }

tasks.register<JavaExec>("runPortalProfileDiagnostics") {
    group = "application"
    description = "Run a standalone Portal worker with a complete measured profile document"
    javaLauncher = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(25) }
    // Load late worker classes from opened archives after the worker installs containment.
    classpath = files(tasks.named<Jar>("jar"), profileDiagnosticsJar) +
        configurations.getByName(profileDiagnostics.runtimeClasspathConfigurationName)
    mainClass.set("dev.mazewall.portal.worker.PortalProfileDiagnosticsMain")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

pitest {
    targetClasses.set(
        setOf(
            "dev.mazewall.portal.worker.PortalWorkerMachine*",
            "dev.mazewall.portal.worker.PortalDispatcherRegistry*",
            "dev.mazewall.portal.worker.PortalDispatcherTable*",
        ),
    )
    targetTests.set(
        setOf(
            "dev.mazewall.portal.worker.*",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(91)
    mutationThreshold.set(86)
    testStrengthThreshold.set(92)
}
