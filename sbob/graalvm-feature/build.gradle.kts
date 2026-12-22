import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
    alias(libs.plugins.kotlinPluginSerialization)
}

base {
    archivesName.set("sbob-${project.name}")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "sbob-${project.name}"
            from(components["java"])
        }
    }
}

val graalHostedApi: SourceSet =
    sourceSets.create("graalHostedApi") {
        java.setSrcDirs(listOf("src/graalHostedApi/java"))
    }

kotlin {
    jvmToolchain(25)
    explicitApi()
    compilerOptions {
        optIn.set(emptyList())
    }
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation()
}

afterEvaluate {
    tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
        val cleanArgs =
            compilerOptions.freeCompilerArgs
                .get()
                .toList()
                .filterNot { it.contains("MazewallInternal") }
        compilerOptions.freeCompilerArgs.set(cleanArgs)
        compilerOptions.optIn.set(emptyList())
    }
}

tasks.withType<Jar>().configureEach {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.sbob.graalvm")
    }
}

sourceSets {
    named("main") {
        compileClasspath += graalHostedApi.output
    }
    named("test") {
        compileClasspath += graalHostedApi.output
        runtimeClasspath += graalHostedApi.output
    }
}

dependencies {
    api(project(":sbob:annotations"))
    api(project(":sbob:schema"))
    api(project(":sbob:core"))
    implementation(libs.kotlinxSerialization)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}

abstract class LiveGraalvmFeatureClasspathProvider : org.gradle.process.CommandLineArgumentProvider {
    @get:org.gradle.api.tasks.InputFiles
    @get:org.gradle.api.tasks.PathSensitive(org.gradle.api.tasks.PathSensitivity.NONE)
    abstract val featureClasspath: org.gradle.api.file.ConfigurableFileCollection

    override fun asArguments(): Iterable<String> = listOf("-Dsbob.graalvm.featureClasspath=${featureClasspath.asPath}")
}

tasks.named<Test>("test") {
    useJUnitPlatform {
        excludeTags("live-graalvm")
    }
    // On GraalVM JDKs, boot module jdk.internal.vm.ci shadows the compile-only
    // ResolvedJavaType mirror in graalHostedApi; export its packages to unnamed tests.
    jvmArgs(
        "--add-exports=jdk.internal.vm.ci/jdk.vm.ci.meta=ALL-UNNAMED",
        "--add-exports=jdk.internal.vm.ci/jdk.vm.ci.meta.annotation=ALL-UNNAMED",
    )
}

val featureJarTask = tasks.named<org.gradle.jvm.tasks.Jar>("jar")
val liveGraalvmTestProvider =
    objects.newInstance(LiveGraalvmFeatureClasspathProvider::class.java).apply {
        featureClasspath.from(featureJarTask.flatMap { it.archiveFile })
        featureClasspath.from(configurations.named("runtimeClasspath"))
    }

val liveGraalvmTestFocused =
    tasks.register<Test>("liveGraalvmTestFocused") {
        description = "Executes live GraalVM 25 native-image integration test (requires host GraalVM)."
        group = org.gradle.language.base.plugins.LifecycleBasePlugin.VERIFICATION_GROUP
        val testSourceSet = sourceSets.named("test")
        testClassesDirs = testSourceSet.get().output.classesDirs
        classpath = testSourceSet.get().runtimeClasspath
        useJUnitPlatform {
            includeTags("live-graalvm")
        }
        jvmArgumentProviders.add(liveGraalvmTestProvider)
        outputs.doNotCacheIf("Live GraalVM test depends on host GraalVM installation") { true }
        mustRunAfter(tasks.named("test"))
    }

tasks.register("liveGraalvmTest") {
    description = "Runs live GraalVM 25 native-image integration test (requires host GraalVM)."
    group = org.gradle.language.base.plugins.LifecycleBasePlugin.VERIFICATION_GROUP
    dependsOn(liveGraalvmTestFocused)
}

pitest {
    jvmArgs.addAll(
        "--add-exports=jdk.internal.vm.ci/jdk.vm.ci.meta=ALL-UNNAMED",
        "--add-exports=jdk.internal.vm.ci/jdk.vm.ci.meta.annotation=ALL-UNNAMED",
    )
    targetClasses.set(
        setOf(
            "io.mazewall.sbob.graalvm.AnalysisUniverseAdapter*",
            "io.mazewall.sbob.graalvm.NativeProfileGenerator*",
            "io.mazewall.sbob.graalvm.PointsToGraphSnapshot*",
            "io.mazewall.sbob.graalvm.SbobArtifactWriter*",
            "io.mazewall.sbob.graalvm.SvmCFunctionSinkCatalog*",
            "io.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup*",
            "io.mazewall.sbob.graalvm.internal.GraalNativeCatalog*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.graalvm.PathBFeatureAndBenchmarkTest",
            "io.mazewall.sbob.graalvm.SharedSinkTableAndWaiverTest",
            "io.mazewall.sbob.graalvm.GraalVmFeatureBranchAndMutationTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(90)
    mutationThreshold.set(59)
    testStrengthThreshold.set(66)
}
