import dev.mazewall.build.BuildPolicy
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.api.tasks.bundling.Compression
import org.gradle.api.tasks.bundling.Jar
import org.gradle.api.tasks.bundling.Tar
import org.gradle.api.tasks.bundling.Zip
import org.gradle.language.jvm.tasks.ProcessResources
import org.gradle.process.ExecOperations
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.util.Locale
import java.util.TreeMap
import java.util.TreeSet
import java.util.jar.JarFile
import javax.inject.Inject

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    application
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

kotlin {
    jvmToolchain(25)
    explicitApi()
    compilerOptions {
        optIn.set(emptyList())
    }
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                byNames.add("dev.mazewall.sbob.cli.internal.**")
            }
        }
    }
}

application {
    mainClass.set("dev.mazewall.sbob.cli.SbobCli")
}

abstract class GenerateSbobCliVersionPropertiesTask : DefaultTask() {
    @get:Input
    abstract val cliVersion: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val target = outputDir.get().file("dev/mazewall/sbob/cli/sbob-cli-version.properties").asFile
        target.parentFile.mkdirs()
        target.writeText("version=${cliVersion.get()}\n", StandardCharsets.UTF_8)
    }
}

@CacheableTask
abstract class MergeServiceDescriptorsTask : DefaultTask() {
    @get:Classpath
    abstract val inputArtifacts: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun merge() {
        val outRoot = outputDir.get().asFile
        if (outRoot.exists()) {
            outRoot.deleteRecursively()
        }
        outRoot.mkdirs()
        val merged = TreeMap<String, TreeSet<String>>()
        val sortedInputs = inputArtifacts.files.sortedBy { it.name }
        for (artifact in sortedInputs) {
            if (artifact.isDirectory) {
                collectFromDirectory(artifact, merged)
            } else if (artifact.isFile && artifact.name.endsWith(".jar", ignoreCase = true)) {
                collectFromJar(artifact, merged)
            }
        }
        for ((serviceName, providers) in merged) {
            if (providers.isNotEmpty()) {
                val dest = outRoot.resolve("META-INF/services/$serviceName")
                dest.parentFile.mkdirs()
                dest.writeText(providers.joinToString("\n", postfix = "\n"), StandardCharsets.UTF_8)
            }
        }
    }

    private fun collectFromDirectory(
        rootDir: java.io.File,
        merged: TreeMap<String, TreeSet<String>>,
    ) {
        val servicesDir = rootDir.resolve("META-INF/services")
        if (!servicesDir.isDirectory) return
        val files =
            servicesDir
                .listFiles()
                ?.filter { it.isFile }
                ?.sortedBy { it.name }
                .orEmpty()
        for (file in files) {
            addProviders(file.name, file.readText(StandardCharsets.UTF_8), merged)
        }
    }

    private fun collectFromJar(
        jarFile: java.io.File,
        merged: TreeMap<String, TreeSet<String>>,
    ) {
        JarFile(jarFile).use { jf ->
            val entries = jf.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                if (entry.isDirectory || !name.startsWith("META-INF/services/")) continue
                val serviceName = name.removePrefix("META-INF/services/")
                if (serviceName.isEmpty() || '/' in serviceName) continue
                val text = jf.getInputStream(entry).bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                addProviders(serviceName, text, merged)
            }
        }
    }

    private fun addProviders(
        serviceName: String,
        content: String,
        merged: TreeMap<String, TreeSet<String>>,
    ) {
        val bucket = merged.getOrPut(serviceName) { TreeSet() }
        for (rawLine in content.lineSequence()) {
            val cleaned = rawLine.substringBefore('#').trim()
            if (cleaned.isNotEmpty()) {
                bucket.add(cleaned)
            }
        }
    }
}

@CacheableTask
abstract class BuildCliJlinkImageTask
    @Inject
    constructor(
        private val execOperations: ExecOperations,
    ) : DefaultTask() {
        @get:Input
        abstract val targetPlatform: Property<String>

        @get:Input
        abstract val jdkVersion: Property<String>

        @get:Input
        abstract val jlinkModules: Property<String>

        @get:Internal
        abstract val jlinkExecutable: RegularFileProperty

        @get:InputFile
        @get:PathSensitive(PathSensitivity.NONE)
        abstract val bundleJar: RegularFileProperty

        @get:OutputDirectory
        abstract val outputDir: DirectoryProperty

        @TaskAction
        fun buildImage() {
            val outDir = outputDir.get().asFile
            if (outDir.exists()) {
                outDir.deleteRecursively()
            }
            outDir.parentFile?.mkdirs()
            execOperations.exec {
                commandLine(
                    jlinkExecutable.get().asFile.absolutePath,
                    "--add-modules",
                    jlinkModules.get(),
                    "--compress",
                    "zip-6",
                    "--strip-debug",
                    "--no-man-pages",
                    "--no-header-files",
                    "--output",
                    outDir.absolutePath,
                )
            }
            val libDir = outDir.resolve("lib")
            libDir.mkdirs()
            bundleJar.get().asFile.copyTo(libDir.resolve("sbob-cli-all.jar"), overwrite = true)

            val binDir = outDir.resolve("bin")
            binDir.mkdirs()
            val unixLauncher = binDir.resolve("sbob")
            unixLauncher.writeText(
                """
                #!/usr/bin/env bash
                set -euo pipefail
                SOURCE="${'$'}{BASH_SOURCE[0]}"
                while [[ -L "${'$'}SOURCE" ]]; do
                    DIR="${'$'}(cd -P "${'$'}(dirname -- "${'$'}SOURCE")" >/dev/null 2>&1 && pwd)"
                    SOURCE="${'$'}(readlink -- "${'$'}SOURCE")"
                    [[ "${'$'}SOURCE" != /* ]] && SOURCE="${'$'}DIR/${'$'}SOURCE"
                done
                APP_HOME="${'$'}(cd -P "${'$'}(dirname -- "${'$'}SOURCE")/.." >/dev/null 2>&1 && pwd)"
                exec "${'$'}APP_HOME/bin/java" --enable-native-access=ALL-UNNAMED -Dfile.encoding=UTF-8 -Dsun.jnu.encoding=UTF-8 -jar "${'$'}APP_HOME/lib/sbob-cli-all.jar" "${'$'}@"
                """.trimIndent() + "\n",
                StandardCharsets.UTF_8,
            )
            unixLauncher.setExecutable(true, false)
            Files
                .getFileAttributeView(unixLauncher.toPath(), PosixFileAttributeView::class.java)
                ?.setPermissions(PosixFilePermissions.fromString("rwxr-xr-x"))

            val winLauncher = binDir.resolve("sbob.bat")
            winLauncher.writeText(
                listOf(
                    "@echo off",
                    "setlocal",
                    "set \"APP_HOME=%~dp0..\"",
                    "\"%APP_HOME%\\bin\\java.exe\" --enable-native-access=ALL-UNNAMED -Dfile.encoding=UTF-8 -Dsun.jnu.encoding=UTF-8 -jar \"%APP_HOME%\\lib\\sbob-cli-all.jar\" %*",
                    "exit /b %ERRORLEVEL%",
                ).joinToString("\r\n", postfix = "\r\n"),
                StandardCharsets.UTF_8,
            )
        }
    }

val cliVersionProvider = providers.provider { project.version.toString() }
val cliVersionValue = cliVersionProvider.get()

val generateSbobCliVersionProperties =
    tasks.register<GenerateSbobCliVersionPropertiesTask>("generateSbobCliVersionProperties") {
        group = "build"
        description = "Generates cache-safe version properties resource for SBoB CLI."
        outputs.cacheIf { true }
        cliVersion.set(cliVersionProvider)
        outputDir.set(layout.buildDirectory.dir("generated/sbob-cli-version"))
    }

tasks.named<ProcessResources>("processResources") {
    dependsOn(generateSbobCliVersionProperties)
    from(generateSbobCliVersionProperties.flatMap { it.outputDir })
}

tasks.withType<Jar>().configureEach {
    manifest {
        attributes(
            "Automatic-Module-Name" to "dev.mazewall.sbob.cli",
            "Implementation-Title" to "sbob-cli",
            "Implementation-Version" to cliVersionValue,
        )
    }
}

val mergeCliBundleServices =
    tasks.register<MergeServiceDescriptorsTask>("mergeCliBundleServices") {
        group = "build"
        description = "Deterministically merges META-INF/services descriptors for cliBundleJar."
        inputArtifacts.from(configurations.runtimeClasspath)
        inputArtifacts.from(tasks.named<ProcessResources>("processResources").map { it.destinationDir })
        outputDir.set(layout.buildDirectory.dir("generated/cli-bundle-services"))
    }

val cliBundleJar =
    tasks.register<Jar>("cliBundleJar") {
        group = "build"
        description = "Builds reproducible self-contained executable SBoB CLI JAR with merged ServiceLoader descriptors."
        archiveClassifier.set("all")
        duplicatesStrategy = DuplicatesStrategy.EXCLUDE
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
        dependsOn(mergeCliBundleServices)
        dependsOn(tasks.named("classes"))
        dependsOn(configurations.runtimeClasspath)
        from(mergeCliBundleServices.flatMap { it.outputDir })
        from(sourceSets.main.get().output) {
            exclude("META-INF/services/**")
        }
        from(
            configurations.runtimeClasspath.map { cp ->
                cp.files
                    .sortedWith(compareBy<java.io.File>({ it.name }, { it.absolutePath }))
                    .map { file -> if (file.isDirectory) file else zipTree(file) }
            },
        ) {
            exclude(
                "META-INF/*.SF",
                "META-INF/*.DSA",
                "META-INF/*.RSA",
                "META-INF/*.EC",
                "META-INF/MANIFEST.MF",
                "META-INF/services/**",
                "module-info.class",
                "**/module-info.class",
            )
        }
        manifest {
            attributes(
                "Main-Class" to "dev.mazewall.sbob.cli.SbobCli",
                "Automatic-Module-Name" to "dev.mazewall.sbob.cli",
                "Implementation-Title" to "sbob-cli",
                "Implementation-Version" to cliVersionValue,
            )
        }
    }

publishing {
    publications.named<MavenPublication>("mavenJava") {
        artifact(cliBundleJar)
    }
}

val cliBundleElements =
    configurations.create("cliBundleElements") {
        isCanBeConsumed = true
        isCanBeResolved = false
        outgoing.artifact(cliBundleJar)
    }

val cliJlinkModules =
    "java.base,java.compiler,java.instrument,java.logging,java.management,java.management.rmi,java.naming," +
        "java.net.http,java.prefs,java.rmi,java.scripting,java.security.jgss,java.security.sasl,java.sql," +
        "java.sql.rowset,java.transaction.xa,java.xml,java.xml.crypto,jdk.attach,jdk.crypto.ec," +
        "jdk.httpserver,jdk.jfr,jdk.management,jdk.net,jdk.unsupported,jdk.zipfs"

val defaultPlatformProvider =
    providers.systemProperty("os.name").zip(providers.systemProperty("os.arch")) { osRaw, archRaw ->
        val os = osRaw.lowercase(Locale.ROOT)
        val arch = archRaw.lowercase(Locale.ROOT)
        val normOs =
            when {
                os.contains("win") -> "windows"
                os.contains("mac") || os.contains("darwin") -> "darwin"
                else -> "linux"
            }
        val normArch =
            when (arch) {
                "amd64", "x86_64" -> "x64"
                "aarch64", "arm64" -> "aarch64"
                else -> arch.replace(Regex("[^a-z0-9_]"), "")
            }
        "$normOs-$normArch"
    }
val distPlatformValue = providers.gradleProperty("sbob.dist.platform").orElse(defaultPlatformProvider).get()
val isWindowsHost =
    providers
        .systemProperty("os.name")
        .map { it.lowercase(Locale.ROOT).contains("win") }
        .orElse(false)
val jdk25Launcher =
    javaToolchains.launcherFor {
        languageVersion.set(JavaLanguageVersion.of(BuildPolicy.TOOLCHAIN_VERSION))
    }

val cliJlinkImage =
    tasks.register<BuildCliJlinkImageTask>("cliJlinkImage") {
        group = "distribution"
        description = "Builds self-contained 26-module JDK 25 jlink runtime image for SBoB CLI."
        dependsOn(cliBundleJar)
        targetPlatform.set(distPlatformValue)
        jdkVersion.set(jdk25Launcher.map { it.metadata.jvmVersion })
        jlinkModules.set(cliJlinkModules)
        jlinkExecutable.set(
            jdk25Launcher.zip(isWindowsHost) { launcher, win ->
                launcher.metadata.installationPath.file(if (win) "bin/jlink.exe" else "bin/jlink")
            },
        )
        bundleJar.set(cliBundleJar.flatMap { it.archiveFile })
        outputDir.set(layout.buildDirectory.dir("jlink/sbob"))
    }

val cliArchiveBaseName = "sbob-cli-$cliVersionValue-$distPlatformValue"
val cliJlinkTar =
    tasks.register<Tar>("cliJlinkTar") {
        group = "distribution"
        description = "Packages the SBoB CLI jlink image into a reproducible .tar.gz archive."
        archiveFileName.set("$cliArchiveBaseName.tar.gz")
        destinationDirectory.set(layout.buildDirectory.dir("distributions"))
        compression = Compression.GZIP
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
        dependsOn(cliJlinkImage)
        from(cliJlinkImage.flatMap { it.outputDir }) {
            into(cliArchiveBaseName)
            exclude("bin/*", "lib/jspawnhelper")
        }
        from(cliJlinkImage.flatMap { it.outputDir }) {
            into(cliArchiveBaseName)
            include("bin/*.bat")
            filePermissions {
                unix("0644")
            }
        }
        from(cliJlinkImage.flatMap { it.outputDir }) {
            into(cliArchiveBaseName)
            include("bin/*", "lib/jspawnhelper")
            exclude("bin/*.bat")
            filePermissions {
                unix("0755")
            }
        }
    }

val cliJlinkZip =
    tasks.register<Zip>("cliJlinkZip") {
        group = "distribution"
        description = "Packages the SBoB CLI jlink image into a reproducible .zip archive."
        archiveFileName.set("$cliArchiveBaseName.zip")
        destinationDirectory.set(layout.buildDirectory.dir("distributions"))
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
        dependsOn(cliJlinkImage)
        from(cliJlinkImage.flatMap { it.outputDir }) {
            into(cliArchiveBaseName)
            exclude("bin/*", "lib/jspawnhelper")
        }
        from(cliJlinkImage.flatMap { it.outputDir }) {
            into(cliArchiveBaseName)
            include("bin/*.bat")
            filePermissions {
                unix("0644")
            }
        }
        from(cliJlinkImage.flatMap { it.outputDir }) {
            into(cliArchiveBaseName)
            include("bin/*", "lib/jspawnhelper")
            exclude("bin/*.bat")
            filePermissions {
                unix("0755")
            }
        }
    }

tasks.register("cliJlinkArchive") {
    group = "distribution"
    description = "Builds the platform-appropriate reproducible SBoB CLI jlink archive."
    dependsOn(if (distPlatformValue.startsWith("windows-")) cliJlinkZip else cliJlinkTar)
}

dependencies {
    api(project(":sbob:annotations"))
    api(project(":sbob:schema"))
    api(project(":sbob:core"))
    implementation(project(":sbob:adapters"))
    implementation(project(":sbob:graalvm-feature"))
    implementation(libs.zstd.jni)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}
