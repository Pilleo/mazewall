import dev.mazewall.build.BuildPolicy
import dev.mazewall.build.configureJvmRelease
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import org.gradle.api.tasks.bundling.Jar
import org.gradle.api.tasks.testing.Test
import org.gradle.jvm.toolchain.JavaLanguageVersion
import org.gradle.language.jvm.tasks.ProcessResources
import org.gradle.process.CommandLineArgumentProvider
import java.io.File
import java.nio.charset.StandardCharsets

plugins {
    id("mazewall.java-quality-conventions")
    id("mazewall.publishing-conventions")
}

configureJvmRelease(BuildPolicy.COMPAT_JAVA_RELEASE)

description = "Thin JDK 17 Maven plugin delegating Dependency X-Ray scans and lockfile diffs to sbob-cli"
group = "dev.mazewall.sbob"

base {
    archivesName.set("sbob-maven-plugin")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            groupId = "dev.mazewall.sbob"
            artifactId = "sbob-maven-plugin"
            from(components["java"])
            pom {
                packaging = "maven-plugin"
            }
        }
    }
}

tasks.withType<Jar>().configureEach {
    manifest {
        attributes("Automatic-Module-Name" to "dev.mazewall.sbob.maven")
    }
}

@CacheableTask
abstract class GenerateMavenPluginDescriptorTask : DefaultTask() {
    @get:Input
    abstract val pluginVersion: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val ver = pluginVersion.get()
        val root = outputDir.get().asFile
        if (root.exists()) {
            root.deleteRecursively()
        }
        val pluginXml = root.resolve("META-INF/maven/plugin.xml")
        pluginXml.parentFile.mkdirs()
        pluginXml.writeText(renderPluginXml(ver), StandardCharsets.UTF_8)

        val pomProps = root.resolve("META-INF/maven/dev.mazewall.sbob/sbob-maven-plugin/pom.properties")
        pomProps.parentFile.mkdirs()
        pomProps.writeText(
            "groupId=dev.mazewall.sbob\nartifactId=sbob-maven-plugin\nversion=$ver\n",
            StandardCharsets.UTF_8,
        )
    }

    private data class MojoParamSpec(
        val name: String,
        val type: String,
        val required: Boolean,
        val editable: Boolean,
        val description: String,
        val expression: String? = null,
        val defaultValue: String? = null,
    )

    private data class MojoRequirementSpec(
        val role: String,
        val fieldName: String,
    )

    private data class MojoDescriptorSpec(
        val goal: String,
        val implementation: String,
        val description: String,
        val phase: String,
        val requiresDependencyResolution: String? = null,
        val aggregator: Boolean = false,
        val inheritedByDefault: Boolean = true,
        val parameters: List<MojoParamSpec>,
        val requirements: List<MojoRequirementSpec>,
    )

    private companion object {
        fun escapeXml(raw: String): String =
            buildString(raw.length) {
                for (ch in raw) {
                    when (ch) {
                        '&' -> append("&amp;")
                        '<' -> append("&lt;")
                        '>' -> append("&gt;")
                        '"' -> append("&quot;")
                        '\'' -> append("&apos;")
                        else -> append(ch)
                    }
                }
            }

        fun sharedRequirements(): List<MojoRequirementSpec> =
            listOf(
                MojoRequirementSpec("org.eclipse.aether.RepositorySystem", "repositorySystem"),
                MojoRequirementSpec("org.apache.maven.toolchain.ToolchainManager", "toolchainManager"),
            )

        fun sharedParameters(): List<MojoParamSpec> =
            listOf(
                MojoParamSpec(
                    name = "project",
                    type = "org.apache.maven.project.MavenProject",
                    required = true,
                    editable = false,
                    description = "Current Maven project.",
                    defaultValue = "\${project}",
                ),
                MojoParamSpec(
                    name = "session",
                    type = "org.apache.maven.execution.MavenSession",
                    required = true,
                    editable = false,
                    description = "Current Maven session.",
                    defaultValue = "\${session}",
                ),
                MojoParamSpec(
                    name = "cliExecutable",
                    type = "java.lang.String",
                    required = false,
                    editable = true,
                    description = "Explicit path to a preinstalled sbob launcher executable (Tier 1).",
                    expression = "\${sbob.cliExecutable}",
                ),
                MojoParamSpec(
                    name = "cliJar",
                    type = "java.io.File",
                    required = false,
                    editable = true,
                    description = "Explicit path to a local sbob-cli-all.jar executable archive (Tier 1).",
                    expression = "\${sbob.cliJar}",
                ),
                MojoParamSpec(
                    name = "cliJarSha256",
                    type = "java.lang.String",
                    required = false,
                    editable = true,
                    description = "Optional expected 64-character lowercase SHA-256 hex digest for cliJar.",
                    expression = "\${sbob.cliJarSha256}",
                ),
                MojoParamSpec(
                    name = "javaHome",
                    type = "java.lang.String",
                    required = false,
                    editable = true,
                    description = "Optional JDK 25+ home directory used to launch sbob-cli-all.jar.",
                    expression = "\${sbob.javaHome}",
                ),
                MojoParamSpec(
                    name = "releaseBaseUrl",
                    type = "java.lang.String",
                    required = false,
                    editable = true,
                    description = "Base HTTPS download URL for Tier 3 self-contained sbob-cli release archives.",
                    expression = "\${sbob.releaseBaseUrl}",
                    defaultValue = "https://github.com/Pilleo/mazewall/releases/download",
                ),
                MojoParamSpec(
                    name = "cliArchiveSha256",
                    type = "java.lang.String",
                    required = false,
                    editable = true,
                    description = "Required 64-character lowercase SHA-256 hex digest when auto-downloading a Tier 3 archive.",
                    expression = "\${sbob.cliArchiveSha256}",
                ),
                MojoParamSpec(
                    name = "skip",
                    type = "boolean",
                    required = false,
                    editable = true,
                    description = "Skip execution of this SBoB X-Ray goal.",
                    expression = "\${sbob.skip}",
                    defaultValue = "false",
                ),
                MojoParamSpec(
                    name = "allowPartial",
                    type = "boolean",
                    required = false,
                    editable = true,
                    description = "Allow PARTIAL_UNVERIFIED scan results to exit 0 instead of failing with exit code 21.",
                    expression = "\${sbob.allowPartial}",
                    defaultValue = "false",
                ),
                MojoParamSpec(
                    name = "entryClass",
                    type = "java.lang.String",
                    required = false,
                    editable = true,
                    description = "Optional application entry class FQCN for reachability tracing.",
                    expression = "\${sbob.entryClass}",
                ),
                MojoParamSpec(
                    name = "appPackages",
                    type = "java.lang.String",
                    required = false,
                    editable = true,
                    description = "Comma- or newline-separated application package prefixes passed as --app-package.",
                    expression = "\${sbob.appPackages}",
                ),
                MojoParamSpec(
                    name = "extraSinks",
                    type = "java.lang.String",
                    required = false,
                    editable = true,
                    description = "Comma- or newline-separated paths to union-only extra sink catalog TSV files.",
                    expression = "\${sbob.extraSinks}",
                ),
                MojoParamSpec(
                    name = "maxWitnesses",
                    type = "java.lang.Integer",
                    required = false,
                    editable = true,
                    description = "Maximum witness chains per capability category.",
                    expression = "\${sbob.maxWitnesses}",
                ),
                MojoParamSpec(
                    name = "targetJdkHome",
                    type = "java.io.File",
                    required = false,
                    editable = true,
                    description = "Optional target JDK home directory for bytecode analysis.",
                    expression = "\${sbob.targetJdkHome}",
                ),
            )

        fun renderPluginXml(version: String): String {
            val safeVersion = escapeXml(version)
            val sharedParams = sharedParameters()
            val sharedReqs = sharedRequirements()
            val mojos =
                listOf(
                    MojoDescriptorSpec(
                        goal = "xray",
                        implementation = "dev.mazewall.sbob.maven.SbobXrayMojo",
                        description = "Run offline SBoB Dependency X-Ray on the project runtime classpath or an explicit target.",
                        phase = "verify",
                        requiresDependencyResolution = "runtime",
                        requirements = sharedReqs,
                        parameters =
                            sharedParams +
                                listOf(
                                    MojoParamSpec("targetJar", "java.io.File", false, true, "Optional JAR/WAR target.", "\${sbob.targetJar}"),
                                    MojoParamSpec("targetDir", "java.io.File", false, true, "Optional directory target.", "\${sbob.targetDir}"),
                                    MojoParamSpec("image", "java.io.File", false, true, "Optional container archive or OCI dir target.", "\${sbob.image}"),
                                    MojoParamSpec("gav", "java.lang.String", false, true, "Optional Maven coordinate target.", "\${sbob.gav}"),
                                    MojoParamSpec(
                                        "jsonReportFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the JSON X-Ray report.",
                                        "\${sbob.jsonReportFile}",
                                        "\${project.build.directory}/sbob/xray/xray-report.json",
                                    ),
                                    MojoParamSpec(
                                        "markdownReportFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the Markdown X-Ray report.",
                                        "\${sbob.markdownReportFile}",
                                        "\${project.build.directory}/sbob/xray/xray-report.md",
                                    ),
                                    MojoParamSpec(
                                        "htmlReportFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the self-contained HTML X-Ray report.",
                                        "\${sbob.htmlReportFile}",
                                        "\${project.build.directory}/sbob/xray/xray-report.html",
                                    ),
                                    MojoParamSpec("sarifReportFile", "java.io.File", false, true, "Optional output path for the SARIF X-Ray report.", "\${sbob.sarifReportFile}"),
                                    MojoParamSpec("cycloneDxReportFile", "java.io.File", false, true, "Optional output path for the CycloneDX 1.5 JSON SBOM.", "\${sbob.cycloneDxReportFile}"),
                                    MojoParamSpec("textReportFile", "java.io.File", false, true, "Optional output path for the plain-text X-Ray report.", "\${sbob.textReportFile}"),
                                ),
                    ),
                    MojoDescriptorSpec(
                        goal = "xray-diff",
                        implementation = "dev.mazewall.sbob.maven.SbobXrayDiffMojo",
                        description = "Diff current SBoB Dependency X-Ray capabilities against a baseline JSON report.",
                        phase = "verify",
                        requiresDependencyResolution = "runtime",
                        requirements = sharedReqs,
                        parameters =
                            sharedParams +
                                listOf(
                                    MojoParamSpec(
                                        "baselineFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Baseline JSON X-Ray report path.",
                                        "\${sbob.baselineFile}",
                                        "\${project.basedir}/sbob-xray-baseline.json",
                                    ),
                                    MojoParamSpec("policyFile", "java.io.File", false, true, "Optional advisory suppression policy YAML file.", "\${sbob.policyFile}"),
                                    MojoParamSpec(
                                        "failOnEscalation",
                                        "boolean",
                                        false,
                                        true,
                                        "Fail the build when capability escalations are detected (exit code 14).",
                                        "\${sbob.failOnEscalation}",
                                        "false",
                                    ),
                                    MojoParamSpec(
                                        "updateBaseline",
                                        "boolean",
                                        false,
                                        true,
                                        "Bootstrap or update the baseline JSON report (incompatible with failOnEscalation).",
                                        "\${sbob.updateBaseline}",
                                        "false",
                                    ),
                                    MojoParamSpec("targetJar", "java.io.File", false, true, "Optional candidate JAR/WAR target.", "\${sbob.targetJar}"),
                                    MojoParamSpec("targetDir", "java.io.File", false, true, "Optional candidate directory target.", "\${sbob.targetDir}"),
                                    MojoParamSpec("image", "java.io.File", false, true, "Optional candidate container archive or OCI dir target.", "\${sbob.image}"),
                                    MojoParamSpec("gav", "java.lang.String", false, true, "Optional candidate Maven coordinate target.", "\${sbob.gav}"),
                                    MojoParamSpec("candidateFile", "java.io.File", false, true, "Optional pre-computed candidate JSON X-Ray report.", "\${sbob.candidateFile}"),
                                    MojoParamSpec(
                                        "diffJsonFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the JSON X-Ray diff report.",
                                        "\${sbob.diffJsonFile}",
                                        "\${project.build.directory}/sbob/xray/xray-diff.json",
                                    ),
                                    MojoParamSpec(
                                        "diffMarkdownFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the Markdown X-Ray diff report.",
                                        "\${sbob.diffMarkdownFile}",
                                        "\${project.build.directory}/sbob/xray/xray-diff.md",
                                    ),
                                    MojoParamSpec(
                                        "diffHtmlFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the self-contained HTML X-Ray diff report.",
                                        "\${sbob.diffHtmlFile}",
                                        "\${project.build.directory}/sbob/xray/xray-diff.html",
                                    ),
                                    MojoParamSpec("diffSarifFile", "java.io.File", false, true, "Optional output path for the SARIF X-Ray diff report.", "\${sbob.diffSarifFile}"),
                                    MojoParamSpec("diffTextFile", "java.io.File", false, true, "Optional output path for the plain-text X-Ray diff report.", "\${sbob.diffTextFile}"),
                                    MojoParamSpec("githubSummaryFile", "java.io.File", false, true, "Optional output path for the GitHub Step Summary Markdown file.", "\${sbob.githubSummaryFile}"),
                                    MojoParamSpec("writeCandidateFile", "java.io.File", false, true, "Optional output path to persist the raw candidate JSON snapshot.", "\${sbob.writeCandidateFile}"),
                                ),
                    ),
                    MojoDescriptorSpec(
                        goal = "xray-compare",
                        implementation = "dev.mazewall.sbob.maven.SbobXrayCompareMojo",
                        description = "Compare two or more candidate JARs, JSON X-Ray reports, or Maven GAVs side by side.",
                        phase = "verify",
                        requirements = sharedReqs,
                        parameters =
                            sharedParams +
                                listOf(
                                    MojoParamSpec(
                                        "compareTargets",
                                        "java.lang.String",
                                        false,
                                        true,
                                        "Comma- or newline-separated JAR or JSON report paths (*.json -> --report, else --jar).",
                                        "\${sbob.compareTargets}",
                                    ),
                                    MojoParamSpec(
                                        "compareGavs",
                                        "java.lang.String",
                                        false,
                                        true,
                                        "Comma- or newline-separated Maven coordinates passed as --gav.",
                                        "\${sbob.compareGavs}",
                                    ),
                                    MojoParamSpec(
                                        "compareJsonFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the JSON X-Ray comparison report.",
                                        "\${sbob.compareJsonFile}",
                                        "\${project.build.directory}/sbob/xray/xray-compare.json",
                                    ),
                                    MojoParamSpec(
                                        "compareMarkdownFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the Markdown X-Ray comparison report.",
                                        "\${sbob.compareMarkdownFile}",
                                        "\${project.build.directory}/sbob/xray/xray-compare.md",
                                    ),
                                    MojoParamSpec(
                                        "compareHtmlFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the self-contained HTML X-Ray comparison report.",
                                        "\${sbob.compareHtmlFile}",
                                        "\${project.build.directory}/sbob/xray/xray-compare.html",
                                    ),
                                    MojoParamSpec("compareTextFile", "java.io.File", false, true, "Optional output path for the plain-text X-Ray comparison report.", "\${sbob.compareTextFile}"),
                                ),
                    ),
                    MojoDescriptorSpec(
                        goal = "xray-aggregate",
                        implementation = "dev.mazewall.sbob.maven.SbobXrayAggregateMojo",
                        description = "Aggregate subproject X-Ray JSON reports into a single deduplicated report.",
                        phase = "verify",
                        aggregator = true,
                        inheritedByDefault = false,
                        requirements = sharedReqs,
                        parameters =
                            sharedParams +
                                listOf(
                                    MojoParamSpec(
                                        "reactorProjects",
                                        "java.util.List",
                                        true,
                                        false,
                                        "Reactor Maven projects scanned for subproject X-Ray JSON reports.",
                                        defaultValue = "\${reactorProjects}",
                                    ),
                                    MojoParamSpec(
                                        "reportFiles",
                                        "java.lang.String",
                                        false,
                                        true,
                                        "Optional comma- or newline-separated explicit X-Ray JSON report paths.",
                                        "\${sbob.reportFiles}",
                                    ),
                                    MojoParamSpec(
                                        "moduleReportRelativePath",
                                        "java.lang.String",
                                        false,
                                        true,
                                        "Module-relative path to each subproject X-Ray JSON report.",
                                        "\${sbob.moduleReportRelativePath}",
                                        "target/sbob/xray/xray-report.json",
                                    ),
                                    MojoParamSpec(
                                        "subjectName",
                                        "java.lang.String",
                                        false,
                                        true,
                                        "Optional subject name for the aggregated report.",
                                        "\${sbob.subjectName}",
                                    ),
                                    MojoParamSpec(
                                        "aggregateJsonFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the aggregated JSON X-Ray report.",
                                        "\${sbob.aggregateJsonFile}",
                                        "\${project.build.directory}/sbob/xray/xray-aggregate.json",
                                    ),
                                    MojoParamSpec(
                                        "aggregateMarkdownFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the aggregated Markdown X-Ray report.",
                                        "\${sbob.aggregateMarkdownFile}",
                                        "\${project.build.directory}/sbob/xray/xray-aggregate.md",
                                    ),
                                    MojoParamSpec(
                                        "aggregateHtmlFile",
                                        "java.io.File",
                                        false,
                                        true,
                                        "Output path for the aggregated HTML X-Ray report.",
                                        "\${sbob.aggregateHtmlFile}",
                                        "\${project.build.directory}/sbob/xray/xray-aggregate.html",
                                    ),
                                    MojoParamSpec("aggregateSarifFile", "java.io.File", false, true, "Optional output path for the aggregated SARIF X-Ray report.", "\${sbob.aggregateSarifFile}"),
                                    MojoParamSpec("aggregateCycloneDxFile", "java.io.File", false, true, "Optional output path for the aggregated CycloneDX 1.5 JSON SBOM.", "\${sbob.aggregateCycloneDxFile}"),
                                    MojoParamSpec("aggregateTextFile", "java.io.File", false, true, "Optional output path for the aggregated plain-text X-Ray report.", "\${sbob.aggregateTextFile}"),
                                ),
                    ),
                )
            return buildString {
                append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
                append("<plugin>\n")
                append("  <name>sbob-maven-plugin</name>\n")
                append("  <description>Thin JDK 17 Maven plugin delegating Dependency X-Ray scans and lockfile diffs to sbob-cli</description>\n")
                append("  <groupId>dev.mazewall.sbob</groupId>\n")
                append("  <artifactId>sbob-maven-plugin</artifactId>\n")
                append("  <version>").append(safeVersion).append("</version>\n")
                append("  <goalPrefix>sbob</goalPrefix>\n")
                append("  <isolatedRealm>false</isolatedRealm>\n")
                append("  <inheritedByDefault>true</inheritedByDefault>\n")
                append("  <mojos>\n")
                for (mojo in mojos) {
                    append("    <mojo>\n")
                    append("      <goal>").append(escapeXml(mojo.goal)).append("</goal>\n")
                    append("      <description>").append(escapeXml(mojo.description)).append("</description>\n")
                    if (mojo.requiresDependencyResolution != null) {
                        append("      <requiresDependencyResolution>").append(escapeXml(mojo.requiresDependencyResolution)).append("</requiresDependencyResolution>\n")
                    }
                    append("      <requiresDirectInvocation>false</requiresDirectInvocation>\n")
                    append("      <requiresProject>true</requiresProject>\n")
                    append("      <requiresReports>false</requiresReports>\n")
                    append("      <aggregator>").append(mojo.aggregator).append("</aggregator>\n")
                    append("      <requiresOnline>false</requiresOnline>\n")
                    append("      <inheritedByDefault>").append(mojo.inheritedByDefault).append("</inheritedByDefault>\n")
                    append("      <phase>").append(escapeXml(mojo.phase)).append("</phase>\n")
                    append("      <implementation>").append(escapeXml(mojo.implementation)).append("</implementation>\n")
                    append("      <language>java</language>\n")
                    append("      <instantiationStrategy>per-lookup</instantiationStrategy>\n")
                    append("      <executionStrategy>once-per-session</executionStrategy>\n")
                    append("      <threadSafe>true</threadSafe>\n")
                    append("      <parameters>\n")
                    for (param in mojo.parameters) {
                        append("        <parameter>\n")
                        append("          <name>").append(escapeXml(param.name)).append("</name>\n")
                        append("          <type>").append(escapeXml(param.type)).append("</type>\n")
                        append("          <required>").append(param.required).append("</required>\n")
                        append("          <editable>").append(param.editable).append("</editable>\n")
                        append("          <description>").append(escapeXml(param.description)).append("</description>\n")
                        append("        </parameter>\n")
                    }
                    append("      </parameters>\n")
                    append("      <configuration>\n")
                    for (param in mojo.parameters) {
                        append("        <").append(param.name).append(" implementation=\"").append(escapeXml(param.type)).append("\"")
                        if (param.defaultValue != null) {
                            append(" default-value=\"").append(escapeXml(param.defaultValue)).append("\"")
                        }
                        if (param.expression != null) {
                            append(">").append(escapeXml(param.expression)).append("</").append(param.name).append(">\n")
                        } else {
                            append("/>\n")
                        }
                    }
                    append("      </configuration>\n")
                    append("      <requirements>\n")
                    for (req in mojo.requirements) {
                        append("        <requirement>\n")
                        append("          <role>").append(escapeXml(req.role)).append("</role>\n")
                        append("          <field-name>").append(escapeXml(req.fieldName)).append("</field-name>\n")
                        append("        </requirement>\n")
                    }
                    append("      </requirements>\n")
                    append("    </mojo>\n")
                }
                append("  </mojos>\n")
                append("  <dependencies/>\n")
                append("</plugin>\n")
            }
        }
    }
}

val generateDescriptor =
    tasks.register<GenerateMavenPluginDescriptorTask>("generateMavenPluginDescriptor") {
        group = "build"
        description = "Generates deterministic META-INF/maven/plugin.xml and pom.properties for sbob-maven-plugin."
        pluginVersion.set(providers.provider { project.version.toString() })
        outputDir.set(layout.buildDirectory.dir("generated/maven-plugin-descriptor"))
    }

tasks.named<ProcessResources>("processResources") {
    dependsOn(generateDescriptor)
    from(generateDescriptor.flatMap { it.outputDir })
}

dependencies {
    compileOnly(libs.maven.plugin.api)
    compileOnly(libs.maven.core)
    compileOnly(libs.maven.artifact)
    compileOnly(libs.maven.resolver.api)

    testImplementation(libs.maven.plugin.api)
    testImplementation(libs.maven.core)
    testImplementation(libs.maven.artifact)
    testImplementation(libs.maven.resolver.api)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

abstract class SbobMavenConsumerArguments : CommandLineArgumentProvider {
    @get:Input
    abstract val mavenRepo: Property<String>

    @get:Input
    abstract val cliLibsDir: Property<String>

    @get:Input
    abstract val java25Home: Property<String>

    @get:Input
    abstract val pluginVersion: Property<String>

    @get:Input
    abstract val mavenExecutable: Property<String>

    override fun asArguments(): Iterable<String> =
        listOf(
            "-Dsbob.maven.repo=${mavenRepo.get()}",
            "-Dsbob.cli.libsDir=${cliLibsDir.get()}",
            "-Dsbob.cli.jar=${cliLibsDir.get()}${File.separator}sbob-cli-${pluginVersion.get()}-all.jar",
            "-Dsbob.java25.home=${java25Home.get()}",
            "-Dsbob.plugin.version=${pluginVersion.get()}",
            "-Dsbob.maven.executable=${mavenExecutable.get()}",
        )
}

tasks.test {
    useJUnitPlatform {
        excludeTags("sbob-maven-consumer")
    }
}

val sbobConsumerRepoDir = rootProject.layout.buildDirectory.dir("sbob-consumer-m2")
val sbobCliLibsDir = rootProject.layout.projectDirectory.dir("sbob/cli/build/libs")
val defaultMvnExecutable = if (File("/usr/share/maven/bin/mvn").isFile) "/usr/share/maven/bin/mvn" else "mvn"

tasks.register<Test>("functionalTest") {
    group = "verification"
    description = "Verifies the published sbob-maven-plugin in an isolated offline Maven consumer build."
    dependsOn(
        ":sbob:maven-plugin:publishAllPublicationsToSbobConsumerLocalRepository",
        ":sbob:cli:publishAllPublicationsToSbobConsumerLocalRepository",
        ":sbob:cli:cliBundleJar",
    )
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform {
        includeTags("sbob-maven-consumer")
    }
    extensions.findByType<org.gradle.testing.jacoco.plugins.JacocoTaskExtension>()?.isEnabled = false
    outputs.doNotCacheIf("Spawns isolated offline Maven consumer build") { true }
    inputs.dir(sbobConsumerRepoDir).withPropertyName("sbobConsumerRepo").withPathSensitivity(org.gradle.api.tasks.PathSensitivity.RELATIVE)
    inputs.files(sbobCliLibsDir.asFileTree.matching { include("sbob-cli-*-all.jar") })
        .withPropertyName("sbobCliBundleJars")
        .withPathSensitivity(org.gradle.api.tasks.PathSensitivity.RELATIVE)
    val consumerArgs =
        objects.newInstance(SbobMavenConsumerArguments::class.java).apply {
            mavenRepo.set(sbobConsumerRepoDir.map { it.asFile.absolutePath })
            cliLibsDir.set(sbobCliLibsDir.asFile.absolutePath)
            java25Home.set(
                javaToolchains
                    .launcherFor {
                        languageVersion.set(JavaLanguageVersion.of(BuildPolicy.TOOLCHAIN_VERSION))
                    }.map { it.metadata.installationPath.asFile.absolutePath },
            )
            pluginVersion.set(providers.provider { project.version.toString() })
            mavenExecutable.set(providers.environmentVariable("MAVEN_EXECUTABLE").orElse(defaultMvnExecutable))
        }
    jvmArgumentProviders.add(consumerArgs)
}
