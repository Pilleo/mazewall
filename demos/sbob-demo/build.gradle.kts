import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.process.CommandLineArgumentProvider
import org.jlleitschuh.gradle.ktlint.KtlintExtension

plugins {
    id("mazewall.test-conventions")
    id("mazewall.demo-conventions")
    id("org.jlleitschuh.gradle.ktlint")
    application
}

configure<KtlintExtension> {
    version.set(libs.versions.ktlintEngine.get())
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(25))
    }
}

kotlin {
    jvmToolchain(25)
}

val agentBundle =
    configurations.create("agentBundle") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

abstract class DemoAgentBundleArgumentProvider : CommandLineArgumentProvider {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val agentJars: ConfigurableFileCollection

    override fun asArguments(): Iterable<String> = listOf("-Dsbob.agent.bundleJar=${agentJars.singleFile.absolutePath}")
}

val agentArgProvider =
    objects.newInstance(DemoAgentBundleArgumentProvider::class.java).apply {
        agentJars.from(agentBundle)
    }

application {
    mainClass.set("dev.mazewall.demo.sbob.SbobFiveActDemoKt")
    applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
}

tasks.withType<Test>().configureEach {
    jvmArgumentProviders.add(agentArgProvider)
}

tasks.named<JavaExec>("run") {
    jvmArgumentProviders.add(agentArgProvider)
}

dependencies {
    agentBundle(project(path = ":sbob:agent", configuration = "agentBundleElements"))

    implementation(project(":sbob:annotations"))
    implementation(project(":sbob:schema"))
    implementation(project(":sbob:core"))
    implementation(project(":sbob:graalvm-feature"))
    implementation(project(":sbob:runtime"))
    implementation(project(":sbob:agent"))
    implementation(project(":sbob:spring-boot"))
    implementation(project(":enforcer"))
    implementation(project(":platform"))
    implementation(platform(libs.spring.boot4.bom))
    implementation("org.springframework:spring-context")
    implementation("org.springframework.boot:spring-boot")

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
    testImplementation(kotlin("test"))
}
