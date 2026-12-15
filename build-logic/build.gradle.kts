plugins {
    `kotlin-dsl`
}

class TestKitJvmArguments(
    @get:org.gradle.api.tasks.Internal val gradleUserHome: java.io.File,
) : org.gradle.process.CommandLineArgumentProvider {
    @get:org.gradle.api.tasks.Input
    val cacheLayout = "caches/mazewall-test-kit"

    override fun asArguments() = listOf(
        "-Dorg.gradle.testkit.dir=${gradleUserHome.resolve(cacheLayout).absolutePath}",
        "-Dmazewall.test.gradleUserHome=${gradleUserHome.absolutePath}",
    )
}

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(25))
}

kotlin {
    jvmToolchain(25)
    compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25)
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(25)
}

gradlePlugin {
    plugins {
    }
}

dependencyLocking {
    lockAllConfigurations()
    if (file("gradle.lockfile").isFile) {
        lockMode.set(LockMode.STRICT)
    }
}

dependencies {
    implementation(libs.kotlinGradlePlugin)
    implementation(libs.detekt.gradle.plugin)
    implementation(libs.ktlint.gradle.plugin)
    implementation(libs.pitest.gradle.plugin)

    testImplementation(gradleTestKit())
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
    jvmArgumentProviders.add(TestKitJvmArguments(gradle.gradleUserHomeDir))
}
