import dev.mazewall.build.VerifyPitestTargetInventory
import info.solidsoft.gradle.pitest.PitestPluginExtension
import info.solidsoft.gradle.pitest.PitestTask
import org.gradle.api.GradleException
import org.gradle.api.artifacts.VersionCatalogsExtension

plugins {
    id("info.solidsoft.pitest")
}

val libs = extensions.getByType<VersionCatalogsExtension>().named("libs")
val pitestThreads =
    providers
        .gradleProperty("mazewall.pitest.threads")
        .orElse(providers.systemProperty("pitest.threads"))
        .orElse("2")
        .map { value ->
            val count = value.toIntOrNull() ?: 0
            if (count < 1) {
                throw GradleException("PIT threads must be a positive integer: '$value'")
            }
            count
        }

val pitestExtension = extensions.getByType<PitestPluginExtension>()
pitestExtension.apply {
    junit5PluginVersion.set(libs.findVersion("pitestJunit5Plugin").get().requiredVersion)
    timestampedReports.set(false)
    threads.set(pitestThreads)
    mainProcessJvmArgs.set(
        listOf("-Xms128m", "-Xmx512m", "-XX:MaxMetaspaceSize=256m", "--enable-native-access=ALL-UNNAMED"),
    )
    // PITest runs JUnit 5 via SessionPerRequestLauncher on intentionally mutated/broken code;
    // firing suite-level ResourceLeakGuard (Thread.join / ProcessHandle scans) per mutant hangs
    // minions. Real leak gates remain enforced unconditionally in unitCheck and kernelCheck.
    jvmArgs.set(
        listOf(
            "-Xms128m",
            "-Xmx256m",
            "-XX:MaxMetaspaceSize=256m",
            "--enable-native-access=ALL-UNNAMED",
            "-Dmazewall.leakAudit=false",
        ),
    )
    avoidCallsTo.addAll(
        "kotlin.jvm.internal.Intrinsics",
        "java.util.logging.Logger",
    )
    excludedMethods.addAll(
        "copy\$default",
        "component*",
        "getEntries",
        "hashCode",
        "toString",
    )
}

val inventoryGate =
    tasks.register<VerifyPitestTargetInventory>("verifyPitestTargetInventory") {
        group = "verification"
        description = "Rejects PIT selectors without effective compiled production or test matches."
        val mutationTask = tasks.named<PitestTask>("pitest").get()
        targetClasses.set(mutationTask.targetClasses)
        targetTests.set(
            mutationTask.targetTests.zip(mutationTask.targetClasses) { tests, classes ->
                tests.ifEmpty { classes }
            },
        )
        excludedClasses.set(mutationTask.excludedClasses.orElse(emptySet()))
        excludedTestClasses.set(mutationTask.excludedTestClasses.orElse(emptySet()))
        mainClasses.from(mutationTask.mutableCodePaths)
        testClasses.from(pitestExtension.testSourceSets.map { sets -> sets.map { it.output.classesDirs } })
        stampFile.set(layout.buildDirectory.file("verification-stamps/pitest-target-inventory.stamp"))
        dependsOn(pitestExtension.mainSourceSets.map { sets -> sets.map { it.classesTaskName } })
        dependsOn(pitestExtension.testSourceSets.map { sets -> sets.map { it.classesTaskName } })
    }

tasks.named("pitest") {
    dependsOn(inventoryGate)
}
