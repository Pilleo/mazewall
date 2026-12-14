import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.testing.Test

plugins.withId("java") {
    val demoTests = extensions.getByType<SourceSetContainer>().named("test")
    tasks.named<Test>("test") {
        useJUnitPlatform {
            excludeTags("presentation")
        }
    }
    tasks.register<Test>("presentationTest") {
        group = "verification"
        description = "Run independently owned JUnit feature examples in teaching order."
        testClassesDirs = demoTests.map { it.output.classesDirs }.get()
        classpath = demoTests.map { it.runtimeClasspath }.get()
        useJUnitPlatform {
            includeTags("presentation")
        }
        maxParallelForks = 1
        systemProperty("junit.jupiter.execution.parallel.enabled", "false")
        systemProperty("junit.jupiter.testclass.order.default", "org.junit.jupiter.api.ClassOrderer\$DisplayName")
        outputs.upToDateWhen { false }
        outputs.cacheIf { false }
        jvmArgs("--enable-native-access=ALL-UNNAMED")
        testLogging {
            events("passed", "failed", "skipped", "standardOut", "standardError")
            showStandardStreams = true
        }
    }
}
