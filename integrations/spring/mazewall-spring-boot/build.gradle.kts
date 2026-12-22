import io.mazewall.build.PublicCompileClasspathArguments
import java.math.BigDecimal

plugins {
    id("mazewall.java-quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
}

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(25))
}

dependencies {
    api(project(":enforcer"))
    api(platform(libs.spring.boot4.bom))
    api("org.springframework:spring-aop")
    api("org.springframework:spring-tx")
    api("org.springframework:spring-context")
    api("org.springframework:spring-jdbc")
    compileOnly("org.springframework.security:spring-security-core")
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")
    compileOnly("org.springframework.boot:spring-boot-health")
    compileOnly("org.springframework.boot:spring-boot-actuator")
    compileOnly("com.fasterxml.jackson.core:jackson-annotations")
    testImplementation("org.springframework.security:spring-security-core")
    testImplementation("org.springframework.boot:spring-boot-test")
    testImplementation("org.springframework.boot:spring-boot-autoconfigure")
    testImplementation("org.springframework.boot:spring-boot-health")
    testImplementation("org.springframework.boot:spring-boot-actuator")
    testImplementation("com.fasterxml.jackson.core:jackson-annotations")
    testImplementation("org.assertj:assertj-core")
    testImplementation("jakarta.annotation:jakarta.annotation-api")
    testImplementation("javax.annotation:javax.annotation-api:1.3.2")
    testImplementation("com.h2database:h2")
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
    val publicCompileClasspath = classpath - sourceSets.test.get().output
    jvmArgumentProviders.add(
        objects.newInstance<PublicCompileClasspathArguments>().apply {
            classpath.from(publicCompileClasspath)
        },
    )
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.spring.boot")
    }
}

pitest {
    jvmArgs.add("-Xmx512m")
    targetClasses.set(
        setOf(
            "io.mazewall.spring.*",
        ),
    )
    excludedTestClasses.set(
        setOf(
            "io.mazewall.spring.PublicBindingApiTest",
            "io.mazewall.spring.JdbcProxyClassLoaderTest",
        ),
    )
    timeoutConstInMillis.set(5000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(84)
    mutationThreshold.set(79)
    testStrengthThreshold.set(86)
}
