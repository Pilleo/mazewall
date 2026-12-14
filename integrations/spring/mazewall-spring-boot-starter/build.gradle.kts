plugins {
    id("mazewall.java-quality-conventions")
    id("mazewall.publishing-conventions")
}

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(25))
    withSourcesJar()
}

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

dependencies {
    api(platform("org.springframework.boot:spring-boot-dependencies:4.1.1"))
    api(project(":integrations:spring:mazewall-spring-boot"))
    api("org.springframework.boot:spring-boot-starter")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}
