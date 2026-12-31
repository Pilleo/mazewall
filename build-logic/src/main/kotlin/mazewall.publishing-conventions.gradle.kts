import dev.mazewall.build.BuildPolicy
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.publish.PublishingExtension
import org.gradle.api.publish.maven.MavenPublication
import org.gradle.api.tasks.javadoc.Javadoc
import org.gradle.external.javadoc.StandardJavadocDocletOptions
import org.gradle.jvm.tasks.Jar
import org.gradle.plugins.signing.SigningExtension

plugins {
    id("mazewall.base-conventions")
    `maven-publish`
    signing
}

val publishVersion = providers.gradleProperty("mazewallPublishVersion").orNull?.takeIf(String::isNotBlank)
val stagingRepository = providers.gradleProperty("mazewallStagingRepository").orNull?.takeIf(String::isNotBlank)
if (publishVersion != null) {
    version = publishVersion
}

plugins.withId("java") {
    if (publishVersion != null) {
        tasks.named<Jar>("jar") {
            archiveVersion.set(BuildPolicy.VERSION)
        }
    }
    extensions.configure<JavaPluginExtension> {
        withSourcesJar()
        withJavadocJar()
    }
    val publicOrProtectedJavaType =
        Regex("""\b(?:public|protected)\s+(?:(?:abstract|final|sealed|non-sealed|static)\s+)*(?:class|interface|enum|record|@interface)\b""")
    tasks.withType<Javadoc>().configureEach {
        exclude("**/internal/**")
        exclude("module-info.java")
        modularity.inferModulePath.set(false)
        (options as? StandardJavadocDocletOptions)?.addStringOption("Xdoclint:none", "-quiet")
        onlyIf("module contains public or protected Java types") { task ->
            val javadocTask = task as Javadoc
            javadocTask.source.files.any { file ->
                file.isFile && publicOrProtectedJavaType.containsMatchIn(file.readText())
            }
        }
    }
}

plugins.withId("org.jetbrains.kotlin.jvm") {
    pluginManager.apply("org.jetbrains.dokka-javadoc")
    extensions.configure<org.jetbrains.dokka.gradle.DokkaExtension> {
        dokkaSourceSets.configureEach {
            documentedVisibilities.set(
                setOf(
                    org.jetbrains.dokka.gradle.engine.parameters.VisibilityModifier.Public,
                    org.jetbrains.dokka.gradle.engine.parameters.VisibilityModifier.Protected,
                ),
            )
            perPackageOption {
                matchingRegex.set(""".*\.internal(\..*)?""")
                suppress.set(true)
            }
            perPackageOption {
                matchingRegex.set("""dev\.mazewall\.(ffi|seccomp|landlock)(\..*)?""")
                suppress.set(true)
            }
            skipEmptyPackages.set(true)
            reportUndocumented.set(false)
            enableJdkDocumentationLink.set(false)
            enableKotlinStdLibDocumentationLink.set(false)
        }
    }
    tasks.withType<Javadoc>().configureEach {
        enabled = false
        destinationDir =
            layout.buildDirectory
                .dir("tmp/disabled-javadoc")
                .get()
                .asFile
    }
    tasks.named<Jar>("javadocJar") {
        from(tasks.named("dokkaGeneratePublicationJavadoc"))
    }
}

val fallbackModuleName = project.name
val moduleDescription = provider { project.description ?: "mazewall ${project.name} module" }
val modulePath = project.path

extensions.configure<PublishingExtension> {
    repositories {
        providers.environmentVariable("GITHUB_ACTOR").orNull?.let { actor ->
            maven {
                name = "GitHubPackages"
                url = uri("https://maven.pkg.github.com/Pilleo/mazewall")
                credentials {
                    username = actor
                    password = providers.environmentVariable("GITHUB_TOKEN").orNull
                }
            }
        }
        if (stagingRepository != null) {
            maven {
                name = "Staging"
                url = uri(rootProject.file(stagingRepository))
            }
        }
        if (modulePath.startsWith(":sbob:")) {
            maven {
                name = "SbobConsumerLocal"
                url =
                    uri(
                        rootProject.layout.buildDirectory
                            .dir("sbob-consumer-m2")
                            .get()
                            .asFile,
                    )
            }
        }
    }
    publications.withType<MavenPublication>().configureEach {
        val pub = this
        pom {
            name.convention(
                provider {
                    val effectiveId = pub.artifactId.takeIf(String::isNotBlank) ?: fallbackModuleName
                    if (effectiveId.startsWith("mazewall-")) effectiveId else "mazewall-$effectiveId"
                },
            )
            description.convention(moduleDescription)
            url.set("https://github.com/Pilleo/mazewall")
            licenses {
                license {
                    name.set("Apache License, Version 2.0")
                    url.set("https://www.apache.org/licenses/LICENSE-2.0")
                }
            }
            developers {
                developer {
                    id.set("pilleo")
                    name.set("mazewall Contributors")
                }
            }
            scm {
                url.set("https://github.com/Pilleo/mazewall")
                connection.set("scm:git:https://github.com/Pilleo/mazewall.git")
                developerConnection.set("scm:git:ssh://git@github.com/Pilleo/mazewall.git")
            }
        }
    }
}

val signingKey = providers.environmentVariable("SIGNING_KEY").orNull?.takeIf(String::isNotBlank)
val signingPassword = providers.environmentVariable("SIGNING_PASSWORD").orNull?.takeIf(String::isNotBlank)
if (signingKey != null && signingPassword != null) {
    extensions.configure<SigningExtension> {
        useInMemoryPgpKeys(signingKey, signingPassword)
        sign(extensions.getByType<PublishingExtension>().publications)
    }
}
