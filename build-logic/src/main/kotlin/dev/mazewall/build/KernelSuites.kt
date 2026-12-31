package dev.mazewall.build

import org.gradle.api.Project
import org.gradle.api.tasks.SourceSet
import org.gradle.api.tasks.SourceSetContainer
import org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension

/** Registers a secondary kernel test [SourceSet], associating Kotlin internal visibility and test dependency scopes. */
fun Project.registerKernelSourceSet(
    name: String,
    extraSourceSets: List<String> = listOf("test"),
    configure: SourceSet.() -> Unit = {},
): SourceSet {
    val sourceSets = extensions.getByType(SourceSetContainer::class.java)
    val mainOutput = sourceSets.getByName("main").output
    val suite =
        sourceSets.create(name) {
            val extraClasspath = files(mainOutput)
            for (extra in extraSourceSets) {
                extraClasspath.from(sourceSets.getByName(extra).output)
            }
            compileClasspath += extraClasspath
            runtimeClasspath += extraClasspath
            configure()
        }

    val kotlinExtension = extensions.getByType(KotlinJvmProjectExtension::class.java)
    val compilations = kotlinExtension.target.compilations
    compilations.named(name) {
        associateWith(compilations.getByName("main"))
        for (extra in extraSourceSets) {
            associateWith(compilations.getByName(extra))
        }
    }

    val testImplementation = configurations.getByName("testImplementation")
    val testRuntimeOnly = configurations.getByName("testRuntimeOnly")
    configurations.named("${name}Implementation") {
        extendsFrom(testImplementation)
    }
    configurations.named("${name}RuntimeOnly") {
        extendsFrom(testRuntimeOnly)
    }
    return suite
}
