// @ref: docs/architecture/portals.md
package dev.mazewall.portal.codegen

import org.gradle.api.Project
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.tasks.SourceSet
import org.gradle.api.tasks.TaskProvider
import org.gradle.api.tasks.compile.JavaCompile
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

internal fun configurePortalNativeWorkers(
    project: Project,
    extension: DefaultPortalCodegenExtension,
) {
    val generateTask =
        project.tasks.register("generatePortalNativeWorkers", GeneratePortalNativeWorkersTask::class.java) { task ->
            task.group = "codegen"
            task.description = "Generate zero-reflection Path A native portal worker entrypoints"
            task.contractClasses.convention(emptyMap())
            task.implementationClasses.convention(emptyMap())
            task.entrypointClassNames.convention(emptyMap())
            task.outputDir.set(project.layout.buildDirectory.dir("generated/portal-native-workers"))
        }

    project.pluginManager.withPlugin("java") {
        project.afterEvaluate {
            wireConfiguredNativeWorkers(project, extension, generateTask)
        }
    }
}

private data class ResolvedNativeWorkerConfig(
    val spec: PortalNativeWorkerSpec,
    val taskName: String,
    val sourceSet: SourceSet,
    val binaryName: String,
    val mainClassName: String,
    val contractClass: String?,
    val implementationClass: String?,
    val explicitEntrypoint: String?,
) {
    val usesCodegen: Boolean
        get() = contractClass != null && implementationClass != null
}

internal fun wireConfiguredNativeWorkers(
    project: Project,
    extension: DefaultPortalCodegenExtension,
    generateTask: TaskProvider<GeneratePortalNativeWorkersTask>,
) {
    val specs = extension.nativeWorkers.toList().sortedBy { it.name }
    if (specs.isEmpty()) return

    val javaExt = project.extensions.getByType(JavaPluginExtension::class.java)
    val resolved = resolveAndValidateSpecs(specs, javaExt)

    val codegenSpecs = resolved.filter { it.usesCodegen }
    val compileTask =
        if (codegenSpecs.isNotEmpty()) {
            configureCodegenAndCompileTasks(project, generateTask, codegenSpecs)
        } else {
            null
        }

    for (entry in resolved) {
        registerNativeWorkerBuildTask(project, entry, compileTask)
    }
}

private fun resolveAndValidateSpecs(
    specs: List<PortalNativeWorkerSpec>,
    javaExt: JavaPluginExtension,
): List<ResolvedNativeWorkerConfig> {
    val seenTaskNames = linkedMapOf<String, String>()
    val seenBinaryNames = linkedMapOf<String, String>()
    return specs.map { spec ->
        val contract = spec.contractClass.orNull
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        val impl = spec.implementationClass.orNull
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        val explicitEntry = spec.entrypointClassName.orNull
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        val codegenMode = contract != null || impl != null
        if (codegenMode) {
            require(contract != null && impl != null) {
                "portalCodegen.nativeWorkers '${spec.name}' must specify both contractClass and implementationClass " +
                    "(or omit both and specify entrypointClassName for a pre-existing entrypoint)"
            }
        } else {
            val validatedEntry =
                requireNotNull(explicitEntry) {
                    "portalCodegen.nativeWorkers '${spec.name}' requires contractClass + implementationClass, " +
                        "or entrypointClassName for a pre-existing entrypoint"
                }
            PortalNativeWorkerNaming.validateQualifiedClassName(
                validatedEntry,
                "portalCodegen.nativeWorkers '${spec.name}'.entrypointClassName",
            )
        }

        val mainClass =
            if (contract != null && impl != null) {
                PortalNativeWorkerNaming.resolveEntrypointQualifiedName(contract, impl, explicitEntry)
            } else {
                checkNotNull(explicitEntry)
            }

        val sourceSetName = spec.sourceSetName.orElse(SourceSet.MAIN_SOURCE_SET_NAME).get()
        val sourceSet =
            requireNotNull(javaExt.sourceSets.findByName(sourceSetName)) {
                "portalCodegen.nativeWorkers '${spec.name}' references unknown sourceSetName '$sourceSetName'"
            }

        val taskName = "buildPortalNativeWorker${PortalNativeWorkerNaming.toPascalCase(spec.name)}"
        val priorTaskOwner = seenTaskNames.putIfAbsent(taskName, spec.name)
        require(priorTaskOwner == null) {
            "portalCodegen.nativeWorkers task name collision '$taskName' between '${checkNotNull(priorTaskOwner)}' and '${spec.name}'"
        }

        val binaryName =
            PortalNativeWorkerNaming.validateBinaryName(
                spec.binaryName.orElse(spec.name).get(),
                spec.name,
            )
        val priorBinaryOwner = seenBinaryNames.putIfAbsent(binaryName, spec.name)
        require(priorBinaryOwner == null) {
            "portalCodegen.nativeWorkers binaryName collision '$binaryName' between '${checkNotNull(priorBinaryOwner)}' and '${spec.name}'"
        }

        ResolvedNativeWorkerConfig(
            spec = spec,
            taskName = taskName,
            sourceSet = sourceSet,
            binaryName = binaryName,
            mainClassName = mainClass,
            contractClass = contract,
            implementationClass = impl,
            explicitEntrypoint = explicitEntry,
        )
    }
}

private fun configureCodegenAndCompileTasks(
    project: Project,
    generateTask: TaskProvider<GeneratePortalNativeWorkersTask>,
    codegenSpecs: List<ResolvedNativeWorkerConfig>,
): TaskProvider<JavaCompile> {
    val contractsMap = codegenSpecs.associate { it.spec.name to checkNotNull(it.contractClass) }
    val implsMap = codegenSpecs.associate { it.spec.name to checkNotNull(it.implementationClass) }
    val overridesMap =
        codegenSpecs
            .mapNotNull { entry -> entry.explicitEntrypoint?.let { entry.spec.name to it } }
            .toMap()
    val distinctSourceSets = codegenSpecs.map { it.sourceSet }.distinctBy { it.name }

    for (sourceSet in distinctSourceSets) {
        project.tasks
            .matching { it.name == sourceSet.compileJavaTaskName }
            .withType(JavaCompile::class.java)
            .configureEach { task ->
                if ("-parameters" !in task.options.compilerArgs) {
                    task.options.compilerArgs.add("-parameters")
                }
            }
        val kotlinCompileName = sourceSet.getCompileTaskName("kotlin")
        project.tasks
            .matching { it.name == kotlinCompileName }
            .withType(KotlinCompile::class.java)
            .configureEach { task ->
                task.compilerOptions.javaParameters.set(true)
            }
    }

    generateTask.configure { task ->
        task.contractClasses.set(contractsMap)
        task.implementationClasses.set(implsMap)
        task.entrypointClassNames.set(overridesMap)
        for (sourceSet in distinctSourceSets) {
            task.classpath.from(sourceSet.output.classesDirs)
            task.classpath.from(sourceSet.compileClasspath)
        }
    }

    val compileClasspathFiles =
        project.files(
            distinctSourceSets.flatMap { ss ->
                listOf(ss.output, ss.compileClasspath, ss.runtimeClasspath)
            },
        )
    val compileTask =
        project.tasks.register("compilePortalNativeWorkersJava", JavaCompile::class.java) { task ->
            task.group = "build"
            task.description = "Compile generated Path A native portal worker Java entrypoints"
            task.source(generateTask.map { it.outputDir })
            task.classpath = compileClasspathFiles
            task.destinationDirectory.set(project.layout.buildDirectory.dir("classes/java/portal-native-workers"))
            task.options.encoding = "UTF-8"
            task.options.compilerArgs.add("-parameters")
            val mainCompileJava = project.tasks.findByName("compileJava") as? JavaCompile
            if (mainCompileJava != null) {
                task.javaCompiler.convention(mainCompileJava.javaCompiler)
            }
        }
    project.tasks.named("check").configure { task ->
        task.dependsOn(compileTask)
    }
    return compileTask
}

private fun registerNativeWorkerBuildTask(
    project: Project,
    entry: ResolvedNativeWorkerConfig,
    compileTask: TaskProvider<JavaCompile>?,
) {
    val spec = entry.spec
    val binaryName = entry.binaryName
    project.tasks.register(entry.taskName, PortalNativeWorkerBuildTask::class.java) { task ->
        task.group = "build"
        task.description = "Build and attest Path A GraalVM Native Image worker '${spec.name}'"
        task.mainClassName.set(entry.mainClassName)
        task.allowedDependencies.set(spec.allowedDependencies)
        task.extraNativeImageArgs.set(spec.extraNativeImageArgs)
        task.nativeLinkerOptions.set(spec.nativeLinkerOptions)
        task.cCompiler.set(spec.cCompiler.orElse("gcc"))
        task.nativeImageExecutable.set(spec.nativeImageExecutable)
        task.outputBinary.set(project.layout.buildDirectory.file("native/portal-workers/$binaryName"))
        task.digestFile.set(project.layout.buildDirectory.file("native/portal-workers/$binaryName.sha256"))
        if (entry.usesCodegen && compileTask != null) {
            task.workerClasspath.from(compileTask.flatMap { it.destinationDirectory })
        }
        task.workerClasspath.from(entry.sourceSet.output)
        task.workerClasspath.from(entry.sourceSet.runtimeClasspath)
    }
}
