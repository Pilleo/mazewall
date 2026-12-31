package dev.mazewall.portal.codegen

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.spi.PortalGeneratedNames
import dev.mazewall.portal.spi.PortalServiceManifestCatalog
import dev.mazewall.portal.worker.PortalWorkerMain
import org.gradle.api.Action
import org.gradle.api.DefaultTask
import org.gradle.api.NamedDomainObjectContainer
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.SourceDirectorySet
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.SourceSet
import org.gradle.api.tasks.TaskAction
import org.gradle.api.tasks.bundling.Jar
import java.io.File
import java.io.IOException
import java.net.URLClassLoader
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.util.UUID

public interface PortalCodegenExtension {
    public val interfaces: ListProperty<String>

    /** Explicit service-to-worker bindings emitted as generated manifest resources. */
    public val registrations: ListProperty<PortalServiceRegistration>

    /** Explicit guest source set. Unset means host stubs only; main/test are never worker outputs. */
    public val workerSourceSet: Property<String>
}

/** Additive DSL for projects that opt into single-project Portal packaging. */
public interface PortalCodegenConventionsExtension : PortalCodegenExtension {
    public val services: NamedDomainObjectContainer<PortalServiceSpec>

    /** Named Path A GraalVM Native Image worker configurations. */
    public val nativeWorkers: NamedDomainObjectContainer<PortalNativeWorkerSpec>

    /** Opt into the single-project source sets and configure named services. */
    public fun services(action: Action<in NamedDomainObjectContainer<PortalServiceSpec>>)

    /** Configure named Path A GraalVM Native Image workers for entrypoint codegen and native builds. */
    public fun nativeWorkers(action: Action<in NamedDomainObjectContainer<PortalNativeWorkerSpec>>)
}

internal abstract class DefaultPortalCodegenExtension(
    private val project: Project,
) : PortalCodegenConventionsExtension {
    private val namedServices: NamedDomainObjectContainer<PortalServiceSpec> =
        project.objects.domainObjectContainer(PortalServiceSpec::class.java)

    private val namedNativeWorkers: NamedDomainObjectContainer<PortalNativeWorkerSpec> =
        project.objects.domainObjectContainer(PortalNativeWorkerSpec::class.java)

    private val wrappedServices: NamedDomainObjectContainer<PortalServiceSpec> =
        ConventionsSelectingContainer(namedServices, ::selectConventions)

    var conventionsSelected: Boolean = false
        private set

    final override val services: NamedDomainObjectContainer<PortalServiceSpec>
        get() = wrappedServices

    final override val nativeWorkers: NamedDomainObjectContainer<PortalNativeWorkerSpec>
        get() = namedNativeWorkers

    override fun services(action: Action<in NamedDomainObjectContainer<PortalServiceSpec>>) {
        selectConventions()
        action.execute(namedServices)
    }

    override fun nativeWorkers(action: Action<in NamedDomainObjectContainer<PortalNativeWorkerSpec>>) {
        action.execute(namedNativeWorkers)
    }

    private fun selectConventions() {
        if (conventionsSelected) return
        conventionsSelected = true
        project.pluginManager.withPlugin("java") {
            val sourceSets = project.extensions.getByType(JavaPluginExtension::class.java).sourceSets
            sourceSets.maybeCreate("portalApi")
            sourceSets.maybeCreate("portalWorker")
        }
    }
}

private class ConventionsSelectingContainer<T : Any>(
    private val delegate: NamedDomainObjectContainer<T>,
    private val onMutate: () -> Unit,
) : NamedDomainObjectContainer<T> by delegate {
    override fun register(name: String): org.gradle.api.NamedDomainObjectProvider<T> {
        onMutate()
        return delegate.register(name)
    }

    override fun register(
        name: String,
        configurationAction: Action<in T>,
    ): org.gradle.api.NamedDomainObjectProvider<T> {
        onMutate()
        return delegate.register(name, configurationAction)
    }

    override fun create(name: String): T {
        onMutate()
        return delegate.create(name)
    }

    override fun create(
        name: String,
        configureAction: Action<in T>,
    ): T {
        onMutate()
        return delegate.create(name, configureAction)
    }

    override fun create(
        name: String,
        configureClosure: groovy.lang.Closure<*>,
    ): T {
        onMutate()
        return delegate.create(name, configureClosure)
    }

    override fun maybeCreate(name: String): T {
        onMutate()
        return delegate.maybeCreate(name)
    }

    override fun add(element: T): Boolean {
        onMutate()
        return delegate.add(element)
    }

    override fun addAll(elements: Collection<T>): Boolean {
        onMutate()
        return delegate.addAll(elements)
    }

    override fun addLater(provider: org.gradle.api.provider.Provider<out T>) {
        onMutate()
        delegate.addLater(provider)
    }

    override fun addAllLater(provider: org.gradle.api.provider.Provider<out Iterable<T>>) {
        onMutate()
        delegate.addAllLater(provider)
    }

    override fun disallowChanges() {
        delegate.disallowChanges()
    }

    override fun forEach(action: java.util.function.Consumer<in T>) {
        delegate.forEach(action)
    }

    override fun getElements(): org.gradle.api.provider.Provider<Set<T>> = delegate.elements.map { it.toSet() }

    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [java-default-delegation] Forwarding wrapper transfers stream ownership to caller.
    override fun parallelStream(): java.util.stream.Stream<T> = delegate.parallelStream()

    override fun removeIf(filter: java.util.function.Predicate<in T>): Boolean = delegate.removeIf(filter)

    override fun spliterator(): java.util.Spliterator<T> = delegate.spliterator()

    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [java-default-delegation] Forwarding wrapper transfers stream ownership to caller.
    override fun stream(): java.util.stream.Stream<T> = delegate.stream()

    @Suppress("DEPRECATION") // SUPPRESSION-RATIONALE: [java-default-delegation] Required by detekt IgnoredJavaDefaultMethod to delegate NamedDomainObjectContainer.toArray(IntFunction).
    @Deprecated("Delegates to NamedDomainObjectContainer.toArray default.")
    override fun <E> toArray(generator: java.util.function.IntFunction<Array<E>>): Array<E> = super.toArray(generator)
}

@CacheableTask
public abstract class GeneratePortalStubsTask : DefaultTask() {
    @get:Input
    public abstract val generateWorker: Property<Boolean>

    @get:Input
    public abstract val interfaceNames: ListProperty<String>

    @get:Input
    public abstract val registrations: ListProperty<PortalServiceRegistration>

    @get:Classpath
    public abstract val classpath: ConfigurableFileCollection

    @get:Input
    @get:Optional
    public abstract val groupCatalogPackage: Property<String>

    @get:Classpath
    public abstract val groupCatalogManifests: ConfigurableFileCollection

    @get:OutputDirectory
    public abstract val stubOutputDir: DirectoryProperty

    @get:OutputDirectory
    public abstract val dispatcherOutputDir: DirectoryProperty

    @get:OutputDirectory
    public abstract val manifestOutputDir: DirectoryProperty

    @get:OutputDirectory
    public abstract val workerResourceDir: DirectoryProperty

    @get:Optional
    @get:OutputDirectory
    public abstract val diagnosticOutputDir: DirectoryProperty

    @TaskAction
    public fun generate() {
        val stagingRoot = Files.createTempDirectory(temporaryDir.toPath(), "portal-codegen-")
        val stagedStubs = Files.createDirectory(stagingRoot.resolve("stubs"))
        val stagedDispatchers = Files.createDirectory(stagingRoot.resolve("dispatchers"))
        val stagedManifests = Files.createDirectory(stagingRoot.resolve("manifests"))
        val stagedResources = Files.createDirectory(stagingRoot.resolve("resources"))
        val diagnostics = diagnosticOutputDir.orNull?.asFile?.toPath()
        val stagedDiagnostics = diagnostics?.let { Files.createDirectory(stagingRoot.resolve("diagnostics")) }
        ResourceRetirement.runWithCleanup(
            action = {
                val urls = classpath.files.map { it.toURI().toURL() }.toTypedArray()
                URLClassLoader(urls, PortalStubGenerator::class.java.classLoader).use { loader ->
                    val configuredRegistrations = registrations.get()
                    require(configuredRegistrations.map { it.serviceId }.distinct().size == configuredRegistrations.size) {
                        "portal service registrations must have unique serviceId values"
                    }
                    require(configuredRegistrations.isEmpty() || generateWorker.get()) {
                        "portal service registrations require a dedicated workerSourceSet"
                    }
                    val services =
                        (interfaceNames.get() + configuredRegistrations.map { it.contractName })
                        .distinct()
                        .sorted()
                        .map { name -> Class.forName(name, false, loader) }
                    PortalGeneratedNames.requireUnique(services)
                    val schemas = services.associate { it.name to ResolvedPortalContract.compile(it) }
                    schemas.values.forEach { schema ->
                        writeService(schema, stagedStubs, stagedDispatchers, stagedResources)
                    }
                    configuredRegistrations.sortedBy { it.serviceId }.forEach { registration ->
                        val manifest = PortalManifestGenerator.generate(schemas.getValue(registration.contractName), registration)
                        writeManifest(manifest, stagedManifests)
                        writeManifest(manifest, stagedResources)
                    }
                    if (configuredRegistrations.isNotEmpty()) {
                        writeManifestIndex(configuredRegistrations, stagedManifests)
                        writeManifestIndex(configuredRegistrations, stagedResources)
                    }
                    groupCatalogPackage.orNull?.let { packageName ->
                        PortalGroupCatalog(packageName).write(stagedStubs, stagedManifests, groupCatalogManifests.files, loader)
                    }
                    stagedDiagnostics?.let { directory ->
                        Files.writeString(
                            directory.resolve("schema.txt"),
                            schemas.values.joinToString(separator = "") { schema -> PortalWireSchema.describe(schema, generateWorker.get()) },
                        )
                    }
                }
                GeneratedOutputPublisher.publish(
                    buildList {
                        add(stagedStubs to stubOutputDir.get().asFile.toPath())
                        add(stagedDispatchers to dispatcherOutputDir.get().asFile.toPath())
                        add(stagedManifests to manifestOutputDir.get().asFile.toPath())
                        add(stagedResources to workerResourceDir.get().asFile.toPath())
                        if (diagnostics != null) add(checkNotNull(stagedDiagnostics) to diagnostics)
                    },
                )
            },
            cleanup = { attempt { deleteTree(stagingRoot) } },
        )
    }

    private fun writeService(
        schema: PortalServiceSchema,
        stubs: Path,
        dispatchers: Path,
        resources: Path,
    ) {
        val sources = PortalStubGenerator.generate(schema)
        sources.hostStub.writeTo(stubs)
        if (generateWorker.get()) {
            sources.workerDispatcher.writeTo(dispatchers)
            val type = schema.service
            val descriptor = resources.resolve("META-INF/mazewall/portal/${type.name}")
            Files.createDirectories(descriptor.parent)
            val dispatcherName = PortalGeneratedNames.dispatcherBinaryName(type)
            Files.writeString(descriptor, "$dispatcherName\n")
        }
    }

    private fun writeManifest(
        manifest: dev.mazewall.portal.PortalServiceManifest,
        resources: Path,
    ) {
        val file = resources.resolve("META-INF/mazewall/portal/services/${manifest.serviceId.value}")
        Files.createDirectories(file.parent)
        Files.writeString(
            file,
            dev.mazewall.portal.spi.PortalServiceManifestCodec
            .encode(manifest),
        )
    }

    @OptIn(MazewallInternal::class)
    private fun writeManifestIndex(
        registrations: List<PortalServiceRegistration>,
        resources: Path,
    ) {
        val index = resources.resolve("META-INF/mazewall/portal/services.index")
        Files.createDirectories(index.parent)
        Files.writeString(index, PortalServiceManifestCatalog.encodeIndex(registrations.map { it.serviceId }))
    }
}

internal object GeneratedOutputPublisher {
    fun publish(
        outputs: List<Pair<Path, Path>>,
        moveDirectory: (Path, Path) -> Unit = ::atomicMove,
        deleteDirectory: (Path) -> Unit = ::deleteTree,
    ) {
        val entries =
            outputs.map { (staged, destination) ->
                val normalizedDestination = destination.toAbsolutePath().normalize()
                requireNotNull(normalizedDestination.parent) {
                    "portal generated output directory must have a parent: $normalizedDestination"
                }
                PublishedOutput(
                    staged.toAbsolutePath().normalize(),
                    normalizedDestination,
                    normalizedDestination.resolveSibling(".${normalizedDestination.fileName}.backup-${UUID.randomUUID()}"),
                )
            }
        validateDisjointOutputs(entries)
        entries.forEach { entry -> Files.createDirectories(checkNotNull(entry.destination.parent)) }
        ResourceRetirement.runWithFailureRollback(
            action = {
                entries.forEach { entry ->
                    if (Files.exists(entry.destination, NOFOLLOW_LINKS)) {
                        moveDirectory(entry.destination, entry.backup)
                        entry.backedUp = true
                    }
                    moveDirectory(entry.staged, entry.destination)
                    entry.published = true
                }
            },
            rollback = {
                entries.asReversed().forEach { entry ->
                    attempt {
                        if (entry.published) deleteDirectory(entry.destination)
                        if (entry.backedUp && Files.exists(entry.backup, NOFOLLOW_LINKS)) moveDirectory(entry.backup, entry.destination)
                    }
                }
            },
        )
        val cleanup = ResourceRetirement()
        entries.forEach { entry ->
            if (entry.backedUp) cleanup.attempt { deleteDirectory(entry.backup) }
        }
        cleanup.finish()
    }

    private fun validateDisjointOutputs(entries: List<PublishedOutput>) {
        val canonical =
            entries.map { entry ->
                Triple(
                    canonicalizePath(entry.staged),
                    canonicalizePath(entry.destination),
                    canonicalizePath(entry.backup),
                )
            }
        for (i in entries.indices) {
            val (stagedI, destinationI, _) = canonical[i]
            for (j in i + 1 until entries.size) {
                val (stagedJ, destinationJ, _) = canonical[j]
                require(destinationI != destinationJ) {
                    "portal generated output directories must be distinct: ${entries[i].destination} vs ${entries[j].destination}"
                }
                require(!pathsOverlap(destinationI, destinationJ)) {
                    "portal generated output directories must not overlap: ${entries[i].destination} vs ${entries[j].destination}"
                }
                require(!pathsOverlap(stagedI, stagedJ)) {
                    "portal generated staging directories must not overlap: ${entries[i].staged} vs ${entries[j].staged}"
                }
            }
        }
        for (i in entries.indices) {
            val staged = canonical[i].first
            for (j in entries.indices) {
                val destination = canonical[j].second
                val backup = canonical[j].third
                require(!pathsOverlap(staged, destination) && !pathsOverlap(staged, backup)) {
                    "portal generated staging and destination directories must not overlap: ${entries[i].staged} vs ${entries[j].destination}"
                }
            }
        }
    }

    private fun canonicalizePath(path: Path): Path {
        val normalized = path.toAbsolutePath().normalize()
        var existing: Path? = normalized
        while (existing != null && !Files.exists(existing)) {
            existing = existing.parent
        }
        return if (existing == null) {
            normalized
        } else {
            existing.toRealPath().resolve(existing.relativize(normalized)).normalize()
        }
    }

    private fun pathsOverlap(
        left: Path,
        right: Path,
    ): Boolean = left.startsWith(right) || right.startsWith(left)

    private fun atomicMove(
        source: Path,
        destination: Path,
    ) {
        try {
            Files.move(source, destination, ATOMIC_MOVE)
        } catch (unsupported: AtomicMoveNotSupportedException) {
            throw IOException("portal generated outputs require atomic directory moves: $source -> $destination", unsupported)
        }
    }

    private class PublishedOutput(
        val staged: Path,
        val destination: Path,
        val backup: Path,
        var backedUp: Boolean = false,
        var published: Boolean = false,
    )
}

public class PortalCodegenPlugin : Plugin<Project> {
    override fun apply(project: Project) {
        configurePortalHostCallCheck(project)
        val groupCatalog = project.extensions.create("portalGroupCatalog", PortalGroupCatalogExtension::class.java)
        val extension =
            project.extensions.create(
                PortalCodegenConventionsExtension::class.java,
                "portalCodegen",
                DefaultPortalCodegenExtension::class.java,
                project,
            ) as DefaultPortalCodegenExtension
        extension.interfaces.convention(emptyList())
        extension.registrations.convention(emptyList())
        project.pluginManager.withPlugin("java") {
            if (!project.pluginManager.hasPlugin("org.jetbrains.kotlin.jvm")) {
                project.pluginManager.apply("org.jetbrains.kotlin.jvm")
            }
        }
        val generate =
            project.tasks.register("generatePortalStubs", GeneratePortalStubsTask::class.java) { task ->
                task.group = "codegen"
                task.description = "Generate process-portal host stubs and worker dispatchers"
                task.interfaceNames.set(extension.interfaces)
                task.registrations.set(extension.registrations)
                task.groupCatalogPackage.set(groupCatalog.packageName)
                task.groupCatalogManifests.from(groupCatalog.manifests)
                task.generateWorker.set(extension.workerSourceSet.map { it.isNotBlank() }.orElse(false))
                task.stubOutputDir.set(project.layout.buildDirectory.dir("generated/portal-stubs"))
                task.dispatcherOutputDir.set(project.layout.buildDirectory.dir("generated/portal-dispatchers"))
                task.manifestOutputDir.set(project.layout.buildDirectory.dir("generated/portal-manifests"))
                task.workerResourceDir.set(project.layout.buildDirectory.dir("generated/portal-worker-resources"))
                task.diagnosticOutputDir.set(project.layout.buildDirectory.dir("generated/portal-diagnostics"))
                project.configurations.findByName("compileClasspath")?.let { task.classpath.from(it) }
            }
        project.tasks.register("portalCheck", PortalCheckTask::class.java) { task ->
            task.group = "verification"
            task.description = "Validate configured portal contracts and generated worker metadata"
            task.dependsOn(generate)
        }
        val describe = project.tasks.register("portalDescribe", PortalDescribeTask::class.java) { task ->
            task.group = "help"
            task.description = "Describe configured portal service bindings without executing guest code"
            task.registrations.set(extension.registrations)
            task.schemaDescription.set(generate.flatMap { it.diagnosticOutputDir.file("schema.txt") })
        }
        configurePortalNativeWorkers(project, extension)
        project.pluginManager.withPlugin("org.jetbrains.kotlin.jvm") {
            configureKotlinPlugin(project, extension, generate, describe)
        }
    }

    private fun configureKotlinPlugin(
        project: Project,
        extension: DefaultPortalCodegenExtension,
        generate: org.gradle.api.tasks.TaskProvider<GeneratePortalStubsTask>,
        describe: org.gradle.api.tasks.TaskProvider<PortalDescribeTask>,
    ) {
            val kotlin = project.extensions.getByName("kotlin")

            val sourceSets =
                kotlin.javaClass.methods
                    .single { method -> method.name == "getSourceSets" && method.parameterCount == 0 }
                    .invoke(kotlin) as NamedDomainObjectContainer<*>
            val main = sourceSets.getByName("main")
            val kotlinSources =
                main.javaClass.methods
                    .single { method -> method.name == "getKotlin" && method.parameterCount == 0 }
                    .invoke(main) as SourceDirectorySet
            kotlinSources.srcDir(generate.map { task -> task.stubOutputDir })
            project.tasks.named("compileKotlin").configure { task -> task.dependsOn(generate) }
            val java = project.extensions.getByType(JavaPluginExtension::class.java)
            java.sourceSets
                .getByName("main")
                .resources
                .srcDir(generate.map { task -> task.manifestOutputDir })
            project.afterEvaluate {
                val conventional = extension.conventionsSelected
                val workerName = if (conventional) "portalWorker" else extension.workerSourceSet.orNull ?: return@afterEvaluate
                require(workerName.matches(Regex("[a-zA-Z][a-zA-Z0-9]*")) && workerName !in setOf("main", "test")) {
                    "portalCodegen.workerSourceSet must name a dedicated worker source set (not main or test)"
                }
                val worker = java.sourceSets.maybeCreate(workerName)
                val registrations =
                    if (conventional) {
                        require(extension.registrations.get().isEmpty() && !extension.workerSourceSet.isPresent) {
                            "portalCodegen.services cannot be combined with manual registrations or workerSourceSet"
                        }
                        val api = java.sourceSets.maybeCreate("portalApi")
                        val apiJar = configureSharedApi(project, api, java.sourceSets.getByName("main"), worker)
                        val artifactKey = "${project.name}-portal-worker"
                        val bindings = extension.services.map { spec -> spec.registration(artifactKey) }
                        generate.configure { task ->
                            task.registrations.set(bindings)
                            task.generateWorker.set(true)
                            task.classpath.setFrom(apiJar.flatMap { it.archiveFile }, api.compileClasspath)
                        }
                        describe.configure { task -> task.registrations.set(bindings) }
                        project.providers.provider { bindings }
                    } else {
                        extension.registrations
                    }
                val kotlinWorker = sourceSets.getByName(workerName)
                val workerSources = kotlinWorker.javaClass.methods
                    .single { method -> method.name == "getKotlin" && method.parameterCount == 0 }
                    .invoke(kotlinWorker) as SourceDirectorySet
                workerSources.srcDir(generate.map { task -> task.dispatcherOutputDir })
                worker.resources.srcDir(generate.map { task -> task.workerResourceDir })
                val workerJar = project.tasks.register("portalWorkerJar", Jar::class.java) { task ->
                    task.group = "build"
                    task.description = "Package guest implementations, generated dispatchers and worker descriptors"
                    task.archiveClassifier.set("portal-worker")
                    task.from(worker.output)
                }
                val workerBundle = project.tasks.register("portalWorkerBundle", PortalWorkerBundleTask::class.java) { task ->
                    task.group = "build"
                    task.description = "Package the curated portal worker runtime bundle"
                    task.workerJars.from(worker.runtimeClasspath.filter { file -> file.isFile && file.extension == "jar" })
                    // This is the plugin's declared portal-worker runtime, not the host application's classpath.
                    task.workerJars.from(
                        File(
                            PortalWorkerMain::class.java.protectionDomain.codeSource.location
                            .toURI(),
                        ),
                    )
                    task.workerJars.from(workerJar.flatMap { it.archiveFile })
                    task.archiveFile.set(project.layout.buildDirectory.file("libs/${project.name}-portal-worker.zip"))
                    task.digestFile.set(project.layout.buildDirectory.file("libs/${project.name}-portal-worker.zip.sha256"))
                    task.dependsOn(workerJar)
                }
                val publishWorkerArtifactMetadata =
                    project.tasks.register("publishPortalWorkerArtifactMetadata", PublishPortalWorkerArtifactMetadataTask::class.java) { task ->
                        task.group = "build"
                        task.description = "Publish host metadata for the verified portal worker bundle"
                        task.registrations.set(registrations)
                        task.archiveFile.set(workerBundle.flatMap { it.archiveFile })
                        task.digestFile.set(workerBundle.flatMap { it.digestFile })
                        task.outputDirectory.set(project.layout.buildDirectory.dir("generated/portal-worker-artifacts"))
                        task.dependsOn(workerBundle)
                    }
                java.sourceSets
                    .getByName("main")
                    .resources
                    .srcDir(publishWorkerArtifactMetadata.map { metadataTask -> metadataTask.outputDirectory })
                project.tasks.named("portalCheck", PortalCheckTask::class.java).configure { task ->
                    task.dependsOn(publishWorkerArtifactMetadata)
                    task.serviceIds.set(registrations.map { bindings -> bindings.map { it.serviceId } })
                    task.workerArchive.set(workerBundle.flatMap { it.archiveFile })
                    task.workerDigest.set(workerBundle.flatMap { it.digestFile })
                }
                project.tasks.named("check").configure { task -> task.dependsOn("portalCheck") }
                project.tasks.named("assemble").configure { task -> task.dependsOn(publishWorkerArtifactMetadata) }
            }
    }

    private fun configureSharedApi(
        project: Project,
        api: SourceSet,
        host: SourceSet,
        worker: SourceSet,
    ): org.gradle.api.tasks.TaskProvider<Jar> {
        val apiJar = project.tasks.register("portalApiJar", Jar::class.java) { task ->
            task.group = "build"
            task.description = "Package the shared Portal contracts and DTOs"
            task.archiveClassifier.set("portal-api")
            task.from(api.output)
        }
        listOf(host, worker).forEach { consumer ->
            project.dependencies.add(consumer.implementationConfigurationName, project.files(apiJar.flatMap { it.archiveFile }))
            listOf(
                consumer.implementationConfigurationName to api.implementationConfigurationName,
                consumer.compileOnlyConfigurationName to api.compileOnlyConfigurationName,
                consumer.runtimeOnlyConfigurationName to api.runtimeOnlyConfigurationName,
            ).forEach { (target, shared) ->
                project.configurations.getByName(target).extendsFrom(project.configurations.getByName(shared))
            }
        }
        return apiJar
    }
}

private fun deleteTree(path: Path) {
    if (Files.notExists(path, NOFOLLOW_LINKS)) return
    Files.walk(path).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
}
