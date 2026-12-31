package dev.mazewall.portal.codegen

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalWorkerArtifact
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import dev.mazewall.portal.worker.verifyGeneratedWorkerConfiguration
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.work.DisableCachingByDefault
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

/** Validates configured service bindings against the same bundle used at launch. */
@MazewallInternal
@DisableCachingByDefault(because = "The task reports validation failures and has no reusable outputs.")
public open class PortalCheckTask : DefaultTask() {
    @get:Input
    public val serviceIds: ListProperty<String> = project.objects.listProperty(String::class.java).convention(emptyList())

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    public val workerArchive: RegularFileProperty = project.objects.fileProperty()

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    public val workerDigest: RegularFileProperty = project.objects.fileProperty()

    @TaskAction
    @OptIn(MazewallInternal::class)
    public fun verify() {
        val configured = serviceIds.get()
        if (configured.isEmpty()) return
        val duplicates =
            configured
                .groupingBy { it }
                .eachCount()
                .filterValues { it > 1 }
                .keys
                .sorted()
        require(duplicates.isEmpty()) { "portalCheck has duplicate service IDs: ${duplicates.joinToString()}" }
        val archive = workerArchive.orNull
        val digestFile = workerDigest.orNull
        val missing = buildList {
            if (archive == null) add("workerArchive")
            if (digestFile == null) add("workerDigest")
        }
        check(missing.isEmpty()) { "portalCheck requires bundle inputs: ${missing.joinToString()}" }
        val digest = readWorkerBundleDigest(checkNotNull(digestFile).asFile.toPath())
        val scratch =
            Files.createTempDirectory(
                "mazewall-portal-preflight-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")),
            )
        AutoCloseable { check(scratch.toFile().deleteRecursively()) { "failed to retire portal preflight directory $scratch" } }.use { _ ->
            val bundle = WorkerBundleMaterializer.materialize(PortalWorkerArtifact(checkNotNull(archive).asFile.toPath(), digest), scratch)
            val classpath = bundle.classpath.map { it.toUri().toURL() }.toTypedArray()
            URLClassLoader(classpath, ClassLoader.getPlatformClassLoader()).use { loader ->
                verifyGeneratedWorkerConfiguration(loader, configured.toSet())
            }
        }
    }
}

/** Prints stable configured service metadata without executing worker code. */
@MazewallInternal
@DisableCachingByDefault(because = "The task writes diagnostic output rather than reusable artifacts.")
public abstract class PortalDescribeTask : DefaultTask() {
    @get:Input
    public abstract val registrations: ListProperty<PortalServiceRegistration>

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.NONE)
    public abstract val schemaDescription: RegularFileProperty

    @TaskAction
    public fun describe() {
        registrations
            .get()
            .sortedBy { it.serviceId }
            .forEach { registration ->
                logger.lifecycle(
                    "portal service=${registration.serviceId} contract=${registration.contractName} " +
                        "implementation=${registration.implementationName} group=${registration.isolationGroup} " +
                        "mode=${registration.instanceMode} profile=${registration.policyProfile} " +
                        "workerBundle=${registration.workerArtifact} runtimeLimits=unresolved",
                )
            }
        schemaDescription.orNull?.asFile?.forEachLine { line -> logger.lifecycle(line) }
    }
}
