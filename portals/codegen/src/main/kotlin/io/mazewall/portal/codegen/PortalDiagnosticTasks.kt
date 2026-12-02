package io.mazewall.portal.codegen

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

/** Completion marker for portal generation and configured worker-artifact validation. */
@DisableCachingByDefault(because = "The task is only a dependency-driven validation marker.")
public open class PortalCheckTask : DefaultTask() {
    @TaskAction
    public fun verify() {
        // Dependencies perform validation without loading or constructing guest code.
    }
}

/** Prints stable configured service metadata without executing worker code. */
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
