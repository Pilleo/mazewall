package io.mazewall.portal

import io.mazewall.platform.lifecycle.MazewallInternal

/**
 * Immutable generated description of one service relocated into a portal worker.
 *
 * The fields are names and identifiers rather than [Class] values so loading a
 * manifest cannot initialize or construct guest code in the broker JVM.
 */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
public data class PortalServiceManifest(
    val serviceId: PortalServiceId,
    val contractName: String,
    val implementationName: String,
    val dispatcherName: String,
    val schemaId: String,
    val isolationGroup: String,
    val instanceMode: PortalInstanceMode,
    val policyProfile: String,
    val workerArtifact: String,
) {
    init {
        requireJavaBinaryName(contractName, "contractName")
        requireJavaBinaryName(implementationName, "implementationName")
        requireJavaBinaryName(dispatcherName, "dispatcherName")
        require(contractName != implementationName) {
            "portal service ${serviceId.value} implementationName must differ from contractName"
        }
        requireManifestValue(schemaId, "schemaId")
        requireManifestValue(isolationGroup, "isolationGroup")
        requireManifestValue(policyProfile, "policyProfile")
        requireManifestValue(workerArtifact, "workerArtifact")
    }

    private fun requireJavaBinaryName(
        value: String,
        field: String,
    ) {
        require(value.matches(JAVA_BINARY_NAME)) {
            "portal service ${serviceId.value} $field must be a Java binary name: $value"
        }
    }

    private fun requireManifestValue(
        value: String,
        field: String,
    ) {
        require(value.isNotBlank() && '\n' !in value && '\r' !in value) {
            "portal service ${serviceId.value} $field must be non-blank single-line text"
        }
    }

    private companion object {
        val JAVA_BINARY_NAME: Regex = Regex("[A-Za-z_$][A-Za-z0-9_$]*(?:[.$][A-Za-z_$][A-Za-z0-9_$]*)*")
    }
}

/** Stable explicit selector for an intentional implementation of a contract. */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class PortalServiceId(
    public val value: String,
) {
    init {
        require(value.matches(SERVICE_ID)) { "portal service ID must be non-blank URL-safe text: $value" }
    }

    private companion object {
        val SERVICE_ID: Regex = Regex("[A-Za-z0-9][A-Za-z0-9._-]*")
    }
}

/** Defines whether worker loss can be followed by automatic capacity replacement. */
public enum class PortalInstanceMode {
    STATEFUL_SINGLETON,
    STATELESS,
}
