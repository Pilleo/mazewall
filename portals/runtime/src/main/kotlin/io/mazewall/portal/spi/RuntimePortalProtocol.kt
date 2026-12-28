package io.mazewall.portal.spi

import io.mazewall.platform.lifecycle.MazewallInternal
import java.nio.file.Path

internal data class RuntimePortalLaunchSpec(
    val contractClassName: String,
    val implementationClassName: String,
    val schemaFingerprint: String,
    val guestClasspath: List<Path>,
    val pinnedReadOnlyPaths: Map<Path, FileIdentity> = emptyMap(),
)

/** Shared CLI arguments and strict validation rules for `Portals.isolate` runtime workers. */
@MazewallInternal
public object RuntimePortalProtocol {
    public const val RUNTIME_CONTRACT_ARG: String = "--runtime-contract"
    public const val RUNTIME_IMPL_ARG: String = "--runtime-impl"
    public const val RUNTIME_SCHEMA_FINGERPRINT_ARG: String = "--runtime-schema-fingerprint"
    private val FINGERPRINT_REGEX = Regex("^sha256:[0-9a-f]{64}$")

    public fun validateContractClassName(className: String) {
        RawPortalProtocol.validateHandlerClassName(className)
    }

    public fun validateImplementationClassName(className: String) {
        RawPortalProtocol.validateHandlerClassName(className)
    }

    public fun validateSchemaFingerprint(fingerprint: String) {
        require(FINGERPRINT_REGEX.matches(fingerprint)) {
            "invalid runtime portal schema fingerprint: $fingerprint"
        }
    }

    public fun runtimeManifestAttestationRecord(
        contractClassName: String,
        implementationClassName: String,
        schemaFingerprint: String,
    ): String {
        validateContractClassName(contractClassName)
        validateImplementationClassName(implementationClassName)
        require(contractClassName != implementationClassName) {
            "runtime portal implementationClassName must differ from contractClassName: $contractClassName"
        }
        validateSchemaFingerprint(schemaFingerprint)
        return "runtime-portal-v1\ncontract=$contractClassName\nimpl=$implementationClassName\nschema=$schemaFingerprint\n"
    }
}
