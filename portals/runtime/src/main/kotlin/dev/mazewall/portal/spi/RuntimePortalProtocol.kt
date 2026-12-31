package dev.mazewall.portal.spi

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.nio.file.Path

internal data class RuntimePortalLaunchSpec(
    val contractClassName: String,
    val implementationClassName: String,
    val schemaFingerprint: String,
    val guestClasspath: List<Path>,
    val pinnedReadOnlyPaths: Map<Path, FileIdentity> = emptyMap(),
    val typeAdapterClassNames: List<String> = emptyList(),
)

/** Shared CLI arguments and strict validation rules for `Portals.isolate` runtime workers. */
@MazewallInternal
public object RuntimePortalProtocol {
    public const val RUNTIME_CONTRACT_ARG: String = "--runtime-contract"
    public const val RUNTIME_IMPL_ARG: String = "--runtime-impl"
    public const val RUNTIME_SCHEMA_FINGERPRINT_ARG: String = "--runtime-schema-fingerprint"
    public const val RUNTIME_TYPE_ADAPTER_ARG: String = "--runtime-type-adapter"
    public const val MAX_TYPE_ADAPTERS: Int = 64
    private val FINGERPRINT_REGEX = Regex("^sha256:[0-9a-f]{64}$")

    public fun validateContractClassName(className: String) {
        RawPortalProtocol.validateHandlerClassName(className)
    }

    public fun validateImplementationClassName(className: String) {
        RawPortalProtocol.validateHandlerClassName(className)
    }

    public fun validateTypeAdapterClassName(className: String) {
        RawPortalProtocol.validateHandlerClassName(className)
    }

    public fun validateSchemaFingerprint(fingerprint: String) {
        require(FINGERPRINT_REGEX.matches(fingerprint)) {
            "invalid runtime portal schema fingerprint: $fingerprint"
        }
    }

    @JvmOverloads
    public fun runtimeManifestAttestationRecord(
        contractClassName: String,
        implementationClassName: String,
        schemaFingerprint: String,
        typeAdapterClassNames: List<String> = emptyList(),
    ): String {
        validateContractClassName(contractClassName)
        validateImplementationClassName(implementationClassName)
        require(contractClassName != implementationClassName) {
            "runtime portal implementationClassName must differ from contractClassName: $contractClassName"
        }
        validateSchemaFingerprint(schemaFingerprint)
        require(typeAdapterClassNames.size <= MAX_TYPE_ADAPTERS) {
            "runtime portal type adapter count exceeds $MAX_TYPE_ADAPTERS: ${typeAdapterClassNames.size}"
        }
        val seen = HashSet<String>(typeAdapterClassNames.size)
        for (adapterClass in typeAdapterClassNames) {
            validateTypeAdapterClassName(adapterClass)
            require(seen.add(adapterClass)) {
                "duplicate runtime portal type adapter class: $adapterClass"
            }
        }
        return buildString {
            append("runtime-portal-v1\n")
            append("contract=").append(contractClassName).append('\n')
            append("impl=").append(implementationClassName).append('\n')
            append("schema=").append(schemaFingerprint).append('\n')
            for (adapterClass in typeAdapterClassNames) {
                append("adapter=").append(adapterClass).append('\n')
            }
        }
    }
}
