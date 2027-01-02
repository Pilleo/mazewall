package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.JvmEffectSerializer
import dev.mazewall.sbob.core.internal.SinkSiteTierSerializer
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.Sha256
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Framework AOP/transaction proxy mechanism hint for advisory resilience reporting. */
@Serializable
public enum class ProxyModeHint {
    CGLIB_OR_UNKNOWN,
    JDK_INTERFACE,
    ASPECTJ,
}

/** Local resource-closing hygiene hint observed within a single method body. */
@Serializable
public enum class CloseHygieneHint {
    RETURNED_TO_CALLER,
    TRY_WITH_RESOURCES_OR_LOCAL_CLOSE,
    NO_LOCAL_CLOSE_FOUND,
}

/** Mechanism defining a statically discovered transaction boundary. */
@Serializable
public enum class TransactionKind {
    DECLARATIVE_SPRING,
    DECLARATIVE_JAKARTA,
    DECLARATIVE_JAVAX,
    DECLARATIVE_MICRONAUT,
    PROGRAMMATIC_TEMPLATE,
    PROGRAMMATIC_REACTIVE,
    PROGRAMMATIC_JDBC_MANUAL,
    PROGRAMMATIC_R2DBC,
    PROGRAMMATIC_JPA,
}

/** Advisory risk tag attached to a [TransactionBoundary]. */
@Serializable
public enum class TransactionRiskTag {
    EXTERNAL_NETWORK_IN_TX,
    DISK_IO_IN_TX,
    NESTED_REQUIRES_NEW_IN_TX,
    ASYNC_DISPATCH_IN_TX,
    READ_ONLY_WITH_WRITE_SINK,
    POTENTIAL_PROXY_BYPASS_SELF_INVOCATION,
    POTENTIAL_PROXY_BYPASS_PRIVATE_OR_FINAL,
    POTENTIAL_PROXY_BYPASS_NON_PUBLIC,
}

/** Category of concurrency or asynchronous dispatch site. */
@Serializable
public enum class ConcurrencyKind {
    RAW_THREAD,
    THREAD_BUILDER_PLATFORM,
    THREAD_BUILDER_VIRTUAL,
    EXECUTOR_FACTORY,
    THREAD_POOL_EXECUTOR,
    SCHEDULED_EXECUTOR,
    FORK_JOIN_POOL,
    COMPLETABLE_FUTURE_ASYNC,
    SPRING_ASYNC,
    SCHEDULED_TASK,
}

/** Advisory hygiene tag attached to a [ConcurrencySite]. */
@Serializable
public enum class ConcurrencyHygieneTag {
    UNBOUNDED_EXECUTOR,
    UNBOUNDED_QUEUE,
    VIRTUAL_THREAD_POOLING,
    DAEMON_UNSET,
    NAMED_THREAD_FACTORY_MISSING,
    DIRECT_THREAD_SPAWN,
}

/** Statically detected OS/IO resource-opening site with local close-hygiene hint. */
@Serializable
public data class ResourceSite(
    public val id: String,
    @Serializable(with = SinkSiteTierSerializer::class)
    public val tier: SinkSiteTier,
    public val callerMethod: String,
    public val calleeMethod: String,
    public val bytecodeIndex: Int,
    public val lineNumber: Int? = null,
    public val effects: List<
        @Serializable(with = JvmEffectSerializer::class)
        JvmEffect,
    > = emptyList(),
    public val closeHygiene: CloseHygieneHint,
    public val jarName: String? = null,
)

/** Statically detected declarative or programmatic transaction boundary. */
@Serializable
public data class TransactionBoundary(
    public val id: String,
    @Serializable(with = SinkSiteTierSerializer::class)
    public val tier: SinkSiteTier,
    public val method: String,
    public val kind: TransactionKind,
    public val readOnly: Boolean = false,
    public val propagation: String? = null,
    public val proxyMode: ProxyModeHint = ProxyModeHint.CGLIB_OR_UNKNOWN,
    public val riskTags: List<TransactionRiskTag> = emptyList(),
    public val propagatedEffects: List<
        @Serializable(with = JvmEffectSerializer::class)
        JvmEffect,
    > = emptyList(),
    public val jarName: String? = null,
    public val selfInvocationTargets: List<String> = emptyList(),
    public val sameEffectiveAttributes: Boolean? = null,
)

/** Statically detected thread, executor, async, or scheduled execution site. */
@Serializable
public data class ConcurrencySite(
    public val id: String,
    @Serializable(with = SinkSiteTierSerializer::class)
    public val tier: SinkSiteTier,
    public val callerMethod: String,
    public val calleeMethod: String,
    public val bytecodeIndex: Int,
    public val lineNumber: Int? = null,
    public val kind: ConcurrencyKind,
    public val hygieneTags: List<ConcurrencyHygieneTag> = emptyList(),
    public val jarName: String? = null,
)

/**
 * Advisory-only static resilience inventory capturing resource close hygiene, transaction boundaries,
 * and concurrency primitives.
 *
 * This model is never consumed by policy generation or runtime enforcement and strictly enforces
 * [policyEligibility] `== false`.
 */
@Serializable
public data class ResilienceInventory(
    public val schemaVersion: Int = CURRENT_SCHEMA_VERSION,
    public val policyEligibility: Boolean = false,
    public val jarName: String,
    public val profileName: String,
    public val canonicalContentSha256: String,
    public val proxyMode: ProxyModeHint = ProxyModeHint.CGLIB_OR_UNKNOWN,
    public val resourceSites: List<ResourceSite> = emptyList(),
    public val transactionBoundaries: List<TransactionBoundary> = emptyList(),
    public val concurrencySites: List<ConcurrencySite> = emptyList(),
    public val libraryInternalCountsByJar: Map<String, Int> = emptyMap(),
    public val blindSpots: List<String> = emptyList(),
) {
    init {
        require(!policyEligibility) {
            "ResilienceInventory is strictly advisory and must never set policyEligibility=true"
        }
    }

    /** Renders deterministic pretty-printed JSON. */
    public fun toJson(): String = PRETTY_JSON.encodeToString(serializer(), this)

    /** Renders a concise human-readable summary of the resilience inventory. */
    public fun toText(): String =
        buildString {
            appendLine("SBoB Resilience Inventory (schemaVersion=$schemaVersion, policyEligibility=$policyEligibility)")
            appendLine("  jarName: $jarName")
            appendLine("  profileName: $profileName")
            appendLine("  canonicalContentSha256: $canonicalContentSha256")
            appendLine("  proxyMode: ${proxyMode.name}")
            appendLine(
                "  counts: resources=${resourceSites.size}, transactions=${transactionBoundaries.size}, " +
                    "concurrency=${concurrencySites.size}, libraryInternalJars=${libraryInternalCountsByJar.size}",
            )
            appendTransactions(this)
            appendConcurrency(this)
            appendResources(this)
            appendLibraryCounts(this)
            appendBlindSpots(this)
        }

    private fun appendTransactions(sb: StringBuilder) {
        if (transactionBoundaries.isEmpty()) return
        sb.appendLine("Transactions:")
        for (tx in transactionBoundaries) {
            val tags = if (tx.riskTags.isEmpty()) "none" else tx.riskTags.joinToString(",") { it.name }
            sb.appendLine("  - [${tx.id}] ${tx.kind.name} ${tx.method} readOnly=${tx.readOnly} risks=$tags")
        }
    }

    private fun appendConcurrency(sb: StringBuilder) {
        if (concurrencySites.isEmpty()) return
        sb.appendLine("Concurrency:")
        for (site in concurrencySites) {
            val tags = if (site.hygieneTags.isEmpty()) "none" else site.hygieneTags.joinToString(",") { it.name }
            sb.appendLine("  - [${site.id}] ${site.kind.name} ${site.callerMethod} -> ${site.calleeMethod} tags=$tags")
        }
    }

    private fun appendResources(sb: StringBuilder) {
        if (resourceSites.isEmpty()) return
        sb.appendLine("Resources:")
        for (res in resourceSites) {
            sb.appendLine("  - [${res.id}] ${res.closeHygiene.name} ${res.callerMethod} -> ${res.calleeMethod}")
        }
    }

    private fun appendLibraryCounts(sb: StringBuilder) {
        if (libraryInternalCountsByJar.isEmpty()) return
        sb.appendLine("Library-internal counts by JAR:")
        for ((jar, count) in libraryInternalCountsByJar) {
            sb.appendLine("  - $jar: $count")
        }
    }

    private fun appendBlindSpots(sb: StringBuilder) {
        if (blindSpots.isEmpty()) return
        sb.appendLine("Blind spots:")
        for (spot in blindSpots) {
            sb.appendLine("  - $spot")
        }
    }

    public companion object {
        public const val CURRENT_SCHEMA_VERSION: Int = 1
        private const val SITE_ID_HEX_LENGTH: Int = 16

        private val PRETTY_JSON: Json =
            Json {
                prettyPrint = true
                encodeDefaults = true
                ignoreUnknownKeys = false
            }

        /** Decodes a [ResilienceInventory] from JSON, failing closed on unknown keys or `policyEligibility=true`. */
        public fun fromJson(json: String): ResilienceInventory = PRETTY_JSON.decodeFromString(serializer(), json)

        /** Computes a stable 16-hex-character SHA-256 site identifier using the canonical SBoB helper. */
        public fun computeSiteId(
            category: String,
            caller: String,
            callee: String,
            bytecodeIndex: Int,
        ): String =
            Sha256
                .hex("$category|$caller|$callee|$bytecodeIndex".toByteArray(StandardCharsets.UTF_8))
                .take(SITE_ID_HEX_LENGTH)
    }
}
