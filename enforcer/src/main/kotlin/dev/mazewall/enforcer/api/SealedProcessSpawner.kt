package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.subprocess.SealedSpawnerClient
import dev.mazewall.enforcer.subprocess.SealedSpawnerLauncher
import dev.mazewall.enforcer.subprocess.SpawnerSecurityPolicy
import org.jetbrains.annotations.ApiStatus
import java.io.IOException
import java.nio.file.Path

/**
 * Opt-in pre-lockdown binary-catalog spawner for [MazewallProcess] workloads on host JVMs locked
 * down with [ProcessLockdown.install] (`ProcessLockdown.Preset.MAZEWALL`).
 *
 * Must be opened **before** [ProcessLockdown.install]; concurrent/subsequent lockdown snapshots
 * record `spawnerChannelOpen = true` on [ProcessLockdown.Installation]. Because an attacker with
 * post-lockdown arbitrary code execution inside the host JVM could invoke this channel over its
 * open FD, the kernel blast radius equals the union of the registered [SealedCommandTemplate]s.
 */
@ApiStatus.Experimental
@MazewallExperimental
public class SealedProcessSpawner internal constructor(
    private val client: SealedSpawnerClient,
    catalogIds: Set<String>,
) : AutoCloseable {
    /** Immutable set of sealed catalog entry identifiers registered in this spawner. */
    public val catalogIds: Set<String> = catalogIds.toSet()

    /** `true` while the helper process and control channel remain alive and unpoisoned. */
    public val isOpen: Boolean
        get() = client.isOpen

    /** Spawns a sealed catalog entry expecting zero runtime [ArgSlot]s. */
    @Throws(IOException::class)
    public fun spawn(entryId: String): SandboxedProcess = spawn(entryId, emptyMap())

    /** Spawns the pre-sealed [entryId] supplying typed [BoundArg] values bound from [ArgSlot]s. */
    @Throws(IOException::class)
    public fun spawn(
        entryId: String,
        vararg args: ArgSlot.BoundArg,
    ): SandboxedProcess {
        val values = LinkedHashMap<String, String>(args.size)
        for (arg in args) {
            require(values.put(arg.slotName, arg.rawValue) == null) {
                "Duplicate BoundArg for slot '${arg.slotName}'"
            }
        }
        return client.spawn(entryId, values)
    }

    /** Spawns the pre-sealed [entryId] supplying exact runtime [slotValues]. */
    @Throws(IOException::class)
    public fun spawn(
        entryId: String,
        slotValues: Map<String, String>,
    ): SandboxedProcess = client.spawn(entryId, slotValues.toMap())

    /** Shuts down the sealed helper process and terminates any remaining child processes. */
    override fun close() {
        client.retire()
    }

    /** Creates a [Builder] for configuring an immutable [SealedProcessSpawner] catalog. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public companion object {
        private val ENTRY_ID_REGEX = Regex("^[A-Za-z0-9._-]{1,64}$")
        private const val DEFAULT_MAX_CONCURRENT_CHILDREN = 16
        private const val MAX_CONCURRENT_CHILDREN_CAP = 256

        @JvmStatic
        public fun builder(): Builder = Builder()
    }

    /** Fluent builder registering immutable [SealedCommandTemplate] catalog entries before `open()`. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class Builder internal constructor() {
        private val catalog = LinkedHashMap<String, SealedCommandTemplate>()
        private var maxConcurrentChildren: Int = DEFAULT_MAX_CONCURRENT_CHILDREN
        private var explicitHelperClasspath: List<Path> = emptyList()

        /** Registers [template] under unique catalog key [entryId]. */
        public fun register(
            entryId: String,
            template: SealedCommandTemplate,
        ): Builder =
            apply {
                require(ENTRY_ID_REGEX.matches(entryId)) {
                    "Catalog entryId must match [A-Za-z0-9._-]{1,64}: '$entryId'"
                }
                require(!catalog.containsKey(entryId)) {
                    "Duplicate catalog entryId: '$entryId'"
                }
                catalog[entryId] = template
            }

        /** Caps concurrently running child processes managed by the helper (default 16, max 256). */
        public fun maxConcurrentChildren(limit: Int): Builder =
            apply {
                require(limit in 1..MAX_CONCURRENT_CHILDREN_CAP) {
                    "maxConcurrentChildren ($limit) must be in 1..$MAX_CONCURRENT_CHILDREN_CAP"
                }
                this.maxConcurrentChildren = limit
            }

        /**
         * Overrides helper classpath discovery when running from nested fat-JAR archives (`jar:nested:...`)
         * where `ProtectionDomain.codeSource.location` does not map directly to host filesystem JARs.
         */
        public fun helperClasspath(entries: List<Path>): Builder =
            apply {
                this.explicitHelperClasspath = entries.toList()
            }

        /**
         * Verifies host capabilities and immutable binary trees, spawns and seals the helper
         * before Tier 1 lockdown, and returns the live [SealedProcessSpawner].
         */
        @Throws(IOException::class)
        public fun open(): SealedProcessSpawner = openWithPolicy(SpawnerSecurityPolicy.STRICT)

        @Throws(IOException::class)
        internal fun openWithPolicy(securityPolicy: SpawnerSecurityPolicy): SealedProcessSpawner {
            require(catalog.isNotEmpty()) { "SealedProcessSpawner catalog must contain at least one entry" }
            return SealedSpawnerLauncher.open(
                catalog = catalog.toMap(),
                maxConcurrentChildren = maxConcurrentChildren,
                explicitHelperClasspath = explicitHelperClasspath,
                securityPolicy = securityPolicy,
            )
        }
    }
}
