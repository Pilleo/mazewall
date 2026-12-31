package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.SealedCommandTemplate
import dev.mazewall.enforcer.api.SealedProcessSpawner
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.subprocess.ElfLinkage
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.syscall.Arch
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Host-side Zone 0 verifier and launcher for [SealedProcessSpawner].
 *
 * Acquires [ContainmentStateRegistry.withProcessReadLock] across host verification, helper startup,
 * `SEAL_CATALOG -> READY` verification, and [SealedSpawnerRegistry.registerOpen] so concurrent
 * [ProcessLockdown.install] calls linearize exact `spawnerChannelOpen` attestation.
 */
@OptIn(MazewallExperimental::class)
internal object SealedSpawnerLauncher {
    fun open(
        catalog: Map<String, SealedCommandTemplate>,
        maxConcurrentChildren: Int,
        explicitHelperClasspath: List<Path>,
        securityPolicy: SpawnerSecurityPolicy,
        engine: NativeEngine = LinuxNative.snapshot(),
        poller: SubprocessEpollPoller = SubprocessEpollPoller.shared(),
        landlockAbi: Int = dev.mazewall.enforcer.api.Platform.featureSnapshot.matrix.landlockAbiVersion,
        arch: Arch = Arch.current(),
    ): SealedProcessSpawner {
        val client =
            openClient(
                catalog = catalog,
                maxConcurrentChildren = maxConcurrentChildren,
                explicitHelperClasspath = explicitHelperClasspath,
                securityPolicy = securityPolicy,
                engine = engine,
                poller = poller,
                landlockAbi = landlockAbi,
                arch = arch,
            )
        return SealedProcessSpawner(client, catalog.keys)
    }

    private fun openClient(
        catalog: Map<String, SealedCommandTemplate>,
        maxConcurrentChildren: Int,
        explicitHelperClasspath: List<Path>,
        securityPolicy: SpawnerSecurityPolicy,
        engine: NativeEngine,
        poller: SubprocessEpollPoller,
        landlockAbi: Int,
        arch: Arch,
    ): SealedSpawnerClient =
        ContainmentStateRegistry.withProcessReadLock {
            ContainmentChildLaunch.requireUnfiltered("SealedProcessSpawner")
            val hostIdentity = readAndVerifyHostIdentity(securityPolicy)
            val javaHome = Path.of(System.getProperty("java.home")).toRealPath()
            val javaExecutable = javaHome.resolve("bin").resolve("java").toRealPath()
            val helperClasspath =
                SealedSpawnerClasspath.resolve(
                    explicitOverride = explicitHelperClasspath,
                    allowDirectoryEntries = securityPolicy.allowDirectoryClasspath,
                )
            verifyHelperEnvironmentImmutable(javaHome, javaExecutable, helperClasspath, hostIdentity, securityPolicy)
            val wireEntries = buildWireCatalog(catalog, hostIdentity, securityPolicy)
            val catalogSpecs = catalog.values.map { it.toHelperCeilingSpec() }
            val linkages = collectHelperAndCatalogLinkages(javaExecutable, catalogSpecs)
            launchAndSealHelper(
                launchRequest = SealedHelperLaunchRequest(javaExecutable, javaHome, helperClasspath, catalogSpecs, linkages),
                wireEntries = wireEntries,
                maxConcurrentChildren = maxConcurrentChildren,
                engine = engine,
                poller = poller,
                landlockAbi = landlockAbi,
                arch = arch,
            )
        }

    private fun readAndVerifyHostIdentity(securityPolicy: SpawnerSecurityPolicy): HostIdentity? {
        val needsIdentity =
            securityPolicy.verifyNoDangerousCapabilities ||
                securityPolicy.verifyImmutablePaths ||
                securityPolicy.verifyHelperClasspathImmutable
        if (!needsIdentity) return null
        val identity = ImmutablePathVerifier.readHostIdentity()
        if (securityPolicy.verifyNoDangerousCapabilities) {
            ImmutablePathVerifier.verifyHostCapabilities(identity)
        }
        return identity
    }

    private fun verifyHelperEnvironmentImmutable(
        javaHome: Path,
        javaExecutable: Path,
        helperClasspath: List<Path>,
        hostIdentity: HostIdentity?,
        securityPolicy: SpawnerSecurityPolicy,
    ) {
        if (!securityPolicy.verifyHelperClasspathImmutable) return
        val identity = requireNotNull(hostIdentity) { "HostIdentity required for helper classpath verification" }
        val _ = ImmutablePathVerifier.verifyImmutablePathTree(javaHome, identity, allowDirectory = true)
        val _ = ImmutablePathVerifier.verifyImmutablePathTree(javaExecutable, identity, allowDirectory = false)
        for (entry in helperClasspath) {
            val _ = ImmutablePathVerifier.verifyImmutablePathTree(entry, identity, allowDirectory = securityPolicy.allowDirectoryClasspath)
        }
    }

    private fun buildWireCatalog(
        catalog: Map<String, SealedCommandTemplate>,
        hostIdentity: HostIdentity?,
        securityPolicy: SpawnerSecurityPolicy,
    ): List<WireCatalogEntry> =
        catalog.entries.map { (entryId, template) ->
            val execId =
                if (securityPolicy.verifyImmutablePaths) {
                    ImmutablePathVerifier.verifyImmutablePathTree(template.executable, requireNotNull(hostIdentity), allowDirectory = false)
                } else {
                    ImmutablePathVerifier.captureFileIdentity(template.executable)
                }
            val extraIds =
                template.extraExecutables.associate { extra ->
                    val id =
                        if (securityPolicy.verifyImmutablePaths) {
                            ImmutablePathVerifier.verifyImmutablePathTree(extra, requireNotNull(hostIdentity), allowDirectory = false)
                        } else {
                            ImmutablePathVerifier.captureFileIdentity(extra)
                        }
                    extra.toString() to id
                }
            WireCatalogEntry.fromTemplate(entryId, template, execId, extraIds)
        }

    private fun collectHelperAndCatalogLinkages(
        javaExecutable: Path,
        catalogSpecs: List<ProcessSandboxSpec>,
    ): Map<Path, ElfLinkage> {
        val dummySpec = ProcessSandboxSpec(
            command = listOf(javaExecutable.toString()),
            workingDir = Path.of("/"),
            readOnlyPaths = emptySet(),
            readWritePaths = emptySet(),
            extraExecutables = emptySet(),
            environment = emptyMap(),
            options =
                dev.mazewall.enforcer.api.ProcessPolicyOptions(
                    includeSystemLibraries = true,
                    procAccess = dev.mazewall.enforcer.api.ProcAccess.NONE,
                    networkPolicy = dev.mazewall.enforcer.api.ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = dev.mazewall.enforcer.api.ProcessDegradedPolicy.STRICT,
                ),
            redirects =
                dev.mazewall.enforcer.api.ProcessRedirects(
                    stdinRedirect = java.lang.ProcessBuilder.Redirect.PIPE,
                    stdoutRedirect = java.lang.ProcessBuilder.Redirect.PIPE,
                    stderrRedirect = java.lang.ProcessBuilder.Redirect.PIPE,
                    redirectErrorStream = false,
                ),
        )
        val merged = LinkedHashMap<Path, ElfLinkage>()
        for (spec in listOf(dummySpec) + catalogSpecs) {
            merged.putAll(SubprocessLauncher.parseExecutableLinkages(spec))
        }
        return merged
    }

    private fun launchAndSealHelper(
        launchRequest: SealedHelperLaunchRequest,
        wireEntries: List<WireCatalogEntry>,
        maxConcurrentChildren: Int,
        engine: NativeEngine,
        poller: SubprocessEpollPoller,
        landlockAbi: Int,
        arch: Arch,
    ): SealedSpawnerClient {
        val hostPid = ProcessHandle.current().pid().toInt()
        val hostPgid = engine.process
            .getpgid(0)
            .getOrThrow("getpgid(0)")
            .toInt()
        val started =
            SealedHelperProcessPreparation.startSealedHelper(
                request = launchRequest,
                engine = engine,
                poller = poller,
                landlockAbi = landlockAbi,
                arch = arch,
            )
        val canaryPath = createCanaryOutsideCatalogGrants(launchRequest.catalogSpecs)
        val transport = SeqpacketSpawnerTransport(engine, started.controlSocket)
        val registered = AtomicBoolean(false)
        val client =
            SealedSpawnerClient(
                engine = engine,
                poller = poller,
                transport = transport,
                helperReaper = started.reaper,
                extraCloseAction = { started.stderrDrain.retire() },
                onClosed = {
                    if (registered.compareAndSet(true, false)) {
                        SealedSpawnerRegistry.unregisterOpen()
                    }
                },
            )
        return try {
            ResourceRetirement.runWithRollback(
                action = {
                    val ready =
                        client.sealCatalog(
                            SealedSpawnerRequest.SealCatalog(
                                hostPid = hostPid,
                                hostPgid = hostPgid,
                                maxConcurrentChildren = maxConcurrentChildren,
                                probeCanaryPath = canaryPath?.toString(),
                                entries = wireEntries,
                            ),
                        )
                    check(ready.helperPid.toLong() == started.reaper.pid && ready.landlockAbi >= 1) {
                        "Sealed helper attestation mismatch: ready=$ready, reaperPid=${started.reaper.pid}"
                    }
                    SealedSpawnerRegistry.registerOpen()
                    registered.set(true)
                    client
                },
                rollback = {
                    val helperStderr = started.stderrDrain.snapshot()
                    client.retire()
                    if (helperStderr.isNotBlank()) {
                        error("Sealed helper failed during startup:\n$helperStderr")
                    }
                },
            )
        } finally {
            deleteQuietly(canaryPath)
        }
    }

    private fun createCanaryOutsideCatalogGrants(catalogSpecs: List<ProcessSandboxSpec>): Path? {
        val perms = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        val canary = Files.createTempFile("mazewall-spawner-canary-", ".probe", perms).toRealPath()
        val granted =
            catalogSpecs.any { spec ->
                (spec.readOnlyPaths + spec.readWritePaths).any { canary.startsWith(it) }
            }
        if (granted) {
            deleteQuietly(canary)
            return null
        }
        Files.writeString(canary, "mazewall-canary")
        return canary
    }

    private fun deleteQuietly(path: Path?) {
        if (path == null) return
        try {
            Files.deleteIfExists(path)
        } catch (_: IOException) {
            // Ignore cleanup failure for temporary probe canary.
        }
    }
}
