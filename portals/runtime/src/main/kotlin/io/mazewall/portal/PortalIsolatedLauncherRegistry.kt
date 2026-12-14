package io.mazewall.portal

import java.nio.file.Path
import java.time.Duration

internal data class PortalIsolatedLauncherEntry(
    val profile: String,
    val workerArtifact: String,
    val isolationGroup: String,
    val classpath: List<Path>,
    val workerBundle: Path,
    val maxHeapBytes: Long,
    val workerProfile: PortalWorkerProfile,
    val startupTimeoutMs: Long,
) {
    val resourceContract: PortalIsolatedResourceContract = PortalIsolatedResourceContract.from(workerProfile)
}

private data class PortalIsolatedBrokerIdentity(
    val uid: Long,
    val gid: Long,
)

private data class PortalIsolatedWorkerCredentialRange(
    val uidStart: Long,
    val gidStart: Long,
    val count: Int,
)

private data class PortalIsolatedLauncherTools(
    val java: Path,
    val unshare: Path,
    val setpriv: Path,
)

internal class PortalIsolatedLauncherRegistry private constructor(
    val socketPath: Path,
    private val broker: PortalIsolatedBrokerIdentity,
    private val workerCredentials: PortalIsolatedWorkerCredentialRange,
    private val tools: PortalIsolatedLauncherTools,
    val cgroupRoot: Path?,
    entries: List<PortalIsolatedLauncherEntry>,
) {
    val brokerUid: Long get() = broker.uid
    val brokerGid: Long get() = broker.gid
    val workerUidStart: Long get() = workerCredentials.uidStart
    val workerGidStart: Long get() = workerCredentials.gidStart
    val credentialCount: Int get() = workerCredentials.count
    val javaPath: Path get() = tools.java
    val unsharePath: Path get() = tools.unshare
    val setprivPath: Path get() = tools.setpriv
    val entries: List<PortalIsolatedLauncherEntry> = java.util.List.copyOf(entries)
    val workerUidEndInclusive: Long = workerUidStart + credentialCount - 1
    val workerGidEndInclusive: Long = workerGidStart + credentialCount - 1

    private val entriesBySelector =
        this.entries.associateBy { Triple(it.profile, it.workerArtifact, it.isolationGroup) }.also {
            require(it.size == this.entries.size) { "duplicate isolated launcher selector" }
        }

    fun requireEntry(
        profile: String,
        workerArtifact: String,
        isolationGroup: String,
    ): PortalIsolatedLauncherEntry =
        requireNotNull(entriesBySelector[Triple(profile, workerArtifact, isolationGroup)]) {
            "isolated launcher selector is not registered"
        }

    fun encode(): ByteArray =
        buildString {
            appendLine("format=1")
            appendLine("socket=$socketPath")
            appendLine("brokerUid=$brokerUid")
            appendLine("brokerGid=$brokerGid")
            appendLine("workerUidStart=$workerUidStart")
            appendLine("workerGidStart=$workerGidStart")
            appendLine("credentialCount=$credentialCount")
            appendLine("java=$javaPath")
            appendLine("unshare=$unsharePath")
            appendLine("setpriv=$setprivPath")
            appendLine("cgroupRoot=${cgroupRoot ?: "none"}")
            entriesBySelector.values
                .sortedWith(compareBy({ it.profile }, { it.workerArtifact }, { it.isolationGroup }))
                .forEach { entry ->
                    appendLine()
                    appendLine("entry=${entry.profile}|${entry.workerArtifact}|${entry.isolationGroup}")
                    entry.classpath.forEach { appendLine("classpath=$it") }
                    appendLine("workerBundle=${entry.workerBundle}")
                    appendLine("maxHeapBytes=${entry.maxHeapBytes}")
                    appendLine("memoryMaxBytes=${entry.workerProfile.memoryMaxBytes ?: "none"}")
                    appendLine(
                        "cpuQuotaMicros=${entry.workerProfile.cpuLimit
                        ?.quota
                        ?.toNanos()
                        ?.div(NANOS_PER_MICROSECOND) ?: "none"}",
                    )
                    appendLine(
                        "cpuPeriodMicros=${entry.workerProfile.cpuLimit
                        ?.period
                        ?.toNanos()
                        ?.div(NANOS_PER_MICROSECOND) ?: "none"}",
                    )
                    appendLine("maxTasks=${entry.workerProfile.maxTasks ?: "none"}")
                    appendLine("maxOpenFiles=${entry.workerProfile.resources.maxOpenFiles ?: "none"}")
                    entry.workerProfile.resources.blockIo
                        .sortedWith(compareBy({ it.major }, { it.minor }))
                        .forEach { limit ->
                            appendLine(
                                "blockIo=${limit.major}:${limit.minor}|" +
                                    "${limit.readBytesPerSecond ?: "none"}|" +
                                    "${limit.writeBytesPerSecond ?: "none"}|" +
                                    "${limit.readOperationsPerSecond ?: "none"}|" +
                                    "${limit.writeOperationsPerSecond ?: "none"}",
                            )
                        }
                    appendLine("startupTimeoutMs=${entry.startupTimeoutMs}")
                }
        }.toByteArray(Charsets.UTF_8)

    companion object {
        private val SELECTOR = Regex("[a-z0-9][a-z0-9._-]{0,63}")
        private val DIGEST = Regex("[0-9a-f]{64}")
        private const val MAX_BYTES = 64 * 1024
        private const val MAX_ENTRIES = 128
        private const val MAX_CLASSPATH_ENTRIES = 64
        private const val MAX_CREDENTIALS = 1_024L
        private const val MAX_STARTUP_TIMEOUT_MS = 600_000L
        private const val NANOS_PER_MICROSECOND = 1_000L
        private const val DEFAULT_HEAP_BYTES = 64L * 1024L * 1024L
        private const val MIN_REGISTRY_BLOCKS = 2
        private const val MIN_ENTRY_LINES = 10
        private const val MIN_ENTRY_RESOURCE_FIELDS = 8
        private const val ENTRY_FIXED_FIELD_COUNT = 7
        private const val SELECTOR_FIELD_COUNT = 3
        private const val BLOCK_IO_FIELD_COUNT = 5
        private const val BLOCK_DEVICE_FIELD_COUNT = 2
        private const val ASCII_LF = 10
        private const val ASCII_PRINTABLE_MIN = 32
        private const val ASCII_PRINTABLE_MAX = 126

        fun decode(bytes: ByteArray): PortalIsolatedLauncherRegistry {
            require(bytes.isNotEmpty() && bytes.size <= MAX_BYTES) { "invalid isolated launcher registry size" }
            require(bytes.all { it == ASCII_LF.toByte() || it in ASCII_PRINTABLE_MIN.toByte()..ASCII_PRINTABLE_MAX.toByte() }) {
                "isolated launcher registry must be printable ASCII with LF"
            }
            val text = bytes.toString(Charsets.UTF_8)
            require(!text.startsWith('\n') && text.endsWith('\n') && "\n\n\n" !in text) {
                "noncanonical isolated launcher registry spacing"
            }
            val blocks = text.removeSuffix("\n").split("\n\n")
            require(blocks.size in MIN_REGISTRY_BLOCKS..MAX_ENTRIES + 1) { "isolated launcher registry requires entries" }
            val header = blocks.first().split('\n')
            val headerKeys =
                listOf(
                    "format",
                    "socket",
                    "brokerUid",
                    "brokerGid",
                    "workerUidStart",
                    "workerGidStart",
                    "credentialCount",
                    "java",
                    "unshare",
                    "setpriv",
                    "cgroupRoot",
                )
            require(header.size == headerKeys.size) { "invalid isolated launcher header" }
            val values = fields(header, headerKeys)
            require(values.getValue("format") == "1") { "unsupported isolated launcher registry format" }
            val entries = blocks.drop(1).map(::decodeEntry)
            val workerRange =
                PortalIsolatedWorkerCredentialRange(
                    uidStart = unsigned(values.getValue("workerUidStart"), allowZero = false, "workerUidStart"),
                    gidStart = unsigned(values.getValue("workerGidStart"), allowZero = false, "workerGidStart"),
                    count =
                        unsigned(values.getValue("credentialCount"), allowZero = false, "credentialCount")
                            .also { require(it <= MAX_CREDENTIALS) { "isolated launcher credential range exceeds bound" } }
                            .toInt(),
                )
            val registry =
                PortalIsolatedLauncherRegistry(
                    socketPath = absolute(values.getValue("socket"), "socket"),
                    broker =
                        PortalIsolatedBrokerIdentity(
                            unsigned(values.getValue("brokerUid"), allowZero = true, "brokerUid"),
                            unsigned(values.getValue("brokerGid"), allowZero = true, "brokerGid"),
                        ),
                    workerCredentials = workerRange,
                    tools =
                        PortalIsolatedLauncherTools(
                            absolute(values.getValue("java"), "java"),
                            absolute(values.getValue("unshare"), "unshare"),
                            absolute(values.getValue("setpriv"), "setpriv"),
                        ),
                    cgroupRoot = values.getValue("cgroupRoot").takeUnless { it == "none" }?.let { absolute(it, "cgroupRoot") },
                    entries = entries,
                )
            require(registry.encode().contentEquals(bytes)) { "noncanonical isolated launcher registry" }
            require(
                registry.workerUidEndInclusive <= Int.MAX_VALUE &&
                    registry.workerGidEndInclusive <= Int.MAX_VALUE,
            ) { "isolated launcher credential range overflows Linux identity" }
            return registry
        }

        private fun decodeEntry(block: String): PortalIsolatedLauncherEntry {
            val lines = block.split('\n')
            require(lines.size >= MIN_ENTRY_LINES) { "invalid isolated launcher entry" }
            require(lines.first().startsWith("entry=")) { "missing isolated launcher selector" }
            val selector = lines.first().removePrefix("entry=").split('|')
            require(selector.size == SELECTOR_FIELD_COUNT) { "invalid isolated launcher selector" }
            val (profileName, artifactDigest, isolationGroup) = selector
            require(
                profileName.matches(SELECTOR) &&
                    artifactDigest.matches(DIGEST) &&
                    isolationGroup.matches(SELECTOR),
            ) { "invalid isolated launcher selector" }
            val classpathLines = lines.drop(1).takeWhile { it.startsWith("classpath=") }
            require(classpathLines.size in 1..MAX_CLASSPATH_ENTRIES) { "invalid isolated launcher classpath" }
            val tail = lines.drop(1 + classpathLines.size)
            require(tail.size >= MIN_ENTRY_RESOURCE_FIELDS) { "invalid isolated launcher resource fields" }
            val fixed = fields(tail.take(ENTRY_FIXED_FIELD_COUNT), listOf("workerBundle", "maxHeapBytes", "memoryMaxBytes", "cpuQuotaMicros", "cpuPeriodMicros", "maxTasks", "maxOpenFiles"))
            require(tail.last().startsWith("startupTimeoutMs=")) { "invalid isolated launcher startup timeout field" }
            val blockIo = tail.drop(ENTRY_FIXED_FIELD_COUNT).dropLast(1).map(::decodeBlockIo)
            val heap = unsigned(fixed.getValue("maxHeapBytes"), allowZero = false, "maxHeapBytes")
            val memory = optionalUnsigned(fixed.getValue("memoryMaxBytes"), "memoryMaxBytes")
            val quota = optionalUnsigned(fixed.getValue("cpuQuotaMicros"), "cpuQuotaMicros")
            val period = optionalUnsigned(fixed.getValue("cpuPeriodMicros"), "cpuPeriodMicros")
            require((quota == null) == (period == null)) { "isolated launcher CPU quota and period must be configured together" }
            val maxTasks = optionalInt(fixed.getValue("maxTasks"), "maxTasks")
            val maxOpenFiles = optionalInt(fixed.getValue("maxOpenFiles"), "maxOpenFiles")
            val timeout = unsigned(tail.last().removePrefix("startupTimeoutMs="), allowZero = false, "startupTimeoutMs")
            require(timeout <= MAX_STARTUP_TIMEOUT_MS) { "isolated launcher startup timeout exceeds bound" }
            val profile =
                PortalWorkerProfile(
                    maxHeapBytes = if (memory == null) null else heap,
                    memoryMaxBytes = memory,
                    cpuLimit =
                        quota?.let {
                            PortalCpuLimit(
                                Duration.ofNanos(Math.multiplyExact(it, NANOS_PER_MICROSECOND)),
                                Duration.ofNanos(Math.multiplyExact(checkNotNull(period), NANOS_PER_MICROSECOND)),
                            )
                        },
                    maxTasks = maxTasks,
                    resources = PortalWorkerResourceLimits.of(maxOpenFiles, blockIo),
                )
            require(memory != null || heap == DEFAULT_HEAP_BYTES) {
                "isolated launcher heap without a memory cgroup must use the Portal default"
            }
            return PortalIsolatedLauncherEntry(
                profile = profileName,
                workerArtifact = artifactDigest,
                isolationGroup = isolationGroup,
                classpath = classpathLines.map { absolute(it.removePrefix("classpath="), "classpath") },
                workerBundle = absolute(fixed.getValue("workerBundle"), "workerBundle"),
                maxHeapBytes = heap,
                workerProfile = profile,
                startupTimeoutMs = timeout,
            )
        }

        private fun decodeBlockIo(line: String): PortalBlockIoLimit {
            require(line.startsWith("blockIo=")) { "invalid isolated launcher block I/O field" }
            val parts = line.removePrefix("blockIo=").split('|')
            require(parts.size == BLOCK_IO_FIELD_COUNT) { "invalid isolated launcher block I/O field" }
            val fields = parts.iterator()
            val deviceRaw = fields.next()
            val readBytes = fields.next()
            val writeBytes = fields.next()
            val readOperations = fields.next()
            val writeOperations = fields.next()
            val device = deviceRaw.split(':')
            require(device.size == BLOCK_DEVICE_FIELD_COUNT) { "invalid isolated launcher block I/O device" }
            val (major, minor) = device
            return PortalBlockIoLimit(
                major = canonicalInt(major, "blockIo.major"),
                minor = canonicalInt(minor, "blockIo.minor", allowZero = true),
                readBytesPerSecond = optionalUnsigned(readBytes, "blockIo.rbps"),
                writeBytesPerSecond = optionalUnsigned(writeBytes, "blockIo.wbps"),
                readOperationsPerSecond = optionalInt(readOperations, "blockIo.riops"),
                writeOperationsPerSecond = optionalInt(writeOperations, "blockIo.wiops"),
            )
        }

        private fun optionalUnsigned(
            raw: String,
            field: String,
        ): Long? = raw.takeUnless { it == "none" }?.let { unsigned(it, allowZero = false, field) }

        private fun optionalInt(
            raw: String,
            field: String,
        ): Int? = raw.takeUnless { it == "none" }?.let { canonicalInt(it, field) }

        private fun canonicalInt(
            raw: String,
            field: String,
            allowZero: Boolean = false,
        ): Int {
            val value = unsigned(raw, allowZero, field)
            require(value <= Int.MAX_VALUE) { "isolated launcher $field exceeds integer range" }
            return value.toInt()
        }

        private fun fields(
            lines: List<String>,
            keys: List<String>,
        ): Map<String, String> {
            require(lines.size == keys.size) { "invalid isolated launcher fields" }
            return lines.zip(keys).associate { (line, key) ->
                require(line.startsWith("$key=")) { "invalid isolated launcher field $key" }
                key to line.removePrefix("$key=")
            }
        }

        private fun absolute(
            raw: String,
            field: String,
        ): Path =
            Path.of(raw).also {
                require(raw.isNotEmpty() && it.isAbsolute && it.normalize() == it) {
                    "isolated launcher $field must be an absolute normalized path"
                }
            }

        private fun unsigned(
            raw: String,
            allowZero: Boolean,
            field: String,
        ): Long {
            val value = requireNotNull(raw.toLongOrNull()) { "invalid isolated launcher $field" }
            require(value.toString() == raw && (value > 0 || (allowZero && value == 0L))) {
                "noncanonical isolated launcher $field"
            }
            return value
        }
    }
}
