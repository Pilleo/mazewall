package dev.mazewall.enforcer.internal.artifact

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.TcpPortPolicy
import dev.mazewall.enforcer.api.hasWorkerFilesystemIntent
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall

/** The schema encodes the existing definition; compilation remains the canonical BPF pipeline. */
internal object CanonicalPolicyJson {
    private const val VERSION = 1
    private const val MAX_ACTION_DATA = 65_535
    private const val MAX_PORT = 65_535
    private const val MAX_REGEX_COUNT = 64
    private const val MAX_REGEX_PATTERN_CHARS = 512
    private val ROOT_REQUIRED = setOf("formatVersion", "scope", "runtime", "defaultAction", "syscalls", "arguments", "filesystem", "diagnostics")
    private val ROOT_OPTIONAL = setOf("network")
    private val FS_REQUIRED = setOf("kind", "read", "write")
    private val FS_OPTIONAL = setOf("execute")

    private fun runtimeName(allowMmapExec: Boolean): String = if (allowMmapExec) "HOTSPOT_JIT" else "NATIVE_IMAGE"

    private fun scopeName(artifact: CanonicalPolicyArtifact): String =
        when (artifact) {
            is CanonicalPolicyArtifact.Worker -> "WORKER"
            is CanonicalPolicyArtifact.Process -> "PROCESS"
        }

    fun encode(artifact: CanonicalPolicyArtifact): String = toJsonObject(artifact).toJson()

    fun toJsonObject(artifact: CanonicalPolicyArtifact): ArtifactJson.Obj {
        val policy = artifact.definition
        require(
            policy.enforceFilesystemLandlock ||
                (policy.allowedFsReadPaths.isEmpty() && policy.allowedFsWritePaths.isEmpty() && policy.allowedFsExecutePaths.isEmpty()),
        ) {
            "Disabled filesystem enforcement cannot carry grants"
        }
        return buildArtifactJsonObject {
            put("formatVersion", VERSION)
            put("scope", scopeName(artifact))
            put("runtime", runtimeName(policy.allowMmapExec))
            put("defaultAction", encodeAction(policy.defaultAction))
            put(
                "syscalls",
                ArtifactJson.Arr(
                    policy.syscallActions.entries.sortedBy { it.key.name }.map { (syscall, action) ->
                        buildArtifactJsonObject {
                            put("name", syscall.name)
                            put("action", encodeAction(action))
                        }
                    },
                ),
            )
            put(
                "arguments",
                buildArtifactJsonObject {
                    put("executableMappings", policy.allowMmapExec)
                    put("nonThreadClone", policy.allowNonThreadClone)
                    put("unsafePrctl", policy.allowUnsafePrctl)
                    put("cetLock", policy.lockIntelCet)
                },
            )
            put(
                "filesystem",
                buildArtifactJsonObject {
                    put(
                        "kind",
                        when {
                            !policy.enforceFilesystemLandlock -> "UNRESTRICTED"
                            policy.allowedFsReadPaths.isEmpty() && policy.allowedFsWritePaths.isEmpty() && policy.allowedFsExecutePaths.isEmpty() -> "DENY_ALL"
                            else -> "ALLOW_RESOURCES"
                        },
                    )
                    put("read", strings(policy.allowedFsReadPaths.map { it.value }.sorted()))
                    put("write", strings(policy.allowedFsWritePaths.map { it.value }.sorted()))
                    if (policy.allowedFsExecutePaths.isNotEmpty()) {
                        put("execute", strings(policy.allowedFsExecutePaths.map { it.value }.sorted()))
                    }
                },
            )
            if (policy.requiresLandlockNet) {
                put(
                    "network",
                    buildArtifactJsonObject {
                        put("tcpConnect", encodeTcpPortPolicy(policy.tcpConnectPolicy))
                        put("tcpBind", encodeTcpPortPolicy(policy.tcpBindPolicy))
                    },
                )
            }
            put(
                "diagnostics",
                buildArtifactJsonObject {
                    put("phrases", strings(policy.customViolationPhrases))
                    put(
                        "regexes",
                        ArtifactJson.Arr(
                            policy.customViolationRegexes.map { expression ->
                                buildArtifactJsonObject {
                                    put("pattern", expression.pattern)
                                    put("options", strings(expression.options.map { it.name }.sorted()))
                                }
                            },
                        ),
                    )
                },
            )
        }
    }

    fun decode(document: String): CanonicalPolicyArtifact = decodeObject(StrictArtifactJson.parse(document))

    fun decodeObject(root: ArtifactJson.Obj): CanonicalPolicyArtifact {
        val checked = root.fields(ROOT_REQUIRED, ROOT_OPTIONAL)
        require(checked.getValue("formatVersion").intValue() == VERSION) { "Unsupported policy artifact version" }
        val runtimeAllowsExec =
            when (val runtimeName = checked.getValue("runtime").stringValue()) {
                "HOTSPOT_JIT" -> true
                "NATIVE_IMAGE" -> false
                else -> throw IllegalArgumentException("Unknown runtime profile in policy artifact: $runtimeName")
            }
        return when (val scope = checked.getValue("scope").stringValue()) {
            "WORKER" -> {
                val parsed = definition<PolicyScope.ThreadLocalOnly>(checked)
                require(parsed.allowMmapExec == runtimeAllowsExec) { "Policy executableMappings contradicts artifact runtime" }
                CanonicalPolicyArtifact.Worker(parsed)
            }
            "PROCESS" -> {
                val parsed = definition<PolicyScope.ProcessWideSafe>(checked)
                require(parsed.allowMmapExec == runtimeAllowsExec) { "Policy executableMappings contradicts artifact runtime" }
                require(!parsed.hasWorkerFilesystemIntent()) { "Process artifacts cannot contain worker filesystem or TCP intent" }
                CanonicalPolicyArtifact.Process(parsed)
            }
            else -> throw IllegalArgumentException("Unknown artifact scope: $scope")
        }
    }

    private fun <S : PolicyScope> definition(root: ArtifactJson.Obj): PolicyDefinition<S> {
        val args = root.getValue("arguments").objectValue().fields("executableMappings", "nonThreadClone", "unsafePrctl", "cetLock")
        val filesystem = root.getValue("filesystem").objectValue().fields(FS_REQUIRED, FS_OPTIONAL)
        val reads = paths(filesystem, "read")
        val writes = paths(filesystem, "write")
        val executes =
            if ("execute" in filesystem) {
                paths(filesystem, "execute").also { parsedExecutes ->
                    require(parsedExecutes.isNotEmpty()) { "Empty execute grants must be omitted" }
                }
            } else {
                emptySet()
            }
        val enforcedFs =
            when (filesystem.getValue("kind").stringValue()) {
                "UNRESTRICTED" -> {
                    require(reads.isEmpty() && writes.isEmpty() && executes.isEmpty()) { "Unrestricted filesystem intent cannot contain grants" }
                    false
                }
                "DENY_ALL" -> {
                    require(reads.isEmpty() && writes.isEmpty() && executes.isEmpty()) { "Deny-all filesystem intent cannot contain grants" }
                    true
                }
                "ALLOW_RESOURCES" -> {
                    require(reads.isNotEmpty() || writes.isNotEmpty() || executes.isNotEmpty()) { "Empty resource grants must use DENY_ALL" }
                    true
                }
                else -> throw IllegalArgumentException("Unknown filesystem intent")
            }
        val (tcpConnect, tcpBind) = decodeNetwork(root)
        val syscalls = LinkedHashMap<Syscall, SeccompAction>()
        root.getValue("syscalls").arrayValue().forEach { entry ->
            val rule = entry.objectValue().fields("name", "action")
            val syscall = Syscall.valueOf(rule.getValue("name").stringValue())
            require(syscall !in syscalls) { "Duplicate syscall rule: $syscall" }
            syscalls[syscall] = decodeAction(rule.getValue("action").objectValue())
        }
        val diagnostics = root.getValue("diagnostics").objectValue().fields("phrases", "regexes")
        val regexEntries = diagnostics.getValue("regexes").arrayValue()
        require(regexEntries.size <= MAX_REGEX_COUNT) {
            "Canonical policy artifact exceeds maximum regex count of $MAX_REGEX_COUNT"
        }
        val expressions =
            regexEntries.map { entry ->
                val rule = entry.objectValue().fields("pattern", "options")
                val pattern = rule.getValue("pattern").stringValue()
                require(pattern.length <= MAX_REGEX_PATTERN_CHARS) {
                    "Canonical policy artifact regex exceeds maximum length of $MAX_REGEX_PATTERN_CHARS characters"
                }
                val optionValues = rule.getValue("options").arrayValue().map { RegexOption.valueOf(it.stringValue()) }
                require(optionValues.distinct().size == optionValues.size) {
                    "Duplicate RegexOption in canonical policy artifact"
                }
                Regex(pattern, optionValues.toSet())
            }
        val defaultAction = decodeAction(root.getValue("defaultAction").objectValue())
        PolicyDefinition.applyIoUringRules(
            enforceFilesystemLandlock = enforcedFs,
            hasRestrictedTcpPolicy = tcpConnect !is TcpPortPolicy.Unrestricted || tcpBind !is TcpPortPolicy.Unrestricted,
            defaultAction = defaultAction,
            syscalls = syscalls,
        )
        return PolicyDefinition(
            defaultAction = defaultAction,
            syscallActions = syscalls,
            allowMmapExec = args.getValue("executableMappings").booleanValue(),
            allowNonThreadClone = args.getValue("nonThreadClone").booleanValue(),
            allowUnsafePrctl = args.getValue("unsafePrctl").booleanValue(),
            lockIntelCet = args.getValue("cetLock").booleanValue(),
            allowedFsReadPaths = reads,
            allowedFsWritePaths = writes,
            enforceFilesystemLandlock = enforcedFs,
            customViolationPhrases = diagnostics.getValue("phrases").arrayValue().map { it.stringValue() },
            customViolationRegexes = expressions,
            allowedFsExecutePaths = executes,
            tcpConnectPolicy = tcpConnect,
            tcpBindPolicy = tcpBind,
        )
    }

    private fun encodeTcpPortPolicy(policy: TcpPortPolicy): ArtifactJson.Obj =
        buildArtifactJsonObject {
            when (policy) {
                TcpPortPolicy.Unrestricted -> put("kind", "UNRESTRICTED")
                is TcpPortPolicy.AllowPorts -> {
                    put("kind", "ALLOW_PORTS")
                    put("ports", ArtifactJson.Arr(policy.ports.sorted().map { ArtifactJson.Num(it) }))
                }
            }
        }

    private fun decodeNetwork(root: ArtifactJson.Obj): Pair<TcpPortPolicy, TcpPortPolicy> {
        val network = root["network"] ?: return TcpPortPolicy.Unrestricted to TcpPortPolicy.Unrestricted
        val obj = network.objectValue().fields("tcpConnect", "tcpBind")
        val connect = decodeTcpPortPolicy(obj.getValue("tcpConnect").objectValue())
        val bind = decodeTcpPortPolicy(obj.getValue("tcpBind").objectValue())
        require(connect !is TcpPortPolicy.Unrestricted || bind !is TcpPortPolicy.Unrestricted) {
            "Unrestricted network section must be omitted"
        }
        return connect to bind
    }

    private fun decodeTcpPortPolicy(value: ArtifactJson.Obj): TcpPortPolicy =
        when (val kind = requireKindField(value, "TCP port policy")) {
            "UNRESTRICTED" -> {
                val _ = value.fields("kind")
                TcpPortPolicy.Unrestricted
            }
            "ALLOW_PORTS" -> {
                val _ = value.fields("kind", "ports")
                val ports = value.getValue("ports").arrayValue().map { it.intValue() }
                require(ports.distinct().size == ports.size && ports == ports.sorted()) {
                    "Canonical TCP ports must be strictly sorted and distinct"
                }
                require(ports.all { it in 0..MAX_PORT }) { "Canonical TCP port out of range" }
                TcpPortPolicy.AllowPorts(ports.toSet())
            }
            else -> throw IllegalArgumentException("Unknown TCP port policy kind: $kind")
        }

    private fun paths(
        root: ArtifactJson.Obj,
        key: String,
    ): Set<SandboxedPath> {
        val values = root.getValue(key).arrayValue().map { it.stringValue() }
        require(values.distinct().size == values.size) { "Duplicate artifact resource" }
        return values
            .map { path ->
            require(
                java.nio.file.Path
                .of(path)
                .isAbsolute,
            ) { "Artifact resources require absolute paths" }
            SandboxedPath.of(path, allowNonExistent = true)
        }.toSet()
    }

    private fun requireKindField(
        value: ArtifactJson.Obj,
        label: String,
    ): String {
        val kindElement = value["kind"] ?: throw IllegalArgumentException("Missing 'kind' field in artifact $label")
        return kindElement.stringValue()
    }

    private fun strings(values: List<String>): ArtifactJson.Arr = ArtifactJson.Arr(values.map { ArtifactJson.Str(it) })

    private fun encodeAction(action: SeccompAction): ArtifactJson.Obj =
        buildArtifactJsonObject {
        val kind = when (action) {
            SeccompAction.ACT_ALLOW -> "ALLOW"
            SeccompAction.ACT_LOG -> "LOG"
            SeccompAction.ACT_NOTIFY -> "NOTIFY"
            SeccompAction.ACT_TRAP -> "TRAP"
            SeccompAction.ACT_KILL_THREAD -> "KILL_THREAD"
            SeccompAction.ACT_KILL_PROCESS -> "KILL_PROCESS"
            is SeccompAction.ACT_ERRNO -> "ERRNO"
            is SeccompAction.ACT_TRACE -> "TRACE"
        }
        put("kind", kind)
        when (action) {
            is SeccompAction.ACT_ERRNO -> {
                require(action.errno in 1..MAX_ACTION_DATA)
                put("data", action.errno)
            }
            is SeccompAction.ACT_TRACE -> {
                require(action.traceId in 0..MAX_ACTION_DATA)
                put("data", action.traceId)
            }
            SeccompAction.ACT_ALLOW, SeccompAction.ACT_LOG, SeccompAction.ACT_NOTIFY, SeccompAction.ACT_TRAP, SeccompAction.ACT_KILL_THREAD, SeccompAction.ACT_KILL_PROCESS -> Unit
        }
    }

    private fun decodeAction(value: ArtifactJson.Obj): SeccompAction {
        val kind = requireKindField(value, "action")
        if (kind == "ERRNO" || kind == "TRACE") {
            val _ = value.fields("kind", "data")
            val data = value.getValue("data").intValue()
            require(data in (if (kind == "ERRNO") 1 else 0)..MAX_ACTION_DATA) { "Invalid action data" }
            return if (kind == "ERRNO") SeccompAction.ACT_ERRNO(data) else SeccompAction.ACT_TRACE(data)
        }
        val _ = value.fields("kind")
        return when (kind) {
            "ALLOW" -> SeccompAction.ACT_ALLOW
            "LOG" -> SeccompAction.ACT_LOG
            "NOTIFY" -> SeccompAction.ACT_NOTIFY
            "TRAP" -> SeccompAction.ACT_TRAP
            "KILL_THREAD" -> SeccompAction.ACT_KILL_THREAD
            "KILL_PROCESS" -> SeccompAction.ACT_KILL_PROCESS
            else -> throw IllegalArgumentException("Unknown action: $kind")
        }
    }
}
