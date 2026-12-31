package dev.mazewall.profiler.jvmtiebpf.api

import java.nio.file.Path

/** Explicit collection backend for [JvmtiEbpfProfiler]; never downgraded automatically. */
public enum class AgentCollectionMode {
    /** Privileged JVMTI + tracing eBPF (default). Fails closed if `CAP_BPF`/BTF is unavailable. */
    JVMTI_EBPF,

    /** Unprivileged pure-JVMTI mode using `MZOB` + `MZSE` joined strictly by `invocation_id`. */
    JVMTI_ONLY,

    /** Unprivileged Architecture B hybrid: JVMTI seqlock TLS slot + `:profiler` `SUBPROCESS_USER_NOTIF`. */
    JVMTI_USER_NOTIF,
}

/** Agent library and optional definition path for JVMTI-eBPF child-JVM collection. A null definitions path is created by the runner. */
public class AgentOptions(
    public val agentLibrary: Path,
    public val definitions: Path? = null,
    public val classpathEntries: List<Path> = emptyList(),
    public val captureProfile: String = defaultCaptureProfile(AgentCollectionMode.JVMTI_EBPF),
    public val collectionMode: AgentCollectionMode = AgentCollectionMode.JVMTI_EBPF,
) {
    internal companion object {
        internal const val DEFAULT_EBPF_CAPTURE_PROFILE: String = "full"
        internal const val DEFAULT_JVMTI_ONLY_CAPTURE_PROFILE: String = "jdk25-unix-openat0"
        internal const val DEFAULT_JVMTI_USER_NOTIF_CAPTURE_PROFILE: String = "full"

        internal fun defaultCaptureProfile(mode: AgentCollectionMode): String =
            when (mode) {
                AgentCollectionMode.JVMTI_EBPF -> DEFAULT_EBPF_CAPTURE_PROFILE
                AgentCollectionMode.JVMTI_ONLY -> DEFAULT_JVMTI_ONLY_CAPTURE_PROFILE
                AgentCollectionMode.JVMTI_USER_NOTIF -> DEFAULT_JVMTI_USER_NOTIF_CAPTURE_PROFILE
            }
    }
}
