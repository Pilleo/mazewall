package io.mazewall.profiler.jvmtiebpf.api

import java.nio.file.Path

/** Agent library and optional definition path for JVMTI-eBPF child-JVM collection. A null definitions path is created by the runner. */
public class AgentOptions(
    public val agentLibrary: Path,
    public val definitions: Path? = null,
    public val classpathEntries: List<Path> = emptyList(),
    public val captureProfile: String = "full",
)
