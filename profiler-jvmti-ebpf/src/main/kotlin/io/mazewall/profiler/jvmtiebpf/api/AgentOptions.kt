package io.mazewall.profiler.jvmtiebpf.api

import java.nio.file.Path

/** Agent library and optional definition path for Tier E child-JVM collection. A null definitions path is created by the runner. */
public class AgentOptions(
    public val agentLibrary: Path,
    public val definitions: Path? = null,
)
