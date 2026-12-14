package io.mazewall.profiler.api

import java.nio.file.Path

/** Agent library and optional definition path for [ProfileStrategy.TIER_E_AGENT]. A null definitions path is created by the runner. */
public class AgentOptions(
    public val agentLibrary: Path,
    public val definitions: Path? = null,
)
