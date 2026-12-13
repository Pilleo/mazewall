package io.mazewall.profiler.api

import java.nio.file.Path

/** Agent library and definition path for [ProfileStrategy.TIER_E_AGENT]. */
public class AgentOptions(
    public val agentLibrary: Path,
    public val definitions: Path,
)
