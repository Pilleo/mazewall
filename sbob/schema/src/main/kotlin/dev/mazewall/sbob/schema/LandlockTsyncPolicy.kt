package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Policy governing Stage K1 Landlock upgrades when Linux Landlock ABI is below v8 (no TSYNC).
 */
@Serializable
public enum class LandlockTsyncPolicy {
    REQUIRE_TSYNC_FOR_PATH_SCOPED_K1,
    ALLOW_SECCOMP_FALLBACK_PRE_V8,
    ALWAYS_REQUIRE_ABI_V8_TSYNC,
}
