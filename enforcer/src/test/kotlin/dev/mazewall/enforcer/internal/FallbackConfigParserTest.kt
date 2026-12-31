package dev.mazewall.enforcer.internal

import dev.mazewall.enforcer.api.Platform
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class FallbackConfigParserTest {
    @Test
    fun `defaults to FAIL when neither property nor environment variable is set`() {
        val resolution = FallbackConfigParser.resolve(propertyValue = null, envValue = null)
        assertEquals(Platform.FallbackBehavior.FAIL, resolution.behavior)
        assertNull(resolution.invalidRawValue)
    }

    @Test
    fun `prefers system property over environment variable and parses case-insensitively`() {
        val fromProp = FallbackConfigParser.resolve(propertyValue = "warn_and_bypass", envValue = "SILENT_BYPASS")
        assertEquals("WARN_AND_BYPASS", fromProp.behavior.name)
        assertNull(fromProp.invalidRawValue)

        val fromEnv = FallbackConfigParser.resolve(propertyValue = null, envValue = "silent_bypass")
        assertEquals("SILENT_BYPASS", fromEnv.behavior.name)
        assertNull(fromEnv.invalidRawValue)
    }

    @Test
    fun `invalid raw value falls back to FAIL and preserves invalid value for logging`() {
        val resolution = FallbackConfigParser.resolve(propertyValue = "bogus-mode", envValue = "SILENT_BYPASS")
        assertEquals(Platform.FallbackBehavior.FAIL, resolution.behavior)
        assertEquals("bogus-mode", resolution.invalidRawValue)
    }
}
