package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals

class NeedsFreshJvmTest {
    @Test
    fun `tag matches the Gradle includeTags filter`() {
        assertEquals("needs-fresh-jvm", NeedsFreshJvm.TAG)
    }
}
