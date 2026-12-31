package dev.mazewall.ffi.memory

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class SeccompSessionBuffersTest {
    @Test
    fun `failed response rental returns notification lease`() {
        SegmentPool.owned(80L, poolSize = 1).retireAfter { notif ->
            val resp = SegmentPool.owned(24L, poolSize = 1)
            resp.retire()
            assertFailsWith<IllegalStateException> { SeccompSessionBuffers.acquire(notif, resp) }
            // Closing succeeds only if the partially acquired notification lease was returned.
            notif.retire()
        }
    }

    @Test
    fun `session releases both rentals and its confined arena`() {
        SegmentPool.owned(80L).retireAfter { notif ->
            SegmentPool.owned(24L).retireAfter { resp ->
                SeccompSessionBuffers.acquire(notif, resp).retireAfter { buffers ->
                    assertFalse(buffers.isClosed)
                }
                notif.retire()
                resp.retire()
            }
        }
    }
}
