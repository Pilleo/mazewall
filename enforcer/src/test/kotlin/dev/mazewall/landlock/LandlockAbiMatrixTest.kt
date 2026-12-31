package dev.mazewall.landlock

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.ffi.Layouts
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class LandlockAbiMatrixTest {
    @ParameterizedTest
    @ValueSource(ints = [1, 2, 3, 4, 5, 6, 7, 8])
    fun `writeRights and rulesetAttrSize are consistent across Landlock ABI v1 to v8`(abi: Int) {
        val fileWrite = LandlockRules.writeRights(abi, directory = false)
        val dirWrite = LandlockRules.writeRights(abi, directory = true)

        assertTrue((fileWrite and Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE) != 0L)
        assertEquals(abi >= LandlockRules.ABI_TRUNCATE, (fileWrite and Landlock.LANDLOCK_ACCESS_FS_TRUNCATE) != 0L)
        assertEquals(0L, fileWrite and Landlock.LANDLOCK_ACCESS_FS_MAKE_REG)
        assertEquals(0L, fileWrite and Landlock.LANDLOCK_ACCESS_FS_REFER)

        assertTrue((dirWrite and fileWrite) == fileWrite)
        assertTrue((dirWrite and Landlock.LANDLOCK_ACCESS_FS_MAKE_REG) != 0L)
        assertTrue((dirWrite and Landlock.LANDLOCK_ACCESS_FS_MAKE_DIR) != 0L)
        assertTrue((dirWrite and Landlock.LANDLOCK_ACCESS_FS_REMOVE_FILE) != 0L)
        assertTrue((dirWrite and Landlock.LANDLOCK_ACCESS_FS_REMOVE_DIR) != 0L)
        assertEquals(abi >= LandlockRules.ABI_REFER, (dirWrite and Landlock.LANDLOCK_ACCESS_FS_REFER) != 0L)

        val expectedSize =
            when {
                abi < 4 -> Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE
                abi < 6 -> Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE
                else -> Layouts.LANDLOCK_RULESET_ATTR_SIZE
            }
        assertEquals(expectedSize, Landlock.rulesetAttrSize(abi))

        val fsMask =
            Landlock
                .getAccessMask(
                    abi,
                    WorkerPolicyBuilder
                        .denyList()
                        .blockNetwork()
                        .blockProcessCreation()
                        .blockFilesystemMutations()
                        .block(dev.mazewall.platform.syscall.Syscall.IOCTL)
                        .allowJvmClasspath()
                        .build()
                        .definition,
                    Platform.FallbackBehavior.FAIL,
                )
        assertTrue((fsMask and Landlock.LANDLOCK_ACCESS_FS_READ_FILE) != 0L)
        assertEquals(abi >= LandlockRules.ABI_REFER, (fsMask and Landlock.LANDLOCK_ACCESS_FS_REFER) != 0L)
        assertEquals(abi >= LandlockRules.ABI_TRUNCATE, (fsMask and Landlock.LANDLOCK_ACCESS_FS_TRUNCATE) != 0L)
        assertEquals(abi >= LandlockRules.ABI_IOCTL_DEV, (fsMask and Landlock.LANDLOCK_ACCESS_FS_IOCTL_DEV) != 0L)

        val netMask = Landlock.getNetAccessMask(
            abi,
            ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build()
            .definition,
        )
        if (abi >= LandlockRules.ABI_NET) {
            assertTrue((netMask and Landlock.LANDLOCK_ACCESS_NET_BIND_TCP) != 0L)
            assertTrue((netMask and Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP) != 0L)
        } else {
            assertEquals(0L, netMask)
        }
    }
}
