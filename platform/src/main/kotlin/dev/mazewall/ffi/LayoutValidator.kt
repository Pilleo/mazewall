package dev.mazewall.ffi

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemoryLayout
import java.lang.foreign.StructLayout

/**
 * Validates FFM memory layout size and member offsets dynamically at runtime on initialization
 * to ensure they match target ABI expectations.
 */

@MazewallInternal
public object LayoutValidator {
    public fun validate() {
        validateLayout(Layouts.SOCK_FILTER, expectedSize = 8, expectedAlignment = 4) {
            assertOffset("code", 0)
            assertOffset("jt", 2)
            assertOffset("jf", 3)
            assertOffset("k", 4)
        }

        validateLayout(Layouts.SOCK_FPROG, expectedSize = 16, expectedAlignment = 8) {
            assertOffset("len", 0)
            assertOffset("filter", 8)
        }

        validateLayout(Layouts.SECCOMP_DATA, expectedSize = 64, expectedAlignment = 8) {
            assertOffset("nr", 0)
            assertOffset("arch", 4)
            assertOffset("instruction_pointer", 8)
            assertOffset("args", 16)
        }

        validateLayout(Layouts.SECCOMP_NOTIF, expectedSize = 80, expectedAlignment = 8) {
            assertOffset("id", 0)
            assertOffset("pid", 8)
            assertOffset("flags", 12)
            assertOffset("data", 16)
        }

        validateLayout(Layouts.SECCOMP_NOTIF_RESP, expectedSize = 24, expectedAlignment = 8) {
            assertOffset("id", 0)
            assertOffset("val", 8)
            assertOffset("error", 16)
            assertOffset("flags", 20)
        }

        validateLayout(Layouts.SECCOMP_NOTIF_ADDFD, expectedSize = 24, expectedAlignment = 8) {
            assertOffset("id", 0)
            assertOffset("flags", 8)
            assertOffset("srcfd", 12)
            assertOffset("newfd", 16)
            assertOffset("newfd_flags", 20)
        }

        validateLayout(Layouts.IOVEC, expectedSize = 16, expectedAlignment = 8) {
            assertOffset("iov_base", 0)
            assertOffset("iov_len", 8)
        }

        validateLayout(Layouts.MSGHDR, expectedSize = 56, expectedAlignment = 8) {
            assertOffset("msg_name", 0)
            assertOffset("msg_namelen", 8)
            assertOffset("msg_iov", 16)
            assertOffset("msg_iovlen", 24)
            assertOffset("msg_control", 32)
            assertOffset("msg_controllen", 40)
            assertOffset("msg_flags", 48)
        }

        validateLayout(Layouts.CMSGHDR, expectedSize = 16, expectedAlignment = 8) {
            assertOffset("cmsg_len", 0)
            assertOffset("cmsg_level", 8)
            assertOffset("cmsg_type", 12)
        }

        validateLayout(Layouts.SOCKADDR_UN, expectedSize = 110, expectedAlignment = 2) {
            assertOffset("sun_family", 0)
            assertOffset("sun_path", 2)
        }

        validateLayout(Layouts.POLLFD, expectedSize = 8, expectedAlignment = 4) {
            assertOffset("fd", 0)
            assertOffset("events", 4)
            assertOffset("revents", 6)
        }

        validateLayout(Layouts.LANDLOCK_RULESET_ATTR, expectedSize = 24, expectedAlignment = 8) {
            assertOffset("handled_access_fs", 0)
            assertOffset("handled_access_net", 8)
            assertOffset("scoped", 16)
        }

        validateLayout(Layouts.LANDLOCK_PATH_BENEATH_ATTR, expectedSize = 12, expectedAlignment = 1) {
            assertOffset("allowed_access", 0)
            assertOffset("parent_fd", 8)
        }

        validateLayout(Layouts.OPEN_HOW, expectedSize = 24, expectedAlignment = 8) {
            assertOffset("flags", 0)
            assertOffset("mode", 8)
            assertOffset("resolve", 16)
        }

        validateSubprocessLayouts()
    }

    private fun validateSubprocessLayouts() {
        validateLayout(
            Layouts.LANDLOCK_NET_PORT_ATTR,
            expectedSize = LANDLOCK_NET_PORT_ATTR_BYTES,
            expectedAlignment = ALIGN_8,
        ) {
            assertOffset("allowed_access", OFFSET_ZERO)
            assertOffset("port", LANDLOCK_NET_PORT_OFFSET)
        }

        validateLayout(
            Layouts.SIGINFO_T,
            expectedSize = SIGINFO_BYTES,
            expectedAlignment = ALIGN_8,
        ) {
            assertOffset("si_signo", OFFSET_ZERO)
            assertOffset("si_errno", SIGINFO_ERRNO_OFFSET)
            assertOffset("si_code", SIGINFO_CODE_OFFSET)
            assertOffset("si_pid", SIGINFO_PID_OFFSET)
            assertOffset("si_uid", SIGINFO_UID_OFFSET)
            assertOffset("si_status", SIGINFO_STATUS_OFFSET)
        }

        validateLayout(
            Layouts.EPOLL_EVENT_X86_64,
            expectedSize = EPOLL_EVENT_X86_64_BYTES,
            expectedAlignment = ALIGN_1,
        ) {
            assertOffset("events", OFFSET_ZERO)
            assertOffset("data", EPOLL_EVENT_X86_64_DATA_OFFSET)
        }

        validateLayout(
            Layouts.EPOLL_EVENT_AARCH64,
            expectedSize = EPOLL_EVENT_AARCH64_BYTES,
            expectedAlignment = ALIGN_8,
        ) {
            assertOffset("events", OFFSET_ZERO)
            assertOffset("data", EPOLL_EVENT_AARCH64_DATA_OFFSET)
        }

        validateScopedSocketLayouts()
    }

    private fun validateScopedSocketLayouts() {
        validateLayout(
            Layouts.TCP_INFO_PREFIX,
            expectedSize = TCP_INFO_PREFIX_BYTES,
            expectedAlignment = ALIGN_8,
        ) {
            assertOffset("tcpi_state", OFFSET_ZERO)
            assertOffset("tcpi_notsent_bytes", TCP_INFO_NOTSENT_OFFSET)
            assertOffset("tcpi_bytes_sent", TCP_INFO_BYTES_SENT_OFFSET)
            assertOffset("tcpi_bytes_retrans", TCP_INFO_BYTES_RETRANS_OFFSET)
        }

        validateLayout(
            Layouts.STAT_X86_64,
            expectedSize = STAT_X86_64_BYTES,
            expectedAlignment = ALIGN_8,
        ) {
            assertOffset("st_dev", OFFSET_ZERO)
            assertOffset("st_ino", STAT_INO_OFFSET)
            assertOffset("st_mode", STAT_X86_64_MODE_OFFSET)
            assertOffset("st_size", STAT_SIZE_OFFSET)
        }

        validateLayout(
            Layouts.STAT_AARCH64,
            expectedSize = STAT_AARCH64_BYTES,
            expectedAlignment = ALIGN_8,
        ) {
            assertOffset("st_dev", OFFSET_ZERO)
            assertOffset("st_ino", STAT_INO_OFFSET)
            assertOffset("st_mode", STAT_AARCH64_MODE_OFFSET)
            assertOffset("st_size", STAT_SIZE_OFFSET)
        }

        validateLayout(
            Layouts.STATVFS,
            expectedSize = STATVFS_BYTES,
            expectedAlignment = ALIGN_8,
        ) {
            assertOffset("f_flag", STATVFS_FLAG_OFFSET)
        }
    }

    private const val OFFSET_ZERO: Long = 0L
    private const val ALIGN_1: Long = 1L
    private const val ALIGN_8: Long = 8L
    private const val LANDLOCK_NET_PORT_ATTR_BYTES: Long = 16L
    private const val LANDLOCK_NET_PORT_OFFSET: Long = 8L
    private const val SIGINFO_BYTES: Long = 128L
    private const val SIGINFO_ERRNO_OFFSET: Long = 4L
    private const val SIGINFO_CODE_OFFSET: Long = 8L
    private const val SIGINFO_PID_OFFSET: Long = 16L
    private const val SIGINFO_UID_OFFSET: Long = 20L
    private const val SIGINFO_STATUS_OFFSET: Long = 24L
    private const val EPOLL_EVENT_X86_64_BYTES: Long = 12L
    private const val EPOLL_EVENT_X86_64_DATA_OFFSET: Long = 4L
    private const val EPOLL_EVENT_AARCH64_BYTES: Long = 16L
    private const val EPOLL_EVENT_AARCH64_DATA_OFFSET: Long = 8L
    private const val TCP_INFO_PREFIX_BYTES: Long = 216L
    private const val TCP_INFO_NOTSENT_OFFSET: Long = 144L
    private const val TCP_INFO_BYTES_SENT_OFFSET: Long = 200L
    private const val TCP_INFO_BYTES_RETRANS_OFFSET: Long = 208L
    private const val STAT_X86_64_BYTES: Long = 144L
    private const val STAT_AARCH64_BYTES: Long = 128L
    private const val STAT_INO_OFFSET: Long = 8L
    private const val STAT_X86_64_MODE_OFFSET: Long = 24L
    private const val STAT_AARCH64_MODE_OFFSET: Long = 16L
    private const val STAT_SIZE_OFFSET: Long = 48L
    private const val STATVFS_BYTES: Long = 112L
    private const val STATVFS_FLAG_OFFSET: Long = 72L

    public fun validateLayout(
        layout: StructLayout,
        expectedSize: Long,
        expectedAlignment: Long,
        block: LayoutValidationScope.() -> Unit,
    ) {
        check(layout.byteSize() == expectedSize) {
            "FFM StructLayout size mismatch for layout: expected size $expectedSize but got ${layout.byteSize()}"
        }
        check(layout.byteAlignment() == expectedAlignment) {
            "FFM StructLayout alignment mismatch for layout: expected alignment $expectedAlignment but got ${layout.byteAlignment()}"
        }
        LayoutValidationScope(layout).block()
    }

    public class LayoutValidationScope(
        private val layout: StructLayout,
    ) {
        public fun assertOffset(
            fieldName: String,
            expectedOffset: Long,
        ) {
            val actualOffset = try {
                layout.byteOffset(MemoryLayout.PathElement.groupElement(fieldName))
            } catch (expectedFieldLookupFailure: IllegalArgumentException) {
                throw IllegalStateException("Field '$fieldName' not found in layout", expectedFieldLookupFailure)
            }
            check(actualOffset == expectedOffset) {
                "FFM StructLayout offset mismatch for field '$fieldName': expected offset $expectedOffset but got $actualOffset"
            }
        }
    }
}
