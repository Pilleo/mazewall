package dev.mazewall.kernelhound.ffi

import dev.mazewall.ffi.Layouts

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Exposes C-ABI-verified struct byte sizes from [Layouts] inside `dev.mazewall.kernelhound.ffi`
 * so internal packages never touch `java.lang.foreign.StructLayout` directly.
 */
internal object TestingFfiLayouts {
    val IOVEC_SIZE: Long = Layouts.IOVEC.byteSize()
    val MSGHDR_SIZE: Long = Layouts.MSGHDR.byteSize()
}
