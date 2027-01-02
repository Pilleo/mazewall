package dev.mazewall.sbob.graalvm.internal

import dev.mazewall.sbob.graalvm.DowncallRegistrationSpec
import dev.mazewall.sbob.graalvm.MazewallDowncallCatalog
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.ValueLayout

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Isolated internal helper translating [DowncallRegistrationSpec] into `java.lang.foreign.FunctionDescriptor`
 * calls to `RuntimeForeignAccess.registerForDowncall(...)` without exposing `java.lang.foreign.*` in public API.
 */
internal object ForeignDowncallRegistrar {
    fun registerAll(sink: (FunctionDescriptor, Array<Linker.Option>) -> Unit = DowncallBridge::register): Int {
        var count = 0
        val seen = HashSet<String>()
        for (spec in MazewallDowncallCatalog.downcalls) {
            val dedupKey =
                "${spec.returnLayout}:${spec.parameterLayouts}:${spec.capturesErrno}:${spec.firstVariadicArg ?: "fixed"}:${spec.critical}"
            if (!seen.add(dedupKey)) {
                continue
            }
            val descriptor = buildDescriptor(spec)
            val options = buildOptions(spec)
            sink(descriptor, options)
            count++
        }
        return count
    }

    private fun buildDescriptor(spec: DowncallRegistrationSpec): FunctionDescriptor {
        val params = spec.parameterLayouts.map(::toLayout).toTypedArray()
        val ret = if (spec.returnLayout == "VOID") null else toLayout(spec.returnLayout)
        return DowncallBridge.descriptor(ret, params)
    }

    private fun buildOptions(spec: DowncallRegistrationSpec): Array<Linker.Option> {
        val opts = mutableListOf<Linker.Option>()
        spec.firstVariadicArg?.let { opts.add(Linker.Option.firstVariadicArg(it)) }
        if (spec.critical) {
            opts.add(Linker.Option.critical(false))
        }
        if (spec.capturesErrno) {
            opts.add(Linker.Option.captureCallState("errno"))
        }
        return opts.toTypedArray()
    }

    private fun toLayout(token: String): MemoryLayout =
        when (token) {
            "JAVA_SHORT", "SHORT" -> ValueLayout.JAVA_SHORT
            "JAVA_INT", "INT" -> ValueLayout.JAVA_INT
            "JAVA_LONG", "LONG" -> ValueLayout.JAVA_LONG
            "ADDRESS" -> ValueLayout.ADDRESS
            else -> throw IllegalArgumentException("Unsupported FFM layout token: '$token'")
        }
}
