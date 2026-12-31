package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ArgSegment
import dev.mazewall.enforcer.api.ArgSlot
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.OpenFlags
import java.nio.file.Path

/**
 * Pure lexical and kernel `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` argument slot validator
 * executed in both host preflight and helper-side spawn dispatch.
 */
@OptIn(MazewallExperimental::class)
internal object SealedSpawnerArgValidator {
    private const val MAX_PATH_LEN = 4096
    private const val ASCII_PRINTABLE_MIN = 0x20
    private const val ASCII_DEL = 0x7F

    fun validateSlotMapKeys(
        segments: List<ArgSegment>,
        slotValues: Map<String, String>,
    ) {
        val expectedKeys = segments.mapNotNullTo(LinkedHashSet()) { (it as? ArgSegment.Slot)?.slot?.name }
        require(slotValues.keys == expectedKeys) {
            "Slot values keys (${slotValues.keys}) do not match template slots ($expectedKeys)"
        }
    }

    fun resolveArgvLexical(
        segments: List<ArgSegment>,
        slotValues: Map<String, String>,
    ): List<String> =
        resolveArgv(segments, slotValues) { scopedSlot, raw ->
            validateScopedPathLexical(scopedSlot.name, raw)
            scopedSlot.root
                .resolve(raw)
                .normalize()
                .toString()
        }

    fun resolveArgvInHelper(
        segments: List<ArgSegment>,
        slotValues: Map<String, String>,
        engine: NativeEngine,
    ): List<String> =
        resolveArgv(segments, slotValues) { scopedSlot, raw ->
            resolveScopedPathKernel(scopedSlot, raw, engine)
        }

    private inline fun resolveArgv(
        segments: List<ArgSegment>,
        slotValues: Map<String, String>,
        scopedPathResolver: (ArgSlot.ScopedPath, String) -> String,
    ): List<String> {
        validateSlotMapKeys(segments, slotValues)
        val args = ArrayList<String>(segments.size)
        for (segment in segments) {
            val value =
                when (segment) {
                    is ArgSegment.Literal -> segment.value
                    is ArgSegment.Slot -> {
                        val raw = slotValues.getValue(segment.slot.name)
                        when (val slot = segment.slot) {
                            is ArgSlot.ScopedPath -> scopedPathResolver(slot, raw)
                            is ArgSlot.EnumChoice,
                            is ArgSlot.BoundedInt,
                            is ArgSlot.Token,
                            -> validateNonPathSlot(slot, raw)
                        }
                    }
                }
            args.add(value)
        }
        return args
    }

    internal fun validateNonPathSlot(
        slot: ArgSlot,
        raw: String,
    ): String {
        when (slot) {
            is ArgSlot.EnumChoice ->
                require(raw in slot.allowed) {
                    "EnumChoice '${slot.name}' rejected value not in allowed set"
                }
            is ArgSlot.BoundedInt -> validateBoundedInt(slot, raw)
            is ArgSlot.Token -> validateToken(slot, raw)
            is ArgSlot.ScopedPath -> validateScopedPathLexical(slot.name, raw)
        }
        return raw
    }

    private fun validateBoundedInt(
        slot: ArgSlot.BoundedInt,
        raw: String,
    ) {
        val parsed = raw.toLongOrNull()
        require(parsed != null && parsed.toString() == raw && parsed in slot.min..slot.max) {
            "BoundedInt '${slot.name}' value '$raw' is outside [${slot.min}, ${slot.max}]"
        }
    }

    private fun validateToken(
        slot: ArgSlot.Token,
        raw: String,
    ) {
        require(raw.isNotEmpty() && raw.length <= slot.maxLength) {
            "Token '${slot.name}' length (${raw.length}) must be in 1..${slot.maxLength}"
        }
        requireNoControlOrNul(raw, "Token '${slot.name}'")
        require(!raw.startsWith('-') && !raw.startsWith('@')) {
            "Token '${slot.name}' must not start with '-' or '@'"
        }
        require('/' !in raw && '\\' !in raw && ':' !in raw && !raw.contains("..")) {
            "Token '${slot.name}' contains forbidden delimiter ('/', '\\', ':', or '..')"
        }
        require(Regex(slot.pattern).matches(raw)) {
            "Token '${slot.name}' failed pattern validation"
        }
    }

    internal fun validateScopedPathLexical(
        slotName: String,
        raw: String,
    ) {
        require(raw.isNotEmpty() && raw.length <= MAX_PATH_LEN) {
            "ScopedPath '$slotName' relative path length out of bounds: ${raw.length}"
        }
        requireNoControlOrNul(raw, "ScopedPath '$slotName'")
        require(!raw.startsWith('-') && !raw.startsWith('/')) {
            "ScopedPath '$slotName' must be relative and must not start with '-': '$raw'"
        }
        require('\\' !in raw) { "ScopedPath '$slotName' must not contain backslash" }
        val parts = raw.split('/')
        for (part in parts) {
            require(part.isNotEmpty() && part != "." && part != "..") {
                "ScopedPath '$slotName' contains invalid segment ('$part') in '$raw'"
            }
        }
    }

    internal fun resolveScopedPathKernel(
        slot: ArgSlot.ScopedPath,
        rawRelative: String,
        engine: NativeEngine,
    ): String {
        validateScopedPathLexical(slot.name, rawRelative)
        val normalizedRoot = slot.root.normalize()
        require(normalizedRoot.isAbsolute) { "ScopedPath '${slot.name}' root must be absolute: ${slot.root}" }
        val rootFd = openRootNoSymlinks(slot.name, normalizedRoot, engine)
        return rootFd.use(engine.fileSystem) { pinnedRoot ->
            verifyRelativeBeneath(slot, rawRelative, pinnedRoot, engine)
        }
    }

    private fun openRootNoSymlinks(
        slotName: String,
        normalizedRoot: Path,
        engine: NativeEngine,
    ): FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned> {
        val dirFlags =
            OpenFlags(
                NativeConstants.O_PATH or
                    NativeConstants.O_DIRECTORY or
                    NativeConstants.O_NOFOLLOW or
                    NativeConstants.O_CLOEXEC,
            )
        val slashFd =
            NativeArena.ofConfined().use { arena ->
                engine.fileSystem
                    .open(arena.allocateFrom("/"), dirFlags, 0)
                    .getFdOrThrow("open ScopedPath filesystem root /", FileDescriptorRole.OPath)
            }
        val relativeRoot = normalizedRoot.toString().removePrefix("/")
        if (relativeRoot.isEmpty()) {
            return slashFd
        }
        return slashFd.use(engine.fileSystem) { pinnedSlash ->
            when (val resolved = openBeneathNoSymlinks(pinnedSlash, relativeRoot, engine, requireDirectory = true)) {
                is LinuxNative.SyscallResult.Success ->
                    resolved.getFdOrThrow("openat2($slotName root $normalizedRoot)", FileDescriptorRole.OPath)
                is LinuxNative.SyscallResult.Error ->
                    throw IllegalArgumentException(
                        "ScopedPath '$slotName' root '$normalizedRoot' rejected (errno=${resolved.errno})",
                    )
            }
        }
    }

    private fun verifyRelativeBeneath(
        slot: ArgSlot.ScopedPath,
        rawRelative: String,
        rootFd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership>,
        engine: NativeEngine,
    ): String {
        when (val exact = openBeneathNoSymlinks(rootFd, rawRelative, engine)) {
            is LinuxNative.SyscallResult.Success -> {
                exact.getFdOrThrow("openat2(${slot.name})", FileDescriptorRole.OPath).close(engine.fileSystem)
                return Path.of(slot.root.toString(), rawRelative).normalize().toString()
            }
            is LinuxNative.SyscallResult.Error -> {
                require(slot.writable && exact.errno == NativeConstants.ENOENT) {
                    "ScopedPath '${slot.name}' rejected '$rawRelative' under ${slot.root} (errno=${exact.errno})"
                }
            }
        }
        verifyWritableLeafParent(slot, rawRelative, rootFd, engine)
        return Path.of(slot.root.toString(), rawRelative).normalize().toString()
    }

    private fun verifyWritableLeafParent(
        slot: ArgSlot.ScopedPath,
        rawRelative: String,
        rootFd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership>,
        engine: NativeEngine,
    ) {
        val lastSlash = rawRelative.lastIndexOf('/')
        if (lastSlash < 0) return
        val parentRel = rawRelative.substring(0, lastSlash)
        val res = openBeneathNoSymlinks(rootFd, parentRel, engine, requireDirectory = true)
        when (res) {
            is LinuxNative.SyscallResult.Success ->
                res.getFdOrThrow("openat2(${slot.name} parent)", FileDescriptorRole.OPath).close(engine.fileSystem)
            is LinuxNative.SyscallResult.Error ->
                throw IllegalArgumentException(
                    "ScopedPath '${slot.name}' parent '$parentRel' rejected under ${slot.root} (errno=${res.errno})",
                )
        }
    }

    private fun openBeneathNoSymlinks(
        rootFd: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership>,
        relative: String,
        engine: NativeEngine,
        requireDirectory: Boolean = false,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
        NativeArena.ofConfined().use { arena ->
            val openFlags =
                NativeConstants.O_PATH or
                    NativeConstants.O_CLOEXEC or
                    if (requireDirectory) NativeConstants.O_DIRECTORY else 0
            val how = arena.allocate(Layouts.OPEN_HOW_SIZE)
            how.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, openFlags.toLong())
            how.writeLong(Layouts.OPEN_HOW_MODE_OFFSET, 0L)
            how.writeLong(Layouts.OPEN_HOW_RESOLVE_OFFSET, NativeConstants.RESOLVE_BENEATH or NativeConstants.RESOLVE_NO_SYMLINKS)
            engine.fileSystem.openat2(rootFd, arena.allocateFrom(relative), how, Layouts.OPEN_HOW_SIZE)
        }

    private fun requireNoControlOrNul(
        value: String,
        label: String,
    ) {
        for (ch in value) {
            val code = ch.code
            require(code != 0 && code >= ASCII_PRINTABLE_MIN && code != ASCII_DEL) {
                "$label contains forbidden control or NUL byte"
            }
        }
    }
}
