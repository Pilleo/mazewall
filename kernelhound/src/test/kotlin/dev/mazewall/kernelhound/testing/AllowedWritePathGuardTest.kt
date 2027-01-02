@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.AllowedWritePathGuard
import dev.mazewall.kernelhound.internal.testing.IoBoundaryDiskFilter
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEffectRules
import dev.mazewall.kernelhound.internal.testing.IoEffectMeta
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.SymlinkProbe
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class AllowedWritePathGuardTest {
    private val prefixes = listOf("/tmp/scratch")
    private val corr = TaskCorrelation(0L, 1L, "worker", false, false, emptyList(), "worker")

    private fun obs(
        syscall: Syscall,
        path: String?,
        secondary: String? = null,
        openFlags: Long? = null,
        openFlagsUnreadable: Boolean = false,
        hasAtSymlinkNoFollow: Boolean = false,
        hasAtSymlinkFollow: Boolean = false,
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = 0,
            fdMeta = null,
            pathOperand = path,
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    secondaryPathOperand = secondary,
                    effectMeta =
                        IoEffectMeta(
                            openFlags = openFlags,
                            openFlagsUnreadable = openFlagsUnreadable,
                            hasAtSymlinkNoFollowFlag = hasAtSymlinkNoFollow,
                            hasAtSymlinkFollowFlag = hasAtSymlinkFollow,
                        ),
                ),
        )

    private fun probeMap(entries: Map<String, SymlinkProbe>): (Path) -> SymlinkProbe = { p -> entries[p.toString()] ?: SymlinkProbe.NotALink }

    @Test
    fun `detects live dangling relative chained looping and error symlinks`() {
        val outsideLive = mapOf("/tmp/scratch/live" to SymlinkProbe.Link(Path.of("/tmp/outside/secret.txt")))
        assertTrue(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/live", prefixes, followLeaf = true, probeMap(outsideLive)))

        val danglingOutside = mapOf("/tmp/scratch/dangle" to SymlinkProbe.Link(Path.of("/tmp/outside/new.txt")))
        assertTrue(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/dangle", prefixes, followLeaf = true, probeMap(danglingOutside)))

        val relEscape = mapOf("/tmp/scratch/sub/rel" to SymlinkProbe.Link(Path.of("../../outside/pwn")))
        assertTrue(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/sub/rel", prefixes, followLeaf = true, probeMap(relEscape)))

        val chained =
            mapOf(
                "/tmp/scratch/a" to SymlinkProbe.Link(Path.of("b")),
                "/tmp/scratch/b" to SymlinkProbe.Link(Path.of("/tmp/outside/final")),
            )
        assertTrue(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/a", prefixes, followLeaf = true, probeMap(chained)))

        val loop =
            mapOf(
                "/tmp/scratch/a" to SymlinkProbe.Link(Path.of("b")),
                "/tmp/scratch/b" to SymlinkProbe.Link(Path.of("a")),
            )
        assertTrue(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/a", prefixes, followLeaf = true, probeMap(loop)))

        val errProbe = mapOf("/tmp/scratch/err" to SymlinkProbe.Error)
        assertTrue(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/err", prefixes, followLeaf = true, probeMap(errProbe)))

        // Non-existent / normal paths stay allowed
        assertFalse(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/missing.txt", prefixes, followLeaf = true, probeMap(emptyMap())))
        val inDirRel = mapOf("/tmp/scratch/sub/ok" to SymlinkProbe.Link(Path.of("../b")))
        assertFalse(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/sub/ok", prefixes, followLeaf = true, probeMap(inDirRel)))
    }

    @Test
    fun `checks parent dir and matchedRoot symlinks even when followLeaf is false and respects trailing slash`() {
        val parentEscape = mapOf("/tmp/scratch/dir-sym" to SymlinkProbe.Link(Path.of("/tmp/outside")))
        assertTrue(
            AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/dir-sym/victim", prefixes, followLeaf = false, probeMap(parentEscape)),
        )

        val leafEscape = mapOf("/tmp/scratch/leaf-sym" to SymlinkProbe.Link(Path.of("/tmp/outside/file")))
        assertFalse(
            AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/leaf-sym", prefixes, followLeaf = false, probeMap(leafEscape)),
        )
        assertTrue(
            AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/leaf-sym/", prefixes, followLeaf = false, probeMap(leafEscape)),
        )

        val rootEscape = mapOf("/tmp/scratch" to SymlinkProbe.Link(Path.of("/tmp/outside")))
        assertTrue(
            AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/file", prefixes, followLeaf = false, probeMap(rootEscape)),
        )

        val rootAliasAllowed = mapOf("/tmp/scratch" to SymlinkProbe.Link(Path.of("/tmp/scratch-real")))
        assertFalse(
            AllowedWritePathGuard.escapesAllowedPrefixes(
                "/tmp/scratch/file",
                listOf("/tmp/scratch", "/tmp/scratch-real"),
                followLeaf = true,
                probeMap(rootAliasAllowed),
            ),
        )

        val rootAliasToSubEscape =
            mapOf(
                "/tmp/scratch-alias" to SymlinkProbe.Link(Path.of("/tmp/scratch-real/sub")),
                "/tmp/scratch-real/sub/escape" to SymlinkProbe.Link(Path.of("/tmp/outside/pwn")),
            )
        assertTrue(
            AllowedWritePathGuard.escapesAllowedPrefixes(
                "/tmp/scratch-alias/escape",
                listOf("/tmp/scratch-alias", "/tmp/scratch-real"),
                followLeaf = true,
                probeMap(rootAliasToSubEscape),
            ),
        )

        // Blocking #1: root symlink target containing dir/.. must probe dir instead of normalizing it away
        val rootDotDotAbs =
            mapOf(
                "/tmp/a" to SymlinkProbe.Link(Path.of("/tmp/b/escape/..")),
                "/tmp/b/escape" to SymlinkProbe.Link(Path.of("/outside/dir")),
            )
        assertTrue(
            AllowedWritePathGuard.escapesAllowedPrefixes(
                "/tmp/a/pwn",
                listOf("/tmp/a", "/tmp/b"),
                followLeaf = false,
                probeMap(rootDotDotAbs),
            ),
        )
        val rootDotDotRel =
            mapOf(
                "/tmp/a" to SymlinkProbe.Link(Path.of("../tmp/b/escape/..")),
                "/tmp/b/escape" to SymlinkProbe.Link(Path.of("/outside/dir")),
            )
        assertTrue(
            AllowedWritePathGuard.escapesAllowedPrefixes(
                "/tmp/a/pwn",
                listOf("/tmp/a", "/tmp/b"),
                followLeaf = false,
                probeMap(rootDotDotRel),
            ),
        )

        // Blocking #2: trailing /. forces leaf follow even when followLeaf = false
        assertTrue(
            AllowedWritePathGuard.escapesAllowedPrefixes(
                "/tmp/scratch/leaf-sym/.",
                prefixes,
                followLeaf = false,
                probeMap(leafEscape),
            ),
        )
        assertTrue(
            AllowedWritePathGuard.escapesAllowedPrefixes(
                "/tmp/scratch/.",
                prefixes,
                followLeaf = false,
                probeMap(rootEscape),
            ),
        )

        // Exact 16-hop allowed vs 17-hop rejected boundary
        val chain16 = (0 until 16).associate { i -> "/tmp/scratch/l$i" to SymlinkProbe.Link(Path.of("l${i + 1}")) }
        assertFalse(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/l0", prefixes, followLeaf = true, probeMap(chain16)))
        val chain17 = (0 until 17).associate { i -> "/tmp/scratch/l$i" to SymlinkProbe.Link(Path.of("l${i + 1}")) }
        assertTrue(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/l0", prefixes, followLeaf = true, probeMap(chain17)))

        // Relative .. through a symlinked intermediate directory must catch the escaping dir
        val midSym = mapOf("/tmp/scratch/mid" to SymlinkProbe.Link(Path.of("/tmp/outside/dir")))
        assertTrue(AllowedWritePathGuard.escapesAllowedPrefixes("/tmp/scratch/mid/../ok", prefixes, followLeaf = false, probeMap(midSym)))
    }

    @Test
    fun `followsLeafSymlink and AT_SYMLINK flag helpers obey exact arg indices and fail closed on unknown bits`() {
        val arch = Arch.current()
        val noFollowFlag = NativeConstants.openFlagsFor(arch).nofollow.toLong()
        assertTrue(
            AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(
                Syscall.FCHMODAT2,
                longArrayOf(0, 0, 0, NativeConstants.AT_SYMLINK_NOFOLLOW.toLong(), 0, 0),
            ),
        )
        assertFalse(
            AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(
                Syscall.FCHMODAT2,
                longArrayOf(0, 0, 0, (NativeConstants.AT_SYMLINK_NOFOLLOW or 0x8000).toLong(), 0, 0),
            ),
        )
        assertTrue(
            AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(
                Syscall.FCHOWNAT,
                longArrayOf(0, 0, 0, 0, (NativeConstants.AT_SYMLINK_NOFOLLOW or NativeConstants.AT_EMPTY_PATH).toLong(), 0),
            ),
        )
        assertFalse(
            AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(
                Syscall.FCHOWNAT,
                longArrayOf(0, 0, 0, 0, (NativeConstants.AT_SYMLINK_NOFOLLOW or 0x8000).toLong(), 0),
            ),
        )
        assertTrue(
            AllowedWritePathGuard.hasAtSymlinkFollowFlag(
                Syscall.LINKAT,
                longArrayOf(0, 0, 0, 0, AllowedWritePathGuard.AT_SYMLINK_FOLLOW.toLong(), 0),
            ),
        )
        assertFalse(
            AllowedWritePathGuard.hasAtSymlinkFollowFlag(
                Syscall.LINKAT,
                longArrayOf(0, 0, 0, 0, NativeConstants.AT_EMPTY_PATH.toLong(), 0),
            ),
        )
        assertTrue(
            AllowedWritePathGuard.hasAtSymlinkFollowFlag(
                Syscall.LINKAT,
                longArrayOf(0, 0, 0, 0, 0x8000L, 0),
            ),
        )
        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.OPENAT, "/tmp/scratch/a", openFlags = noFollowFlag), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.OPENAT, "/tmp/scratch/a", openFlags = 0L), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.OPENAT, "/tmp/scratch/a", openFlagsUnreadable = true), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.OPENAT, "/tmp/scratch/a", openFlags = null), false, arch))

        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.CREAT, "/tmp/scratch/a"), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.TRUNCATE, "/tmp/scratch/a"), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.CHMOD, "/tmp/scratch/a"), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.FCHMODAT2, "/tmp/scratch/a", hasAtSymlinkNoFollow = false), false, arch))
        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.FCHMODAT2, "/tmp/scratch/a", hasAtSymlinkNoFollow = true), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.FCHOWNAT, "/tmp/scratch/a", hasAtSymlinkNoFollow = false), false, arch))
        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.FCHOWNAT, "/tmp/scratch/a", hasAtSymlinkNoFollow = true), false, arch))
        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.LINKAT, "/tmp/scratch/a", hasAtSymlinkFollow = false), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.LINKAT, "/tmp/scratch/a", hasAtSymlinkFollow = true), false, arch))

        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.UNLINKAT, "/tmp/scratch/a"), false, arch))
        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.RENAMEAT2, "/tmp/scratch/a", "/tmp/scratch/b"), false, arch))
        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.RENAMEAT2, "/tmp/scratch/a", "/tmp/scratch/b"), true, arch))
        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.LCHOWN, "/tmp/scratch/a"), false, arch))
        assertFalse(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.SYMLINKAT, "/tmp/scratch/link", "target"), false, arch))
        assertTrue(AllowedWritePathGuard.followsLeafSymlink(obs(Syscall.SYMLINKAT, "/tmp/scratch/link", "target"), true, arch))
    }

    @Test
    fun `integrates with IoBoundaryEffectRules and IoBoundaryDiskFilter on real filesystem symlinks`(
        @TempDir tmp: Path,
    ) {
        val scratch = Files.createDirectories(tmp.resolve("scratch"))
        val outside = Files.createDirectories(tmp.resolve("outside"))
        val outsideFile = Files.writeString(outside.resolve("secret.txt"), "safe")
        val insideFile = Files.writeString(scratch.resolve("inside.txt"), "ok")
        val leafEscape = scratch.resolve("escape-link")
        Files.createSymbolicLink(leafEscape, outsideFile)
        val dirEscape = scratch.resolve("dir-escape")
        Files.createSymbolicLink(dirEscape, outside)
        val inDirLink = scratch.resolve("ok-link")
        Files.createSymbolicLink(inDirLink, Path.of("inside.txt"))

        val allowed = listOf(scratch.toRealPath().toString())
        val writeOnlySpec =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .ReadOnly(allowedWritePathPrefixes = allowed.toSet()),
                ).build()

        val openEscape = obs(Syscall.OPENAT, leafEscape.toString(), openFlags = 0L)
        val violations = IoBoundaryEffectRules.evaluate(openEscape, emptyList(), writeLike = true, spec = writeOnlySpec)
        assertEquals(1, violations.size)
        assertEquals(ViolationRule.FORBID_DISK_WRITE, violations.single().rule)
        assertTrue(violations.single().detail.contains("symlink escapes allowedReadWritePathPrefixes"))

        val forbiddenPath =
            IoBoundaryDiskFilter.findForbiddenPath(
                openEscape,
                writeLike = true,
                spec = writeOnlySpec,
                allowedReadOnlyPrefixes = emptyList(),
                allowedReadWritePrefixes = allowed,
            )
        assertNotNull(forbiddenPath)
        assertTrue(forbiddenPath!!.contains("symlink escapes allowedReadWritePathPrefixes"))

        // Read-only lookup through escaping symlink now fails closed; in-directory symlink stays permitted
        val readEscape =
            IoBoundaryDiskFilter.findForbiddenPath(
                openEscape,
                writeLike = false,
                spec = writeOnlySpec,
                allowedReadOnlyPrefixes = emptyList(),
                allowedReadWritePrefixes = allowed,
            )
        assertNotNull(readEscape)
        assertTrue(readEscape!!.contains("symlink escapes allowed read path prefixes"))
        assertNull(
            IoBoundaryDiskFilter.findForbiddenPath(
                obs(Syscall.OPENAT, inDirLink.toString(), openFlags = 0L),
                writeLike = false,
                spec = writeOnlySpec,
                allowedReadOnlyPrefixes = emptyList(),
                allowedReadWritePrefixes = allowed,
            ),
        )

        // In-directory symlink write passes
        val okOpen = obs(Syscall.OPENAT, inDirLink.toString(), openFlags = 0L)
        assertTrue(IoBoundaryEffectRules.evaluate(okOpen, emptyList(), writeLike = true, spec = writeOnlySpec).isEmpty())

        // Secondary target of symlinkat traversing escaping directory fails
        val symSecEscape = obs(Syscall.SYMLINKAT, scratch.resolve("new-link").toString(), secondary = "dir-escape/secret.txt")
        val secViolations = IoBoundaryEffectRules.evaluate(symSecEscape, emptyList(), writeLike = true, spec = writeOnlySpec)
        assertEquals(1, secViolations.size)
        assertEquals(ViolationRule.FORBID_DISK_WRITE, secViolations.single().rule)

        // Null primary path operand fails closed with <unreadable-path>
        val nullPathViolations = IoBoundaryEffectRules.evaluate(obs(Syscall.OPENAT, path = null), emptyList(), writeLike = true, spec = writeOnlySpec)
        assertEquals(1, nullPathViolations.size)
        assertEquals(ViolationRule.FORBID_DISK_WRITE, nullPathViolations.single().rule)
        assertTrue(nullPathViolations.single().detail.contains("<unreadable-path>"))
        assertTrue(Files.exists(insideFile))
    }
}
