@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.internal.execution.OwnedDomain
import dev.mazewall.enforcer.internal.execution.OwnedDomainHelperOps
import dev.mazewall.enforcer.internal.execution.OwnedDomainLifecycleOps
import dev.mazewall.enforcer.internal.execution.OwnedInvocation
import dev.mazewall.ffi.enforcer.internal.LiveCorridorPlanResolver
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodTypeDesc
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class LiveCorridorPlanTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `canonical JSON round-trip and SHA-256 tamper verification`() {
        val hash = "a".repeat(64)
        val entry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
        val plan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("unit-test", "advisory only"),
                entry = entry,
                pinnedArtifacts =
                    listOf(
                        PinnedPlanArtifact("b_jar", "b".repeat(64)),
                        PinnedPlanArtifact("a_jar", hash, "/opt/app/a.jar"),
                    ),
                corridors =
                    listOf(
                        LiveCorridorEntry(
                            LiveCorridorRoute.OPEN0,
                            listOf(
                                LiveCorridorRoute.OPEN0.boundaryFrame(),
                                entry,
                            ),
                        ),
                    ),
            )
        val json = plan.toJson()
        val decoded = LiveCorridorPlan.fromJson(json)
        assertEquals(json, decoded.toJson())
        assertEquals(plan.sha256(), decoded.sha256())
        assertEquals(listOf("a_jar", "b_jar"), decoded.pinnedArtifacts.map { it.label })

        val reviewed = LiveCorridorPlan.loadReviewed(json, plan.sha256())
        assertEquals(plan.sha256(), reviewed.documentSha256)

        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan.loadReviewed("$json ", plan.sha256())
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan.loadReviewed(json, "0".repeat(64))
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan.loadReviewed(json, "A".repeat(64))
        }
    }

    @Test
    fun `strict JSON schema rejects unknown fields, duplicate keys, wrong version, bad bounds, and mismatched endpoints`() {
        val valid = samplePlanJson()
        assertEquals(1, LiveCorridorPlan.fromJson(valid).corridors.size)

        // Unknown top-level field
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan.fromJson(valid.replace("\"formatVersion\":1", "\"formatVersion\":1,\"extra\":true"))
        }
        // Duplicate field
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan.fromJson(valid.replace("\"formatVersion\":1", "\"formatVersion\":1,\"formatVersion\":1"))
        }
        // Wrong format version
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan.fromJson(valid.replace("\"formatVersion\":1", "\"formatVersion\":2"))
        }
        // Bad SHA-256
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan.fromJson(valid.replace("a".repeat(64), "not-a-hash"))
        }
        // Empty corridors
        val entry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan(
                LiveCorridorProvenance("src", "note"),
                entry,
                listOf(PinnedPlanArtifact("app", "a".repeat(64))),
                emptyList(),
            )
        }
        // Wrong boundary
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorEntry(
                LiveCorridorRoute.OPEN0,
                listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), entry),
            )
        }
        // Mismatched entry
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan(
                LiveCorridorProvenance("src", "note"),
                entry,
                listOf(PinnedPlanArtifact("app", "a".repeat(64))),
                listOf(
                    LiveCorridorEntry(
                        LiveCorridorRoute.OPEN0,
                        listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), LiveCorridorFrame("com.example.Other", "call", "()Ljava/lang/Object;")),
                    ),
                ),
            )
        }
        // Oversized JSON (> 512 KiB)
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan.fromJson(" ".repeat(LiveCorridorPlan.MAX_JSON_BYTES + 1) + valid)
        }
    }

    @Test
    fun `LiveCorridorFrame parse and value equality on non-data classes`() {
        val parsed = LiveCorridorFrame.parse("com.example.AppOp#call()Ljava/lang/Object;")
        val direct = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
        assertEquals(direct, parsed)
        assertEquals(direct.hashCode(), parsed.hashCode())
        assertEquals("LiveCorridorFrame(owner=com.example.AppOp, name=call, descriptor=()Ljava/lang/Object;)", parsed.toString())

        for (badSpec in listOf(
            "com.example.AppOp",
            "#call()V",
            "com.example.AppOp#call#extra()V",
            "com.example.AppOp#call",
            "com.example.AppOp#(I)V",
        )) {
            assertFailsWith<IllegalArgumentException>("expected rejection for $badSpec") {
                LiveCorridorFrame.parse(badSpec)
            }
        }

        val provA = LiveCorridorProvenance("src", "note")
        val provB = LiveCorridorProvenance("src", "note")
        assertEquals(provA, provB)
        assertEquals(provA.hashCode(), provB.hashCode())
        assertTrue(provA.toString().contains("src"))
        assertFailsWith<IllegalArgumentException> { LiveCorridorProvenance("src\u0000bad", "note") }
        assertFailsWith<IllegalArgumentException> { LiveCorridorProvenance("src", "note\u0000bad") }

        val artA = PinnedPlanArtifact("app", "a".repeat(64))
        val artB = PinnedPlanArtifact("app", "a".repeat(64), null)
        assertEquals(artA, artB)
        assertEquals(artA.hashCode(), artB.hashCode())
        assertTrue(artA.toString().contains("app"))
    }

    @Test
    fun `frame validation and resolver reject forbidden owners, clinit, lambdas, proxies, reflection, and unpinned jars`() {
        val entry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
        // <clinit>, hidden/lambda/proxy names rejected at construction
        for ((owner, name, desc) in listOf(
            Triple("com.example.AppOp", "<clinit>", "()V"),
            Triple("com.example.AppOp\$\$Lambda/0x1", "run", "()V"),
            Triple("com.example.\$Proxy1", "call", "()Ljava/lang/Object;"),
            Triple("com/example/AppOp", "call", "()Ljava/lang/Object;"),
        )) {
            assertFailsWith<IllegalArgumentException>("expected rejection for $owner.$name$desc") {
                LiveCorridorFrame(owner, name, desc)
            }
        }

        // Forbidden JDK owners rejected by resolver
        val jar = writeSyntheticJar(tempDir.resolve("app.jar"))
        val jarSha = sha256(jar)
        URLClassLoader(arrayOf(jar.toUri().toURL()), javaClass.classLoader).use { loader ->
            val appClass = Class.forName("com.example.AppOp", false, loader)
            val appEntry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
            val pinned = listOf(PinnedPlanArtifact("app", jarSha, jar.toRealPath().toString()))
            for (forbiddenFrame in listOf(
                LiveCorridorFrame("java.lang.ClassLoader", "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;"),
                LiveCorridorFrame("java.lang.Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;"),
                LiveCorridorFrame("java.lang.invoke.LambdaForm", "interpretWithArguments", "([Ljava/lang/Object;)Ljava/lang/Object;"),
                LiveCorridorFrame("java.lang.foreign.Linker", "nativeLinker", "()Ljava/lang/foreign/Linker;"),
                LiveCorridorFrame("jdk.internal.reflect.Reflection", "getCallerClass", "()Ljava/lang/Class;"),
                LiveCorridorFrame("sun.misc.Unsafe", "getUnsafe", "()Lsun/misc/Unsafe;"),
            )) {
                val plan =
                    LiveCorridorPlan(
                        LiveCorridorProvenance("test", "note"),
                        appEntry,
                        pinned,
                        listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), forbiddenFrame, appEntry))),
                    )
                val reviewed = LiveCorridorPlan.loadReviewed(plan.toJson(), plan.sha256())
                assertFailsWith<IllegalArgumentException>("expected rejection for $forbiddenFrame") {
                    LiveCorridorPlanResolver.resolve(reviewed, appClass, loader)
                }
            }

            // Wrong JAR SHA-256 fails closed
            val badShaPlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    appEntry,
                    listOf(PinnedPlanArtifact("app", "f".repeat(64))),
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), appEntry))),
                )
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(badShaPlan.toJson(), badShaPlan.sha256()), appClass, loader)
            }

            // Wrong canonical path fails closed
            val badPathPlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    appEntry,
                    listOf(PinnedPlanArtifact("app", jarSha, "/nonexistent/other.jar")),
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), appEntry))),
                )
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(badPathPlan.toJson(), badPathPlan.sha256()), appClass, loader)
            }
        }
    }

    @Test
    fun `resolver accepts single-target bridge, rejects multi-target bridge and synthetic non-bridge`() {
        val jar = writeSyntheticJar(tempDir.resolve("bridges.jar"))
        val jarSha = sha256(jar)
        URLClassLoader(arrayOf(jar.toUri().toURL()), javaClass.classLoader).use { loader ->
            val appClass = Class.forName("com.example.AppOp", false, loader)
            val appEntry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
            val target = LiveCorridorFrame("com.example.AppOp", "target", "()Ljava/lang/Object;")
            val pinned = listOf(PinnedPlanArtifact("bridges", jarSha, jar.toRealPath().toString()))

            // Single-target bridge passes
            val goodBridge = LiveCorridorFrame("com.example.AppOp", "goodBridge", "()Ljava/lang/Object;")
            val goodPlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    appEntry,
                    pinned,
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), target, goodBridge, appEntry))),
                )
            val resolved = LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(goodPlan.toJson(), goodPlan.sha256()), appClass, loader)
            assertTrue(resolved.owners.contains(appClass))
            val resolvedOwnerNames = resolved.owners.map { it.name }.toSet()
            assertTrue(resolvedOwnerNames.containsAll(LiveCorridorPlanResolver.workerTailClassNames()))
            // Worker call-stack classes must be enrolled, while lifecycle-only OwnedDomainHelperOps must NOT be.
            val expectedWorkerStack =
                setOf(
                    OwnedDomain::class.java.name,
                    "${OwnedDomain::class.java.name}\$WorkerRunnable",
                    OwnedDomainLifecycleOps::class.java.name,
                    OwnedInvocation::class.java.name,
                )
            assertTrue(resolvedOwnerNames.containsAll(expectedWorkerStack))
            assertTrue(OwnedDomainHelperOps::class.java.name !in LiveCorridorPlanResolver.workerTailClassNames())
            assertTrue(OwnedDomainHelperOps::class.java.name !in resolvedOwnerNames)
            // Unenrolled helper method on appClass must NOT be auto-enrolled.
            assertTrue(resolved.methods.none { it.declaringClass === appClass && it.name == "unrelated" })

            // Multi-target bridge fails closed
            val badBridge = LiveCorridorFrame("com.example.AppOp", "multiBridge", "()Ljava/lang/Object;")
            val badBridgePlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    appEntry,
                    pinned,
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), target, badBridge, appEntry))),
                )
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(badBridgePlan.toJson(), badBridgePlan.sha256()), appClass, loader)
            }

            // Synthetic non-bridge fails closed
            val syntheticNonBridge = LiveCorridorFrame("com.example.AppOp", "lambda\$fake", "()Ljava/lang/Object;")
            val syntheticPlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    appEntry,
                    pinned,
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), syntheticNonBridge, appEntry))),
                )
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(syntheticPlan.toJson(), syntheticPlan.sha256()), appClass, loader)
            }

            // Bridge containing invokedynamic + single invokevirtual fails closed
            val indyBridge = LiveCorridorFrame("com.example.AppOp", "indyBridge", "()Ljava/lang/Object;")
            val indyPlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    appEntry,
                    pinned,
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), target, indyBridge, appEntry))),
                )
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(indyPlan.toJson(), indyPlan.sha256()), appClass, loader)
            }
        }
    }

    @Test
    fun `resolver accepts real JDK 25 UnixSecureDirectoryStream single-target bridge and auto-enrolls worker tail`() {
        val jar = writeSyntheticJar(tempDir.resolve("jdk-bridge.jar"))
        val jarSha = sha256(jar)
        URLClassLoader(arrayOf(jar.toUri().toURL()), javaClass.classLoader).use { loader ->
            val appClass = Class.forName("com.example.AppOp", false, loader)
            val appEntry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
            val openatCorridor =
                LiveCorridorEntry(
                    LiveCorridorRoute.OPENAT0,
                    listOf(
                        LiveCorridorRoute.OPENAT0.boundaryFrame(),
                        LiveCorridorFrame("sun.nio.fs.UnixNativeDispatcher", "openat", "(I[BII)I"),
                        LiveCorridorFrame(
                            "sun.nio.fs.UnixChannelFactory",
                            "open",
                            "(ILsun/nio/fs/UnixPath;Lsun/nio/fs/UnixChannelFactory\$Flags;I)Ljava/io/FileDescriptor;",
                        ),
                        LiveCorridorFrame(
                            "sun.nio.fs.UnixChannelFactory",
                            "newFileChannel",
                            "(ILsun/nio/fs/UnixPath;Ljava/util/Set;I)Ljava/nio/channels/FileChannel;",
                        ),
                        LiveCorridorFrame(
                            "sun.nio.fs.UnixSecureDirectoryStream",
                            "newByteChannel",
                            "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                        ),
                        LiveCorridorFrame(
                            "sun.nio.fs.UnixSecureDirectoryStream",
                            "newByteChannel",
                            "(Ljava/lang/Object;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                        ),
                        appEntry,
                    ),
                )
            val plan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("unit-test", "advisory only"),
                    appEntry,
                    listOf(PinnedPlanArtifact("jdk-bridge", jarSha)),
                    listOf(openatCorridor),
                )
            val resolved = LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(plan.toJson(), plan.sha256()), appClass, loader)
            assertEquals(1, resolved.corridorRules.size)
            assertEquals(
                7,
                resolved.corridorRules
                    .single()
                    .frames.size,
            )
            assertTrue(resolved.owners.map { it.name }.containsAll(LiveCorridorPlanResolver.workerTailClassNames()))
        }
    }

    @Test
    fun `resolver rejects duplicate pinned SHA-256, non-synthetic bridge, mismatched static or special dispatch, and shadowed entry class`() {
        val jar = writeOpcodeDispatchJar(tempDir.resolve("opcodes.jar"))
        val jarSha = sha256(jar)
        URLClassLoader(arrayOf(jar.toUri().toURL()), javaClass.classLoader).use { loader ->
            val subClass = Class.forName("com.example.SubOp", false, loader)
            val subEntry = LiveCorridorFrame("com.example.SubOp", "call", "()Ljava/lang/Object;")
            val subStatic = LiveCorridorFrame("com.example.SubOp", "staticTarget", "()Ljava/lang/Object;")
            val subInstance = LiveCorridorFrame("com.example.SubOp", "instanceTarget", "()Ljava/lang/Object;")
            val pinned = listOf(PinnedPlanArtifact("opcodes", jarSha, jar.toRealPath().toString()))

            // Duplicate pinned SHA-256 fails closed at plan construction (and resolver asserts the same invariant)
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    subEntry,
                    listOf(PinnedPlanArtifact("a", jarSha), PinnedPlanArtifact("b", jarSha)),
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), subEntry))),
                )
            }

            // Bridge without ACC_SYNTHETIC fails closed
            val nonSynthBridge = LiveCorridorFrame("com.example.SubOp", "nonSyntheticBridge", "()Ljava/lang/Object;")
            val nonSynthPlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    subEntry,
                    pinned,
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), subInstance, nonSynthBridge, subEntry))),
                )
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(nonSynthPlan.toJson(), nonSynthPlan.sha256()), subClass, loader)
            }

            // INVOKESTATIC targeting Super instead of Sub fails closed
            val badStaticBridge = LiveCorridorFrame("com.example.SubOp", "staticSuperBridge", "()Ljava/lang/Object;")
            val badStaticPlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    subEntry,
                    pinned,
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), subStatic, badStaticBridge, subEntry))),
                )
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(badStaticPlan.toJson(), badStaticPlan.sha256()), subClass, loader)
            }

            // INVOKESPECIAL targeting Super instead of Sub fails closed
            val badSpecialBridge = LiveCorridorFrame("com.example.SubOp", "specialSuperBridge", "()Ljava/lang/Object;")
            val badSpecialPlan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    subEntry,
                    pinned,
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), subInstance, badSpecialBridge, subEntry))),
                )
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(badSpecialPlan.toJson(), badSpecialPlan.sha256()), subClass, loader)
            }

            // Shadowing loader resolving a different Class<?> instance for entry owner fails closed
            URLClassLoader(arrayOf(jar.toUri().toURL()), javaClass.classLoader).use { shadowLoader ->
                val shadowPlan =
                    LiveCorridorPlan(
                        LiveCorridorProvenance("test", "note"),
                        subEntry,
                        pinned,
                        listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), subEntry))),
                    )
                assertFailsWith<IllegalArgumentException> {
                    LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(shadowPlan.toJson(), shadowPlan.sha256()), subClass, shadowLoader)
                }
            }
        }
    }

    @Test
    fun `resolver verifies multi-release JAR versioned classfile matching Runtime version`() {
        val jar = writeMultiReleaseBridgeJar(tempDir.resolve("mr-bridges.jar"))
        val jarSha = sha256(jar)
        URLClassLoader(arrayOf(jar.toUri().toURL()), javaClass.classLoader).use { loader ->
            val appClass = Class.forName("com.example.MrOp", false, loader)
            val appEntry = LiveCorridorFrame("com.example.MrOp", "call", "()Ljava/lang/Object;")
            val target = LiveCorridorFrame("com.example.MrOp", "target", "()Ljava/lang/Object;")
            val mrBridge = LiveCorridorFrame("com.example.MrOp", "mrBridge", "()Ljava/lang/Object;")
            val plan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    appEntry,
                    listOf(PinnedPlanArtifact("mr-bridges", jarSha, jar.toRealPath().toString())),
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), target, mrBridge, appEntry))),
                )
            // Base entry has a valid single-target bridge, while META-INF/versions/<current>/ has a multi-target bridge.
            // Resolver must read the versioned entry matching Runtime.version().feature() and fail closed.
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(plan.toJson(), plan.sha256()), appClass, loader)
            }
        }
    }

    @Test
    fun `resolver rejects duplicate ZIP entry names when verifying bridge classfile`() {
        val jar = writeDuplicateEntryBridgeJar(tempDir.resolve("dup-bridges.jar"))
        val jarSha = sha256(jar)
        URLClassLoader(arrayOf(jar.toUri().toURL()), javaClass.classLoader).use { loader ->
            val appClass = Class.forName("com.example.AppOp", false, loader)
            val appEntry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
            val target = LiveCorridorFrame("com.example.AppOp", "target", "()Ljava/lang/Object;")
            val goodBridge = LiveCorridorFrame("com.example.AppOp", "goodBridge", "()Ljava/lang/Object;")
            val plan =
                LiveCorridorPlan(
                    LiveCorridorProvenance("test", "note"),
                    appEntry,
                    listOf(PinnedPlanArtifact("dup-bridges", jarSha, jar.toRealPath().toString())),
                    listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), target, goodBridge, appEntry))),
                )
            val error =
                assertFailsWith<IllegalArgumentException> {
                    LiveCorridorPlanResolver.resolve(LiveCorridorPlan.loadReviewed(plan.toJson(), plan.sha256()), appClass, loader)
                }
            assertTrue(error.message.orEmpty().contains("Duplicate"), "Unexpected error message: ${error.message}")
        }
    }

    @Test
    fun `FIS_OPEN0 FOS_OPEN0 RAF_OPEN0 routes enforce READ WRITE invariants and backward-compatible JSON round-trip`() {
        val entry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
        assertEquals(
            LiveCorridorFrame("java.io.FileInputStream", "open0", "(Ljava/lang/String;)V"),
            LiveCorridorRoute.FIS_OPEN0.boundaryFrame(),
        )
        assertEquals(
            LiveCorridorFrame("java.io.FileOutputStream", "open0", "(Ljava/lang/String;Z)V"),
            LiveCorridorRoute.FOS_OPEN0.boundaryFrame(),
        )
        assertEquals(
            LiveCorridorFrame("java.io.RandomAccessFile", "open0", "(Ljava/lang/String;I)V"),
            LiveCorridorRoute.RAF_OPEN0.boundaryFrame(),
        )

        val fisRead = LiveCorridorEntry(LiveCorridorRoute.FIS_OPEN0, listOf(LiveCorridorRoute.FIS_OPEN0.boundaryFrame(), entry), LiveCorridorAccess.READ)
        val fosWrite = LiveCorridorEntry(LiveCorridorRoute.FOS_OPEN0, listOf(LiveCorridorRoute.FOS_OPEN0.boundaryFrame(), entry), LiveCorridorAccess.WRITE)
        val rafRead = LiveCorridorEntry(LiveCorridorRoute.RAF_OPEN0, listOf(LiveCorridorRoute.RAF_OPEN0.boundaryFrame(), entry), LiveCorridorAccess.READ)
        val rafWrite = LiveCorridorEntry(LiveCorridorRoute.RAF_OPEN0, listOf(LiveCorridorRoute.RAF_OPEN0.boundaryFrame(), entry), LiveCorridorAccess.WRITE)
        val open0Write = LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry), LiveCorridorAccess.WRITE)
        val openat0Write = LiveCorridorEntry(LiveCorridorRoute.OPENAT0, listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), entry), LiveCorridorAccess.WRITE)

        assertFailsWith<IllegalArgumentException> {
            LiveCorridorEntry(LiveCorridorRoute.FIS_OPEN0, listOf(LiveCorridorRoute.FIS_OPEN0.boundaryFrame(), entry), LiveCorridorAccess.WRITE)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorEntry(LiveCorridorRoute.FOS_OPEN0, listOf(LiveCorridorRoute.FOS_OPEN0.boundaryFrame(), entry), LiveCorridorAccess.READ)
        }

        val plan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("unit-test", "advisory only"),
                entry = entry,
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", "a".repeat(64))),
                corridors = listOf(fisRead, fosWrite, rafRead, rafWrite, open0Write, openat0Write),
            )
        val json = plan.toJson()
        assertTrue("\"access\":\"WRITE\"" in json)
        assertTrue("\"access\":\"READ\"" !in json)
        val decoded = LiveCorridorPlan.fromJson(json)
        assertEquals(plan.corridors, decoded.corridors)
        assertEquals(json, decoded.toJson())

        // Backward-compatible decoding: missing "access" defaults to READ, explicit "READ" also accepted
        val legacyReadJson = samplePlanJson()
        assertTrue("\"access\"" !in legacyReadJson)
        val legacyDecoded = LiveCorridorPlan.fromJson(legacyReadJson)
        assertEquals(LiveCorridorAccess.READ, legacyDecoded.corridors.single().access)
        assertTrue(
            legacyDecoded.corridors
                .single()
                .pathPrefixes
                .isEmpty(),
        )
        val explicitReadJson = legacyReadJson.replace("\"route\":\"OPEN0\"", "\"route\":\"OPEN0\",\"access\":\"READ\"")
        val explicitDecoded = LiveCorridorPlan.fromJson(explicitReadJson)
        assertEquals(LiveCorridorAccess.READ, explicitDecoded.corridors.single().access)
    }

    @Test
    fun `append only route constraints pathPrefixes validation uniqueness and canonical JSON`() {
        val entry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
        val fosAppend =
            LiveCorridorEntry(
                LiveCorridorRoute.FOS_OPEN0,
                listOf(LiveCorridorRoute.FOS_OPEN0.boundaryFrame(), entry),
                LiveCorridorAccess.APPEND_ONLY,
                listOf("logs/", "audit.log"),
            )
        assertEquals(listOf("audit.log", "logs/"), fosAppend.pathPrefixes)
        val open0Append =
            LiveCorridorEntry(
                LiveCorridorRoute.OPEN0,
                listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry),
                LiveCorridorAccess.APPEND_ONLY,
                listOf("events/"),
            )
        val openat0Append =
            LiveCorridorEntry(
                LiveCorridorRoute.OPENAT0,
                listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), entry),
                LiveCorridorAccess.APPEND_ONLY,
                listOf("spool/"),
            )

        // Rejected routes for APPEND_ONLY
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorEntry(LiveCorridorRoute.FIS_OPEN0, listOf(LiveCorridorRoute.FIS_OPEN0.boundaryFrame(), entry), LiveCorridorAccess.APPEND_ONLY)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorEntry(LiveCorridorRoute.RAF_OPEN0, listOf(LiveCorridorRoute.RAF_OPEN0.boundaryFrame(), entry), LiveCorridorAccess.APPEND_ONLY)
        }

        // Invalid pathPrefixes
        val invalidPrefixes =
            listOf(
                "",
                "/",
                "//",
                "/abs/path",
                "logs//sub",
                "logs//",
                "./logs",
                "../logs",
                "logs/../secret",
                "logs/./a",
                "logs/\u0000a",
                "logs\\a",
                "logs/\na",
                "logs/\u007fa",
                "a".repeat(4096),
            )
        for (bad in invalidPrefixes) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for prefix: '$bad'") {
                LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry), LiveCorridorAccess.READ, listOf(bad))
            }
        }
        // Duplicates & > 64 entries rejected
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry), LiveCorridorAccess.READ, listOf("logs/", "logs/"))
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorEntry(
                LiveCorridorRoute.OPEN0,
                listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry),
                LiveCorridorAccess.READ,
                (1..65).map { "dir$it/" },
            )
        }

        // Uniqueness enforced on (route, frames, access) even with different pathPrefixes
        val frames = listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry)
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("unit-test", "advisory only"),
                entry = entry,
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", "a".repeat(64))),
                corridors =
                    listOf(
                        LiveCorridorEntry(LiveCorridorRoute.OPEN0, frames, LiveCorridorAccess.READ, listOf("a/")),
                        LiveCorridorEntry(LiveCorridorRoute.OPEN0, frames, LiveCorridorAccess.READ, listOf("b/")),
                    ),
            )
        }

        // Canonical JSON emits APPEND_ONLY and sorted pathPrefixes, omits pathPrefixes when empty
        val readNoPrefix = LiveCorridorEntry(LiveCorridorRoute.OPEN0, frames, LiveCorridorAccess.READ)
        val plan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("unit-test", "advisory only"),
                entry = entry,
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", "a".repeat(64))),
                corridors = listOf(fosAppend, open0Append, openat0Append, readNoPrefix),
            )
        val json = plan.toJson()
        assertTrue("\"access\":\"APPEND_ONLY\"" in json)
        assertTrue("\"pathPrefixes\":[\"audit.log\",\"logs/\"]" in json)
        val decoded = LiveCorridorPlan.fromJson(json)
        assertEquals(plan.corridors, decoded.corridors)
        assertEquals(json, decoded.toJson())
        assertTrue(
            decoded.corridors
                .last()
                .pathPrefixes
                .isEmpty(),
        )
    }

    private fun writeDuplicateEntryBridgeJar(path: Path): Path {
        val sourceJar = writeSyntheticJar(tempDir.resolve("dup-source.jar"))
        val tmpJar = tempDir.resolve("dup-raw.jar")
        val originalName = "com/example/AppOp.class"
        val placeholderName = "com/example/AppX2.class"
        val originalBytes =
            java.util.jar.JarFile(sourceJar.toFile()).use { jf ->
                jf.getInputStream(jf.getJarEntry(originalName)).readAllBytes()
            }
        JarOutputStream(Files.newOutputStream(tmpJar)).use { out ->
            out.putNextEntry(JarEntry(originalName))
            out.write(originalBytes)
            out.closeEntry()
            out.putNextEntry(JarEntry(placeholderName))
            out.write(originalBytes)
            out.closeEntry()
        }
        val raw = Files.readAllBytes(tmpJar)
        val needle = placeholderName.toByteArray(Charsets.UTF_8)
        val replacement = originalName.toByteArray(Charsets.UTF_8)
        require(needle.size == replacement.size)
        var i = 0
        while (i <= raw.size - needle.size) {
            if (needle.indices.all { raw[i + it] == needle[it] }) {
                replacement.copyInto(raw, i)
                i += needle.size
            } else {
                i++
            }
        }
        Files.write(path, raw)
        return path
    }

    private fun samplePlanJson(): String {
        val entry = LiveCorridorFrame("com.example.AppOp", "call", "()Ljava/lang/Object;")
        return LiveCorridorPlan(
            LiveCorridorProvenance("sample", "advisory only"),
            entry,
            listOf(PinnedPlanArtifact("app", "a".repeat(64))),
            listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry))),
        ).toJson()
    }

    private fun writeSyntheticJar(path: Path): Path {
        val appDesc = ClassDesc.of("com.example.AppOp")
        val objDesc = ClassDesc.of("java.lang.Object")
        val noArgObj = MethodTypeDesc.of(objDesc)
        val bytecode =
            ClassFile.of().build(appDesc) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withMethod("call", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("target", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("unrelated", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("goodBridge", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE) { mb ->
                    mb.withCode { code ->
                        code.aload(0)
                        code.invokevirtual(appDesc, "target", noArgObj)
                        code.areturn()
                    }
                }
                cb.withMethod("multiBridge", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE) { mb ->
                    mb.withCode { code ->
                        code.aload(0)
                        code.invokevirtual(appDesc, "target", noArgObj)
                        code.pop()
                        code.aload(0)
                        code.invokevirtual(appDesc, "unrelated", noArgObj)
                        code.areturn()
                    }
                }
                cb.withMethod("lambda\$fake", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_SYNTHETIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                val bsmDesc =
                    ConstantDescs.ofCallsiteBootstrap(
                        appDesc,
                        "bsm",
                        ConstantDescs.CD_CallSite,
                    )
                cb.withMethod("indyBridge", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE) { mb ->
                    mb.withCode { code ->
                        code.invokedynamic(DynamicCallSiteDesc.of(bsmDesc, "dyn", noArgObj))
                        code.pop()
                        code.aload(0)
                        code.invokevirtual(appDesc, "target", noArgObj)
                        code.areturn()
                    }
                }
            }
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            out.putNextEntry(JarEntry("com/example/AppOp.class"))
            out.write(bytecode)
            out.closeEntry()
        }
        return path
    }

    private fun writeOpcodeDispatchJar(path: Path): Path {
        val superDesc = ClassDesc.of("com.example.SuperOp")
        val subDesc = ClassDesc.of("com.example.SubOp")
        val objDesc = ClassDesc.of("java.lang.Object")
        val noArgObj = MethodTypeDesc.of(objDesc)
        val superBytes =
            ClassFile.of().build(superDesc) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethod("staticTarget", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("instanceTarget", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
            }
        val subBytes =
            ClassFile.of().build(subDesc) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withSuperclass(superDesc)
                cb.withMethod("call", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("staticTarget", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("instanceTarget", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("nonSyntheticBridge", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_BRIDGE) { mb ->
                    mb.withCode { code ->
                        code.aload(0)
                        code.invokevirtual(subDesc, "instanceTarget", noArgObj)
                        code.areturn()
                    }
                }
                cb.withMethod("staticSuperBridge", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC or ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE) { mb ->
                    mb.withCode { code ->
                        code.invokestatic(superDesc, "staticTarget", noArgObj)
                        code.areturn()
                    }
                }
                cb.withMethod("specialSuperBridge", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE) { mb ->
                    mb.withCode { code ->
                        code.aload(0)
                        code.invokespecial(superDesc, "instanceTarget", noArgObj)
                        code.areturn()
                    }
                }
            }
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            out.putNextEntry(JarEntry("com/example/SuperOp.class"))
            out.write(superBytes)
            out.closeEntry()
            out.putNextEntry(JarEntry("com/example/SubOp.class"))
            out.write(subBytes)
            out.closeEntry()
        }
        return path
    }

    private fun writeMultiReleaseBridgeJar(path: Path): Path {
        val mrDesc = ClassDesc.of("com.example.MrOp")
        val objDesc = ClassDesc.of("java.lang.Object")
        val noArgObj = MethodTypeDesc.of(objDesc)

        fun buildMrClass(multiTarget: Boolean): ByteArray =
            ClassFile.of().build(mrDesc) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withMethod("call", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("target", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("extra", noArgObj, ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                cb.withMethod("mrBridge", noArgObj, ClassFile.ACC_PUBLIC or ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE) { mb ->
                    mb.withCode { code ->
                        code.aload(0)
                        code.invokevirtual(mrDesc, "target", noArgObj)
                        if (multiTarget) {
                            code.pop()
                            code.aload(0)
                            code.invokevirtual(mrDesc, "extra", noArgObj)
                        }
                        code.areturn()
                    }
                }
            }
        val manifest = "Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n".toByteArray(Charsets.UTF_8)
        val feature = Runtime.version().feature()
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            out.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            out.write(manifest)
            out.closeEntry()
            out.putNextEntry(JarEntry("com/example/MrOp.class"))
            out.write(buildMrClass(multiTarget = false))
            out.closeEntry()
            out.putNextEntry(JarEntry("META-INF/versions/$feature/com/example/MrOp.class"))
            out.write(buildMrClass(multiTarget = true))
            out.closeEntry()
        }
        return path
    }

    private fun sha256(path: Path): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)))
}
