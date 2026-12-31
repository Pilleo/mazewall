package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.JdkSinkCatalogDeriver
import dev.mazewall.sbob.core.internal.SinkCatalog
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets

class OpenJdk25SinkCatalogAuditTest {
    private val exclusionsResource = "/dev/mazewall/sbob/core/jdk-sink-audit-exclusions.tsv"

    private val socketConstructorsWithOptionalLocalBind =
        setOf(
            "java/net/Socket#<init>(Ljava/lang/String;I)V",
            "java/net/Socket#<init>(Ljava/lang/String;IZ)V",
            "java/net/Socket#<init>(Ljava/net/InetAddress;I)V",
            "java/net/Socket#<init>(Ljava/net/InetAddress;IZ)V",
        )

    @Test
    fun `every JDK sink signature in SinkCatalog exists verbatim in live OpenJDK 25 jrt modules`() {
        JdkRuntimeIndex.open(null).use { jdk ->
            val hidden = jdk.allowedJdkHiddenClassCallers.toSet()
            assertTrue("java/lang/invoke/InnerClassLambdaMetafactory" in hidden)
            assertTrue("java/lang/runtime/SwitchBootstraps" in hidden)
            assertTrue("jdk/internal/foreign/abi/BindingSpecializer" in hidden)
            assertFalse("java/lang/invoke/MethodHandles\$Lookup" in hidden)
            assertFalse("java/lang/invoke/MethodHandles\$Lookup\$ClassDefiner" in hidden)

            for (entry in SinkCatalog.allEntries) {
                assertTrue(
                    jdk.methodExists(entry.owner, entry.methodName, entry.descriptor),
                    "Missing OpenJDK 25 method in jrt:/: ${entry.owner}#${entry.methodName}${entry.descriptor}",
                )
            }
            for (configurable in SinkCatalog.configurableChannelSinks + SinkCatalog.configurableRandomAccessFileSinks) {
                assertTrue(
                    jdk.methodExists(configurable.owner, configurable.name, configurable.descriptor),
                    "Missing configurable sink in OpenJDK 25 jrt:/: $configurable",
                )
            }

            // C16 misclassifications fixed
            val newInputStream =
                MethodSignature(
                    "java/nio/file/Files",
                    "newInputStream",
                    "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/InputStream;",
                )
            assertTrue(SinkCatalog.isConfigurableOpenChannel(newInputStream))
            val filesCopy =
                MethodSignature(
                    "java/nio/file/Files",
                    "copy",
                    "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;",
                )
            assertEquals(
                setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                SinkCatalog.effectsForExactCall(filesCopy),
            )
            for (urlSig in listOf(
                MethodSignature("java/net/URL", "openConnection", "()Ljava/net/URLConnection;"),
                MethodSignature("java/net/URL", "openConnection", "(Ljava/net/Proxy;)Ljava/net/URLConnection;"),
                MethodSignature("java/net/URL", "openStream", "()Ljava/io/InputStream;"),
                MethodSignature("java/net/URL", "getContent", "()Ljava/lang/Object;"),
                MethodSignature("java/net/URL", "getContent", "([Ljava/lang/Class;)Ljava/lang/Object;"),
            )) {
                assertEquals(
                    setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_FS_READ),
                    SinkCatalog.effectsForExactCall(urlSig),
                    "Unexpected URL effects for $urlSig",
                )
            }
        }
    }

    @Test
    fun `audit backward reachability from native OS choke points with effect containment in live OpenJDK 25`() {
        JdkRuntimeIndex.open(null).use { jdk ->
            val derived = JdkSinkCatalogDeriver.derive(jdk)
            assertTrue(
                derived.missingChokepoints.isEmpty(),
                "Stale jdk-native-chokepoints.tsv entries not found in OpenJDK 25: ${derived.missingChokepoints}",
            )
            val exclusions = loadExclusions()
            val catalogEffectsBySig = buildCatalogEffectsMap()
            val staleExclusions = exclusions.keys.filter { !jdk.methodExists(it.owner, it.name, it.descriptor) }.sorted()
            val duplicateExclusions = exclusions.keys.filter { it in catalogEffectsBySig }.sorted()
            val missing =
                derived.publicSinks.keys
                    .filter { it !in catalogEffectsBySig && it !in exclusions.keys }
                    .sorted()
            val effectViolations =
                findEffectContainmentViolations(
                    derived.publicSinks,
                    catalogEffectsBySig,
                    exclusions.keys,
                    derived.writeOnlyDerivedPublicSinks,
                )

            assertTrue(staleExclusions.isEmpty(), "Stale exclusions not found in OpenJDK 25: $staleExclusions")
            assertTrue(duplicateExclusions.isEmpty(), "Excluded entries already in catalog: $duplicateExclusions")
            assertTrue(
                missing.isEmpty(),
                "Derived ${derived.publicSinks.size} public sinks from ${derived.chokepointsVerified} choke points; " +
                    "missing ${missing.size}:\n${missing.joinToString("\n")}",
            )
            assertTrue(
                effectViolations.isEmpty(),
                "Derived effects not contained in jdk-sink-catalog.tsv:\n${effectViolations.joinToString("\n")}",
            )
            assertTrue(
                MethodSignature.parse("java/nio/file/Files#delete(Ljava/nio/file/Path;)V") in derived.writeOnlyDerivedPublicSinks,
                "Expected Files#delete in writeOnlyDerivedPublicSinks",
            )
            assertTrue(
                MethodSignature.parse("java/io/File#delete()Z") in derived.writeOnlyDerivedPublicSinks,
                "Expected File#delete in writeOnlyDerivedPublicSinks",
            )
        }
    }

    private fun buildCatalogEffectsMap(): Map<MethodSignature, Set<JvmEffect>> {
        val map = LinkedHashMap<MethodSignature, Set<JvmEffect>>()
        for (entry in SinkCatalog.allEntries) {
            map[MethodSignature(entry.owner, entry.methodName, entry.descriptor)] = entry.effects
        }
        val rw = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        for (sig in SinkCatalog.configurableChannelSinks + SinkCatalog.configurableRandomAccessFileSinks) {
            map[sig] = rw
        }
        return map
    }

    private fun findEffectContainmentViolations(
        derivedSinks: Map<MethodSignature, Set<JvmEffect>>,
        catalogEffects: Map<MethodSignature, Set<JvmEffect>>,
        exclusions: Set<MethodSignature>,
        writeOnlyDerivedPublicSinks: Set<MethodSignature>,
    ): List<String> {
        val violations = mutableListOf<String>()
        for ((sig, derivedFx) in derivedSinks) {
            if (sig in exclusions) continue
            val catFx = catalogEffects[sig] ?: continue
            val missingFx =
                derivedFx.filter { fx ->
                    fx !in catFx && !isAuditedFlowInsensitiveAlias(sig, fx, catFx, writeOnlyDerivedPublicSinks)
                }
            if (missingFx.isNotEmpty()) {
                violations.add("$sig derived=$derivedFx catalog=$catFx missing=$missingFx")
            }
        }
        return violations
    }

    private fun isAuditedFlowInsensitiveAlias(
        sig: MethodSignature,
        derivedEffect: JvmEffect,
        catalogEffects: Set<JvmEffect>,
        writeOnlyDerivedPublicSinks: Set<MethodSignature>,
    ): Boolean =
        when (derivedEffect) {
            // Only waive dual-mode open0/openat0/RandomAccessFile#open0 aliasing on FS_READ entries, never write-only chokepoints.
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE ->
                (JvmEffect.JVM_EFFECT_FS_READ in catalogEffects && sig !in writeOnlyDerivedPublicSinks) ||
                    JvmEffect.JVM_EFFECT_PROCESS_EXEC in catalogEffects ||
                    JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX in catalogEffects
            // Write/create/exec/attach/connect APIs stat parent dirs, redirect fds, or read /etc/hosts.
            JvmEffect.JVM_EFFECT_FS_READ ->
                catalogEffects.any {
                    it == JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE ||
                        it == JvmEffect.JVM_EFFECT_PROCESS_EXEC ||
                        it == JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX ||
                        it == JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD ||
                        it == JvmEffect.JVM_EFFECT_NET_CONNECT_TCP ||
                        it == JvmEffect.JVM_EFFECT_NET_DATAGRAM
                }
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN -> sig.toString() in socketConstructorsWithOptionalLocalBind
            else -> false
        }

    private fun loadExclusions(): Map<MethodSignature, String> {
        val stream =
            OpenJdk25SinkCatalogAuditTest::class.java.getResourceAsStream(exclusionsResource)
                ?: error("Missing audit exclusions resource: $exclusionsResource")
        val map = linkedMapOf<MethodSignature, String>()
        val lines = stream.use { String(it.readAllBytes(), StandardCharsets.UTF_8) }.lines()
        for (raw in lines) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val cols = line.split('\t')
            require(cols.size == 2 && cols[1].isNotBlank()) { "Malformed exclusion line: $line" }
            map[MethodSignature.parse(cols[0])] = cols[1].trim()
        }
        return map
    }
}
