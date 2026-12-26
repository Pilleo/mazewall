package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.lang.classfile.ClassFile
import java.lang.classfile.MethodModel

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal data class ResolvedScopeTarget(
    val method: MethodSignature,
    val isReachable: Boolean,
)

internal object ScopeTargetResolver {
    fun resolveTargets(
        rawSelectors: List<String>,
        universe: ClasspathUniverse,
        hierarchy: HierarchyIndex,
        passAMethods: Set<MethodSignature>,
        appIndex: ScopeAppIndex,
    ): List<ResolvedScopeTarget> {
        val resolved = LinkedHashMap<MethodSignature, Boolean>()
        for (raw in rawSelectors) {
            val selector = raw.trim()
            if (selector.isEmpty()) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Target selector must not be blank",
                )
            }
            val matches = resolveSingle(selector, universe, hierarchy, passAMethods, appIndex)
            if (matches.isEmpty()) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Target selector '$selector' matched zero methods",
                )
            }
            for (match in matches) {
                val previous = resolved[match.method]
                resolved[match.method] = (previous == true) || match.isReachable
            }
        }
        return resolved.entries
            .map { (method, reachable) -> ResolvedScopeTarget(method, reachable) }
            .sortedBy { it.method.toString() }
    }

    private fun resolveSingle(
        selector: String,
        universe: ClasspathUniverse,
        hierarchy: HierarchyIndex,
        passAMethods: Set<MethodSignature>,
        appIndex: ScopeAppIndex,
    ): List<ResolvedScopeTarget> =
        when {
            selector.startsWith("jar:") -> resolveJarSelector(selector, universe, appIndex)
            selector.contains('#') -> resolveMethodSelector(selector, hierarchy, passAMethods)
            selector.endsWith(".**") || selector.endsWith("/**") -> resolvePackageSelector(selector, true, passAMethods, hierarchy)
            selector.endsWith(".*") || selector.endsWith("/*") -> resolvePackageSelector(selector, false, passAMethods, hierarchy)
            else -> resolveClassSelector(selector, hierarchy, passAMethods)
        }

    private fun resolveJarSelector(
        selector: String,
        universe: ClasspathUniverse,
        appIndex: ScopeAppIndex,
    ): List<ResolvedScopeTarget> {
        val snapshot = universe as? SnapshotUniverse
        val classToJar = snapshot?.classToLibraryJar.orEmpty()
        if (classToJar.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Target selector '$selector' requires nested library JAR boundaries, which are absent in shaded archives. " +
                    "Use --target <pkg.**> instead.",
            )
        }
        val glob = selector.removePrefix("jar:").trim()
        if (glob.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Target selector '$selector' is missing a JAR filename pattern after 'jar:'",
            )
        }
        val regex = globToRegex(glob)
        val matchingJars = classToJar.values.toSortedSet().filter { regex.matches(it) }
        val entries = sortedSetOf<MethodSignature>()
        for (jarName in matchingJars) {
            entries.addAll(appIndex.libraryEntriesByJar[jarName].orEmpty())
        }
        return entries.map { ResolvedScopeTarget(it, isReachable = true) }
    }

    private fun resolveMethodSelector(
        selector: String,
        hierarchy: HierarchyIndex,
        passAMethods: Set<MethodSignature>,
    ): List<ResolvedScopeTarget> {
        val hashIdx = selector.indexOf('#')
        val owner = normalizeInternalClass(selector.substring(0, hashIdx))
        val member = selector.substring(hashIdx + 1)
        if (owner.isEmpty() || member.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid method target selector '$selector'; expected Class#method or Class#method(desc)ret",
            )
        }
        val parenIdx = member.indexOf('(')
        val matched =
            if (parenIdx >= 0) {
                val exact = MethodSignature(owner, member.substring(0, parenIdx), member.substring(parenIdx))
                if (hierarchy.findMethod(exact) != null) {
                    listOf(exact)
                } else {
                    listOfNotNull(hierarchy.resolveMethodHierarchy(exact.owner, exact.name, exact.descriptor)?.let { exact })
                }
            } else {
                findMethodsByName(owner, member, hierarchy)
            }
        return matched.sorted().map { ResolvedScopeTarget(it, isReachable = it in passAMethods) }
    }

    private fun findMethodsByName(
        owner: String,
        name: String,
        hierarchy: HierarchyIndex,
    ): List<MethodSignature> {
        val declared = hierarchy.methodSignaturesForClass(owner).filter { it.name == name }
        if (declared.isNotEmpty()) {
            return declared
        }
        val inherited = LinkedHashSet<MethodSignature>()
        val seenDesc = HashSet<String>()
        val queue = ArrayDeque<String>()
        val visited = HashSet<String>()
        queue.addAll(hierarchy.directSupertypes(owner))
        while (queue.isNotEmpty()) {
            val sup = queue.removeFirst()
            if (!visited.add(sup)) continue
            for (sig in hierarchy.methodSignaturesForClass(sup)) {
                if (sig.name == name && seenDesc.add(sig.descriptor)) {
                    inherited.add(MethodSignature(owner, sig.name, sig.descriptor))
                }
            }
            queue.addAll(hierarchy.directSupertypes(sup))
        }
        return inherited.toList()
    }

    private fun resolveClassSelector(
        selector: String,
        hierarchy: HierarchyIndex,
        passAMethods: Set<MethodSignature>,
    ): List<ResolvedScopeTarget> {
        val owner = normalizeInternalClass(selector)
        val eligible =
            hierarchy
                .methodSignaturesForClass(owner)
                .filter { sig -> isEligibleMethod(sig, hierarchy.findMethod(sig)) }
                .sorted()
        val reachable = eligible.filter { it in passAMethods }
        return if (reachable.isNotEmpty()) {
            reachable.map { ResolvedScopeTarget(it, isReachable = true) }
        } else {
            eligible.map { ResolvedScopeTarget(it, isReachable = false) }
        }
    }

    private fun resolvePackageSelector(
        selector: String,
        recursive: Boolean,
        passAMethods: Set<MethodSignature>,
        hierarchy: HierarchyIndex,
    ): List<ResolvedScopeTarget> {
        val suffix = if (recursive) "**" else "*"
        val rawPrefix = selector.removeSuffix(suffix).trimEnd('.', '/')
        val pkgPrefix = rawPrefix.replace('.', '/')
        if (pkgPrefix.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Package selector '$selector' must specify a non-empty package name",
            )
        }
        val prefixSlash = "$pkgPrefix/"
        return passAMethods
            .filter { sig ->
                val matchesPackage =
                    if (recursive) {
                        sig.owner.startsWith(prefixSlash)
                    } else {
                        sig.owner.startsWith(prefixSlash) && '/' !in sig.owner.removePrefix(prefixSlash)
                    }
                matchesPackage && isEligibleMethod(sig, hierarchy.findMethod(sig))
            }.sorted()
            .map { ResolvedScopeTarget(it, isReachable = true) }
    }

    private fun isEligibleMethod(
        sig: MethodSignature,
        model: MethodModel?,
    ): Boolean {
        val flags = model?.flags()?.flagsMask() ?: 0
        if ((flags and (ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE)) != 0) {
            return false
        }
        val name = sig.name
        return name != "<init>" &&
            name != "<clinit>" &&
            name != "equals" &&
            name != "hashCode" &&
            name != "toString" &&
            !name.startsWith("lambda$") &&
            !name.startsWith("access$") &&
            !name.endsWith("\$default")
    }

    private fun normalizeInternalClass(raw: String): String = raw.trim().replace('.', '/')

    private fun globToRegex(glob: String): Regex {
        val pattern =
            buildString {
                append('^')
                for (ch in glob) {
                    when (ch) {
                        '*' -> append(".*")
                        '?' -> append('.')
                        '.', '(', ')', '+', '|', '^', '$', '@', '%', '[', ']', '{', '}', '\\' -> {
                            append('\\')
                            append(ch)
                        }
                        else -> append(ch)
                    }
                }
                append('$')
            }
        return Regex(pattern)
    }
}
