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
            selector.startsWith("jar:") -> resolveJarSelector(selector, universe, hierarchy, appIndex)
            selector.contains('#') -> resolveMethodSelector(selector, hierarchy, passAMethods, appIndex)
            selector.endsWith(".**") || selector.endsWith("/**") -> resolvePackageSelector(selector, true, passAMethods, hierarchy)
            selector.endsWith(".*") || selector.endsWith("/*") -> resolvePackageSelector(selector, false, passAMethods, hierarchy)
            else -> resolveClassSelector(selector, hierarchy, passAMethods, appIndex)
        }

    private fun resolveJarSelector(
        selector: String,
        universe: ClasspathUniverse,
        hierarchy: HierarchyIndex,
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
        return entries
            .filter { sig -> isEligibleMethod(sig, hierarchy.findMethod(sig)) }
            .map { ResolvedScopeTarget(it, isReachable = true) }
    }

    private fun resolveMethodSelector(
        selector: String,
        hierarchy: HierarchyIndex,
        passAMethods: Set<MethodSignature>,
        appIndex: ScopeAppIndex,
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
                    listOfNotNull(hierarchy.resolveMethodHierarchy(exact.owner, exact.name, exact.descriptor))
                }
            } else {
                findMethodsByName(owner, member, hierarchy)
            }
        return matched.sorted().map { sig ->
            ResolvedScopeTarget(sig, isReachable = isTargetReachable(sig, hierarchy, passAMethods, appIndex))
        }
    }

    private fun findMethodsByName(
        owner: String,
        name: String,
        hierarchy: HierarchyIndex,
    ): List<MethodSignature> {
        if (name == "<init>" || name == "<clinit>") {
            return emptyList()
        }
        val allMatches = LinkedHashSet<MethodSignature>()
        val seenDesc = HashSet<String>()
        collectNamedMethods(owner, name, isSupertype = false, hierarchy, seenDesc, allMatches)

        val superQueue = ArrayDeque<String>()
        val visited = hashSetOf(owner)
        val deferredIfaces = ArrayDeque<String>()
        enqueueClassFirstSupertypes(owner, hierarchy, visited, superQueue, deferredIfaces)
        while (superQueue.isNotEmpty() || deferredIfaces.isNotEmpty()) {
            val sup = if (superQueue.isNotEmpty()) superQueue.removeFirst() else deferredIfaces.removeFirst()
            collectNamedMethods(sup, name, isSupertype = true, hierarchy, seenDesc, allMatches)
            enqueueClassFirstSupertypes(sup, hierarchy, visited, superQueue, deferredIfaces)
        }
        return allMatches.toList()
    }

    private fun collectNamedMethods(
        cls: String,
        name: String,
        isSupertype: Boolean,
        hierarchy: HierarchyIndex,
        seenDesc: MutableSet<String>,
        out: MutableSet<MethodSignature>,
    ) {
        for (sig in hierarchy.methodSignaturesForClass(cls).sorted()) {
            val flags = hierarchy.findMethod(sig)?.flags()?.flagsMask() ?: 0
            if (sig.name == name && !isDisallowedMemberFlags(flags, isSupertype) && seenDesc.add(sig.descriptor)) {
                out.add(sig)
            }
        }
    }

    private fun isDisallowedMemberFlags(
        flags: Int,
        isSupertype: Boolean,
    ): Boolean {
        if ((flags and (ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE)) != 0) return true
        return isSupertype && (flags and ClassFile.ACC_PRIVATE) != 0
    }

    private fun enqueueClassFirstSupertypes(
        cls: String,
        hierarchy: HierarchyIndex,
        visited: MutableSet<String>,
        superQueue: ArrayDeque<String>,
        ifaceQueue: ArrayDeque<String>,
    ) {
        val model = hierarchy.modelOf(cls) ?: return
        model.superclass().ifPresent { sup ->
            val name = sup.asInternalName()
            if (visited.add(name)) superQueue.addLast(name)
        }
        for (iface in model.interfaces()) {
            val name = iface.asInternalName()
            if (visited.add(name)) ifaceQueue.addLast(name)
        }
    }

    private fun isTargetReachable(
        sig: MethodSignature,
        hierarchy: HierarchyIndex,
        passAMethods: Set<MethodSignature>,
        appIndex: ScopeAppIndex,
    ): Boolean {
        if (sig in passAMethods) return true
        val methodFlags = hierarchy.findMethod(sig)?.flags()?.flagsMask() ?: 0
        val ownerFlags = hierarchy.modelOf(sig.owner)?.flags()?.flagsMask() ?: 0
        val isAbstractOrInterface =
            (methodFlags and ClassFile.ACC_ABSTRACT) != 0 || (ownerFlags and ClassFile.ACC_INTERFACE) != 0
        return isAbstractOrInterface &&
            (
                appIndex.passACallEdges[sig].orEmpty().any { it in passAMethods } ||
                    hierarchy.subtypesOf(sig.owner).any { sub ->
                        val resolved = hierarchy.resolveMethodHierarchy(sub, sig.name, sig.descriptor)
                        resolved != null && resolved != sig && resolved in passAMethods
                    }
            )
    }

    private fun resolveClassSelector(
        selector: String,
        hierarchy: HierarchyIndex,
        passAMethods: Set<MethodSignature>,
        appIndex: ScopeAppIndex,
    ): List<ResolvedScopeTarget> {
        val owner = normalizeInternalClass(selector)
        val eligible =
            hierarchy
                .methodSignaturesForClass(owner)
                .filter { sig -> isEligibleMethod(sig, hierarchy.findMethod(sig)) }
                .sorted()
        val reachable = eligible.filter { isTargetReachable(it, hierarchy, passAMethods, appIndex) }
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
        if ((flags and (ClassFile.ACC_SYNTHETIC or ClassFile.ACC_BRIDGE or ClassFile.ACC_PRIVATE)) != 0) {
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
