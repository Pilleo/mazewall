// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor.internal;

import dev.mazewall.portal.spi.schema.BoundaryTypeName;
import dev.mazewall.portal.spi.schema.BoundaryTypes;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Pure immutable code-generation model shared between the JSR-269 {@code @PortalNativeEntrypoint}
 * processor and `:portals:codegen`'s Gradle native-worker task.
 */
public final class NativeWorkerModel {
    private NativeWorkerModel() {}

    /** Complete specification for emitting a Path A native worker dispatcher and entrypoint. */
    public record NativeWorkerSpec(
            String generatedPackageName,
            String generatedSimpleName,
            BoundaryTypeName contractTypeName,
            BoundaryTypeName implementationTypeName,
            String schemaFingerprint,
            List<NativeMethodSpec> methods) {
        public NativeWorkerSpec {
            Objects.requireNonNull(generatedPackageName, "generatedPackageName");
            Objects.requireNonNull(generatedSimpleName, "generatedSimpleName");
            Objects.requireNonNull(contractTypeName, "contractTypeName");
            Objects.requireNonNull(implementationTypeName, "implementationTypeName");
            Objects.requireNonNull(schemaFingerprint, "schemaFingerprint");
            Objects.requireNonNull(methods, "methods");
            if (generatedSimpleName.isBlank()) {
                throw new IllegalArgumentException("generatedSimpleName must not be blank");
            }
            if (methods.isEmpty()) {
                throw new IllegalArgumentException("native worker spec must contain at least one method");
            }
            methods = List.copyOf(methods);
        }

        public String generatedQualifiedName() {
            return generatedPackageName.isEmpty()
                    ? generatedSimpleName
                    : generatedPackageName + "." + generatedSimpleName;
        }
    }

    /** Single RPC method wired into a generated Path A {@code PortalNativeDispatcher}. */
    public record NativeMethodSpec(
            int id,
            String name,
            String constantName,
            List<NativeParamSpec> parameters,
            BoundaryTypes.Kind.Result replyKind,
            boolean replyNullable,
            boolean replyPrimitive,
            boolean isSuspend,
            List<NativeCatchSpec> catchClauses) {
        public NativeMethodSpec {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(constantName, "constantName");
            Objects.requireNonNull(parameters, "parameters");
            Objects.requireNonNull(replyKind, "replyKind");
            Objects.requireNonNull(catchClauses, "catchClauses");
            parameters = List.copyOf(parameters);
            catchClauses = List.copyOf(catchClauses);
        }

        public int capabilityCount() {
            int count = 0;
            for (NativeParamSpec param : parameters) {
                if (param.kind() instanceof BoundaryTypes.Kind.ReadFd) {
                    count++;
                }
            }
            return count;
        }

        public boolean hasAuxiliaryDescriptors() {
            if (replyKind instanceof BoundaryTypes.Kind.Blob) {
                return true;
            }
            for (NativeParamSpec param : parameters) {
                if (param.kind() instanceof BoundaryTypes.Kind.Blob
                        || param.kind() instanceof BoundaryTypes.Kind.InputSnapshot) {
                    return true;
                }
            }
            return false;
        }
    }

    /** Single business RPC parameter (excluding Kotlin's trailing {@code Continuation}). */
    public record NativeParamSpec(
            String name,
            BoundaryTypes.Kind.Parameter kind,
            boolean nullable,
            boolean primitive,
            String grantRoot) {
        public NativeParamSpec {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(kind, "kind");
        }
    }

    /** Ordered catch-clause entry mapping a declared exception subtype to its sorted method ordinal. */
    public record NativeCatchSpec(int declaredIndex, BoundaryTypeName exceptionTypeName) {
        public NativeCatchSpec {
            if (declaredIndex < 0) {
                throw new IllegalArgumentException("declaredIndex must not be negative: " + declaredIndex);
            }
            Objects.requireNonNull(exceptionTypeName, "exceptionTypeName");
        }
    }

    /** Computes deterministic unique {@code <UPPER_SNAKE>_METHOD_ID} constant names for sorted methods. */
    public static List<String> computeMethodConstantNames(List<String> methodNames) {
        Map<String, Integer> baseCounts = new HashMap<>();
        List<String> bases = new ArrayList<>(methodNames.size());
        for (String name : methodNames) {
            String base = toUpperSnake(name);
            bases.add(base);
            baseCounts.merge(base, 1, Integer::sum);
        }
        Map<String, Integer> seen = new HashMap<>();
        List<String> out = new ArrayList<>(methodNames.size());
        for (String base : bases) {
            int total = baseCounts.get(base);
            int idx = seen.merge(base, 1, Integer::sum);
            if (total == 1) {
                out.add(base + "_METHOD_ID");
            } else {
                out.add(base + "_" + idx + "_METHOD_ID");
            }
        }
        return List.copyOf(out);
    }

    private static String toUpperSnake(String name) {
        StringBuilder sb = new StringBuilder(name.length() + 8);
        for (int i = 0; i < name.length(); i++) {
            char ch = name.charAt(i);
            if (Character.isUpperCase(ch)
                    && i > 0
                    && (Character.isLowerCase(name.charAt(i - 1))
                            || (i + 1 < name.length() && Character.isLowerCase(name.charAt(i + 1))))) {
                sb.append('_');
            }
            if (Character.isJavaIdentifierPart(ch)) {
                sb.append(Character.toUpperCase(ch));
            } else {
                sb.append('_');
            }
        }
        String result = sb.toString().toUpperCase(Locale.ROOT);
        if (result.isEmpty() || !Character.isJavaIdentifierStart(result.charAt(0))) {
            return "M_" + result;
        }
        return result;
    }
}
