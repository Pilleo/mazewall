module io.mazewall.enforcer {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.platform;
    requires transitive io.mazewall.sbob.schema;
    requires transitive kotlinx.serialization.core;
    requires transitive kotlinx.serialization.json;
    requires static kotlinx.coroutines.core;
    requires static org.jetbrains.annotations;
    requires java.logging;
    requires java.management;

    exports io.mazewall.enforcer;
    exports io.mazewall.enforcer.api;
    exports io.mazewall.enforcer.api.execution;
    exports io.mazewall.enforcer.diagnostics;
    exports io.mazewall.sbob;

    exports io.mazewall.enforcer.internal to io.mazewall.profiler;
    exports io.mazewall.enforcer.internal.seccomp to io.mazewall.profiler;
    exports io.mazewall.enforcer.subprocess to io.mazewall.profiler;
    exports io.mazewall.ffi.enforcer to io.mazewall.profiler;
    exports io.mazewall.ffi.enforcer.networking to io.mazewall.profiler;
    exports io.mazewall.landlock to io.mazewall.profiler;
    exports io.mazewall.seccomp to io.mazewall.profiler;

    uses io.mazewall.enforcer.diagnostics.ViolationMatcher;
}
