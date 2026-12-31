module dev.mazewall.enforcer {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.platform;
    requires static kotlinx.coroutines.core;
    requires static org.jetbrains.annotations;
    requires java.logging;
    requires java.management;

    exports dev.mazewall.enforcer.api;
    exports dev.mazewall.enforcer.api.execution;
    exports dev.mazewall.enforcer.diagnostics;

    exports dev.mazewall.enforcer.internal.seccomp to dev.mazewall.profiler;
    exports dev.mazewall.enforcer.subprocess to dev.mazewall.profiler;
    exports dev.mazewall.ffi.enforcer.networking to dev.mazewall.profiler;
    exports dev.mazewall.landlock to dev.mazewall.profiler;
    exports dev.mazewall.seccomp to
        dev.mazewall.profiler,
        dev.mazewall.kernelhound;

    uses dev.mazewall.enforcer.api.ViolationMatcher;
}
