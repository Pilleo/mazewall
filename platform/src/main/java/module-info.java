module io.mazewall.platform {
    requires transitive kotlin.stdlib;
    requires java.management;

    exports io.mazewall.platform;
    exports io.mazewall.platform.function;
    exports io.mazewall.platform.lifecycle;
    exports io.mazewall.platform.process;
    exports io.mazewall.platform.syscall;

    exports io.mazewall.platform.fd to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing,
        io.mazewall.portal.runtime,
        io.mazewall.portal.worker;
    exports io.mazewall.ffi to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing,
        io.mazewall.portal.runtime,
        io.mazewall.portal.worker;
    exports io.mazewall.ffi.memory to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing,
        io.mazewall.portal.runtime,
        io.mazewall.portal.worker;
    exports io.mazewall.platform.engine to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing,
        io.mazewall.portal.runtime,
        io.mazewall.portal.worker;
    exports io.mazewall.platform.socket to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing,
        io.mazewall.portal.runtime,
        io.mazewall.portal.worker;

    exports io.mazewall.ffi.networking to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing,
        io.mazewall.portal.runtime,
        io.mazewall.portal.worker;

    exports io.mazewall.ffi.internal to
        io.mazewall.enforcer,
        io.mazewall.profiler;
    exports io.mazewall.platform.daemon to
        io.mazewall.enforcer,
        io.mazewall.profiler;
    exports io.mazewall.platform.seccomp to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing;
    exports io.mazewall.platform.seccomp.daemon to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing;
    exports io.mazewall.platform.cgroup to
        io.mazewall.portal.runtime,
        io.mazewall.portal.worker,
        io.mazewall.enforcer;
    exports io.mazewall.platform.subprocess to
        io.mazewall.enforcer,
        io.mazewall.profiler,
        io.mazewall.testing,
        io.mazewall.portal.runtime,
        io.mazewall.portal.worker;
}
