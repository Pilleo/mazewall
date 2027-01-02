module dev.mazewall.platform {
    requires transitive kotlin.stdlib;
    requires java.management;

    exports dev.mazewall.platform;
    exports dev.mazewall.platform.function;
    exports dev.mazewall.platform.lifecycle;
    exports dev.mazewall.platform.process;
    exports dev.mazewall.platform.syscall;

    exports dev.mazewall.platform.fd to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound,
        dev.mazewall.kernelhound.portals,
        dev.mazewall.portal.runtime,
        dev.mazewall.portal.worker;
    exports dev.mazewall.ffi to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound,
        dev.mazewall.portal.runtime,
        dev.mazewall.portal.worker;
    exports dev.mazewall.ffi.memory to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound,
        dev.mazewall.portal.runtime,
        dev.mazewall.portal.worker;
    exports dev.mazewall.platform.engine to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound,
        dev.mazewall.portal.runtime,
        dev.mazewall.portal.worker;
    exports dev.mazewall.platform.socket to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound,
        dev.mazewall.portal.runtime,
        dev.mazewall.portal.worker;

    exports dev.mazewall.ffi.networking to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound,
        dev.mazewall.portal.runtime,
        dev.mazewall.portal.worker;

    exports dev.mazewall.ffi.internal to
        dev.mazewall.enforcer,
        dev.mazewall.profiler;
    exports dev.mazewall.platform.daemon to
        dev.mazewall.enforcer,
        dev.mazewall.profiler;
    exports dev.mazewall.platform.seccomp to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound;
    exports dev.mazewall.platform.seccomp.daemon to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound;
    exports dev.mazewall.platform.cgroup to
        dev.mazewall.portal.runtime,
        dev.mazewall.portal.worker,
        dev.mazewall.enforcer;
    exports dev.mazewall.platform.subprocess to
        dev.mazewall.enforcer,
        dev.mazewall.profiler,
        dev.mazewall.kernelhound,
        dev.mazewall.portal.runtime,
        dev.mazewall.portal.worker;
}
