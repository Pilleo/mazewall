module dev.mazewall.portal.worker {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.portal.runtime;
    requires dev.mazewall.platform;
    requires dev.mazewall.enforcer;
    requires static java.logging;

    uses dev.mazewall.portal.worker.NativeIsolateExecutor;

    exports dev.mazewall.portal.worker;
}
