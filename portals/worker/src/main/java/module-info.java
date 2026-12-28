module io.mazewall.portal.worker {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.portal.runtime;
    requires io.mazewall.platform;
    requires io.mazewall.enforcer;
    requires static java.logging;

    uses io.mazewall.portal.worker.NativeIsolateExecutor;

    exports io.mazewall.portal.worker;
}
