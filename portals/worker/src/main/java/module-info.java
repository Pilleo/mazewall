module io.mazewall.portal.worker {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.portal.runtime;
    requires io.mazewall.platform;
    requires io.mazewall.enforcer;

    exports io.mazewall.portal.worker;
}
