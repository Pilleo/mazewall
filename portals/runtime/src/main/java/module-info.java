module io.mazewall.portal.runtime {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.platform;
    requires transitive io.mazewall.enforcer;
    requires java.logging;
    requires jdk.net;

    exports io.mazewall.portal;
}
