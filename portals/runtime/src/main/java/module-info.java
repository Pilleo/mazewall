module io.mazewall.portal.runtime {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.platform;
    requires transitive io.mazewall.enforcer;
    requires java.logging;
    requires jdk.net;
    requires static jdk.jfr;

    exports io.mazewall.portal;
    exports io.mazewall.portal.wire;

    exports io.mazewall.portal.spi to
        io.mazewall.portal.worker,
        io.mazewall.portal.codegen,
        io.mazewall.portal.testing;

    exports io.mazewall.portal.spi.schema to
        io.mazewall.portal.worker,
        io.mazewall.portal.codegen,
        io.mazewall.portal.processor,
        io.mazewall.portal.testing;
}
