module dev.mazewall.portal.runtime {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.platform;
    requires transitive dev.mazewall.enforcer;
    requires java.logging;
    requires jdk.net;
    requires static jdk.jfr;

    exports dev.mazewall.portal;
    exports dev.mazewall.portal.wire;

    exports dev.mazewall.portal.spi to
        dev.mazewall.portal.worker,
        dev.mazewall.portal.codegen,
        dev.mazewall.portal.testing;

    exports dev.mazewall.portal.spi.schema to
        dev.mazewall.portal.worker,
        dev.mazewall.portal.codegen,
        dev.mazewall.portal.processor,
        dev.mazewall.portal.testing;
}
