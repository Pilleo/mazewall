module dev.mazewall.kernelhound {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.platform;
    requires dev.mazewall.enforcer;
    requires static jdk.jfr;
    requires static kotlinx.coroutines.core;
    requires static org.jetbrains.annotations;
    requires static org.junit.platform.launcher;
    requires java.logging;
    requires java.management;

    exports dev.mazewall.kernelhound.api;
    exports dev.mazewall.kernelhound.spi to dev.mazewall.kernelhound.sbob, dev.mazewall.kernelhound.portals;
}
