module dev.mazewall.kernelhound.portals {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.kernelhound;
    requires transitive dev.mazewall.portal.runtime;
    requires transitive dev.mazewall.portal.testing;
    requires dev.mazewall.platform;
    requires dev.mazewall.enforcer;
    requires static org.jetbrains.annotations;

    exports dev.mazewall.kernelhound.portals.api;
}
