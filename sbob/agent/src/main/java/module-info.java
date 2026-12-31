module dev.mazewall.sbob.agent {
    requires transitive kotlin.stdlib;
    requires transitive dev.mazewall.sbob.runtime;
    requires transitive java.instrument;
    requires java.management;
    requires jdk.management;

    exports dev.mazewall.sbob.agent;
}
