module io.mazewall.sbob.agent {
    requires transitive kotlin.stdlib;
    requires transitive io.mazewall.sbob.runtime;
    requires transitive java.instrument;
    requires java.management;
    requires jdk.management;

    exports io.mazewall.sbob.agent;
}
