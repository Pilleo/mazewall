// @ref: docs/architecture/portals.md

/** JPMS descriptor for the build-agnostic JSR-269 portal contract validator. */
module io.mazewall.portal.processor {
    requires transitive java.compiler;
    requires io.mazewall.portal.runtime;

    exports io.mazewall.portal.processor;

    provides javax.annotation.processing.Processor with
        io.mazewall.portal.processor.PortalContractProcessor;
}
