// @ref: docs/architecture/portals.md

/** JPMS descriptor for the build-agnostic JSR-269 portal contract validator and Path A code generator. */
module io.mazewall.portal.processor {
    requires transitive java.compiler;
    requires io.mazewall.portal.runtime;

    exports io.mazewall.portal.processor;
    exports io.mazewall.portal.processor.internal to
            io.mazewall.portal.codegen;

    provides javax.annotation.processing.Processor with
            io.mazewall.portal.processor.PortalContractProcessor,
            io.mazewall.portal.processor.PortalNativeEntrypointProcessor;
}
