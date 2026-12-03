package fixture;

import io.mazewall.portal.PortalCallException;
import io.mazewall.portal.PortalInvocationEvidence;
import io.mazewall.portal.PortalRemoteCallException;
import io.mazewall.portal.PortalRuntime;
import io.mazewall.portal.PortalRuntimeConfig;
import io.mazewall.portal.PortalRuntimeLimits;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

public final class PackagedPersonCheck {
    private static final int MAX_BODY_BYTES = 1024;

    public static void main(String[] args) throws Exception {
        requireAbsent("fixture.PersonParserWorker");
        requireAbsent("io.micronaut.json.JsonMapper");
        var limits = new PortalRuntimeLimits(1, 3, 5_000, 30_000, 15_000, MAX_BODY_BYTES + Integer.BYTES, 512, 0);
        var config = PortalRuntimeConfig.loadBaseline(PersonParser.class.getClassLoader(), Path.of(args[0]), limits);
        ProcessHandle worker;
        try (var runtime = PortalRuntime.open(config)) {
            long pid = runtime.warmUp().getFirst().getWorkerPids().getFirst();
            worker = ProcessHandle.of(pid).orElseThrow();
            if (worker.parent().orElseThrow().pid() != ProcessHandle.current().pid()) {
                throw new AssertionError("parser is not a child of the host JVM");
            }
            var parser = runtime.get(PersonParser.class);
            expectResult(parser, PersonCases.ACCEPTED.getFirst());
            expectRejectedAge(parser);
            expectOversizeRejection(parser);
            expectResult(parser, PersonCases.ACCEPTED.getLast());
            var projected = expectResult(parser, PersonCases.IGNORED_DISPLAY_LABEL);
            var displayLabel = projected.lastName() + ", " + projected.firstName();
            if (!"Ng, Avery".equals(displayLabel)) {
                throw new AssertionError("incorrect host-derived label: " + displayLabel);
            }
            if (!runtime.health().getFirst().getWorkerPids().equals(List.of(pid))) {
                throw new AssertionError("worker changed after a completed parser rejection");
            }
        }
        worker.onExit().get(5, TimeUnit.SECONDS);
        System.out.println("PACKAGED_PERSON_WORKER_OK");
    }

    private static PersonParser.ParsedPerson expectResult(PersonParser parser, PersonCases.Accepted input) throws IOException {
        var observed = parser.parse(input.body());
        if (!input.expected().equals(observed)) {
            throw new AssertionError("expected " + input.expected() + ", received " + observed);
        }
        return observed;
    }

    private static void expectRejectedAge(PersonParser parser) throws IOException {
        try {
            parser.parse(PersonCases.invalidAge());
            throw new AssertionError("worker accepted invalid age");
        } catch (PortalRemoteCallException rejection) {
            if (rejection.getEvidence() != PortalInvocationEvidence.COMPLETED
                || !PersonCases.INVALID_AGE_FAILURE.equals(rejection.getRemoteType())) {
                throw rejection;
            }
        }
    }

    private static void expectOversizeRejection(PersonParser parser) throws IOException {
        try {
            parser.parse(new byte[MAX_BODY_BYTES + 1]);
            throw new AssertionError("oversized input entered the worker");
        } catch (PortalCallException rejection) {
            if (rejection.getEvidence() != PortalInvocationEvidence.NOT_STARTED) {
                throw rejection;
            }
        }
    }

    private static void requireAbsent(String name) {
        try {
            Class.forName(name, false, PersonParser.class.getClassLoader());
            throw new AssertionError(name + " is available in the host JVM");
        } catch (ClassNotFoundException expected) {
            // The serde parser and its DTO are only in the packaged worker.
        }
    }

    private PackagedPersonCheck() {}
}
