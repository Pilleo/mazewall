package fixture;

import dev.mazewall.portal.PortalCallException;
import dev.mazewall.portal.PortalInvocationEvidence;
import dev.mazewall.portal.PortalRemoteCallException;
import dev.mazewall.portal.PortalRuntime;
import dev.mazewall.portal.PortalRuntimeConfig;
import dev.mazewall.portal.PortalRuntimeLimits;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

public final class PackagedPersonCheck {
    private static final int MAX_BODY_BYTES = 1024;

    private enum HostAccess { VIEWER, REVIEWER }

    private record PersonView(String displayLabel, HostAccess access) {
        static PersonView from(PersonParser.ParsedPerson person, HostAccess authenticatedAccess) {
            return new PersonView(person.lastName() + ", " + person.firstName(), authenticatedAccess);
        }

        boolean canReview() {
            return access == HostAccess.REVIEWER;
        }
    }

    public static void main(String[] args) throws Exception {
        requireAbsent("fixture.PersonParserWorker");
        requireAbsent("io.micronaut.json.JsonMapper");
        var limits = PortalRuntimeLimits.builder()
            .workers(1)
            .maxAdmissions(3)
            .callTimeout(java.time.Duration.ofSeconds(5))
            .startupTimeout(java.time.Duration.ofSeconds(30))
            .closeTimeout(java.time.Duration.ofSeconds(15))
            .maxRequestBytes(MAX_BODY_BYTES + Integer.BYTES)
            .maxResponseBytes(512)
            .maxCapabilities(0)
            .build();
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
            expectParserRejection(parser, PersonCases.invalidAge(), PersonCases.INVALID_AGE_FAILURE);
            expectParserRejection(parser, PersonCases.undeclaredAccess(), "io.micronaut.serde.exceptions.SerdeException");
            expectOversizeRejection(parser);
            expectResult(parser, PersonCases.ACCEPTED.getLast());
            var projected = expectResult(parser, PersonCases.IGNORED_DISPLAY_LABEL);
            var viewer = PersonView.from(projected, HostAccess.VIEWER);
            var reviewer = PersonView.from(projected, HostAccess.REVIEWER);
            if (!"Ng, Avery".equals(viewer.displayLabel()) || viewer.canReview() || !reviewer.canReview()) {
                throw new AssertionError("display or review access did not follow host policy");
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

    private static void expectParserRejection(PersonParser parser, byte[] body, String expectedType) throws IOException {
        try {
            parser.parse(body);
            throw new AssertionError("worker accepted rejected input");
        } catch (PortalRemoteCallException rejection) {
            if (rejection.getEvidence() != PortalInvocationEvidence.COMPLETED
                || !expectedType.equals(rejection.getRemoteType())) {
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
