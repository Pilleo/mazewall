package fixture;

import dev.mazewall.portal.PortalRuntime;
import dev.mazewall.portal.PortalCallException;
import dev.mazewall.portal.PortalDenialCoverage;
import dev.mazewall.portal.PortalDenialCursor;
import dev.mazewall.portal.PortalDenialGapReason;
import dev.mazewall.portal.PortalDenialObservation;
import dev.mazewall.portal.PortalDenialReader;
import dev.mazewall.portal.PortalDenialRecord;
import dev.mazewall.portal.PortalDenialSource;
import dev.mazewall.portal.PortalInvocationEvidence;
import dev.mazewall.portal.PortalRemoteCallException;
import dev.mazewall.portal.PortalRuntimeOptions;
import java.nio.file.Files;
import java.nio.file.Path;

/** Opt-in packaged control for an operator's audit collector. */
public final class PortalLandlockAuditConsumer {
    public static void main(String[] args) throws Exception {
        var fixture = Path.of(args[0]).toRealPath();
        boolean observing = args.length >= 2;
        if (!Files.isRegularFile(fixture)) {
            throw new IllegalArgumentException("The audit fixture must be a regular file");
        }
        try (var stream = Files.newInputStream(fixture)) {
            if (stream.read() < 0) throw new IllegalArgumentException("The audit fixture must contain data");
        }

        ProcessHandle worker;
        var config = JavaDigestConsumer.configuration();
        try (var runtime = observing
                ? PortalRuntime.open(
                        config,
                        PortalRuntimeOptions.builder()
                                .observation(new PortalDenialObservation(Path.of(args[1]), "root", true))
                                .build())
                : PortalRuntime.open(config)) {
            worker = JavaDigestConsumer.readyWorker(runtime);
            System.out.println("FIXTURE_WORKER_PID=" + worker.pid());
            var service = runtime.get(Digest.class);
            var reader = runtime.getDenials();
            var cursor = reader.cursor();
            if (observing) {
                try {
                    service.denyWithoutKernelAccess(fixture.toString());
                    throw new AssertionError("Expected the fixture's guest exception");
                } catch (PortalRemoteCallException failure) {
                    if (!failure.getRemoteType().equals(java.nio.file.AccessDeniedException.class.getName())) throw failure;
                }
                var until = System.nanoTime() + java.time.Duration.ofSeconds(1).toNanos();
                while (System.nanoTime() < until) {
                    var batch = reader.read(cursor, 64);
                    cursor = batch.getNext();
                    if (batch.getRecords().stream().anyMatch(PortalDenialRecord.Observed.class::isInstance)) {
                        throw new AssertionError("Guest exception generated false denial evidence");
                    }
                    Thread.sleep(25);
                }
                System.out.println("PORTAL_GUEST_EXCEPTION_NO_EVIDENCE");
            }
            if (service.canReadAuditFixture(fixture.toString())) {
                throw new AssertionError("The Portal worker read the audit fixture");
            }
            if (observing) {
                var until = System.nanoTime() + java.time.Duration.ofSeconds(5).toNanos();
                boolean found = false;
                while (!found && System.nanoTime() < until) {
                    var batch = reader.read(cursor, 64);
                    cursor = batch.getNext();
                    found = batch.getRecords().stream().anyMatch(record ->
                        record instanceof PortalDenialRecord.Observed observed
                            && observed.getDenial().getSource() == PortalDenialSource.LANDLOCK
                            && observed.getDenial().getIsolationGroup().equals("digest")
                            && observed.getDenial().getOperation().equals("fs.read_file")
                    );
                    if (!found) Thread.sleep(25);
                }
                if (!found) throw new AssertionError("Missing worker-bound Landlock evidence");
                System.out.println("PORTAL_LANDLOCK_EVIDENCE_OK");
            }
            if (args.length == 3) verifyOutage(reader, cursor, service, Path.of(args[2]));
        }
        JavaDigestConsumer.requireRetired(worker);
        System.out.println("PORTAL_LANDLOCK_DENIAL_CAUGHT");
    }

    private static void verifyOutage(PortalDenialReader reader, PortalDenialCursor cursor, Digest service, Path marker)
            throws Exception {
        Files.createFile(marker);
        var until = System.nanoTime() + java.time.Duration.ofSeconds(8).toNanos();
        boolean sawGap = false;
        while (System.nanoTime() < until) {
            var batch = reader.read(cursor, 64);
            cursor = batch.getNext();
            sawGap |= batch.getRecords().stream().anyMatch(record ->
                record instanceof PortalDenialRecord.Gap gap && gap.getReason() == PortalDenialGapReason.SOURCE_LOSS
            );
            if (sawGap && reader.getCoverage() instanceof PortalDenialCoverage.Unavailable) break;
            Thread.sleep(25);
        }
        if (!sawGap || !(reader.getCoverage() instanceof PortalDenialCoverage.Unavailable)) {
            throw new AssertionError("Collector outage did not invalidate coverage");
        }
        try {
            service.sha256(new byte[] {1});
            throw new AssertionError("Required observation admitted a call after collector loss");
        } catch (PortalCallException failure) {
            if (failure.getEvidence() != PortalInvocationEvidence.NOT_STARTED) throw failure;
        }
        System.out.println("PORTAL_AUDIT_OUTAGE_NOT_STARTED");
    }
}
