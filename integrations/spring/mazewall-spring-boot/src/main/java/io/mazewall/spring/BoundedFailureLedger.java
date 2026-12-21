package io.mazewall.spring;

/** Bounded, lock-confined failure and owner-history ledger for owner-bound lifecycle retirement. */
final class BoundedFailureLedger {
    private final IllegalStateException unexpectedRetirement =
            new IllegalStateException("Unexpected owner retirement result");
    private Throwable startupFailure;
    private Throwable metadataFailure;
    private volatile Throwable retirementFailure;
    private Throwable firstOwnerHistory;
    private Throwable secondOwnerHistory;
    private Error deliveredFatal;
    private Error secondDeliveredFatal;

    void recordStartupFailure(Throwable failure) { startupFailure = failure; }
    Throwable startupFailure() { return startupFailure; }
    void recordMetadataFailure(Throwable metadata) { metadataFailure = metadata; }
    void recordRetirementFailure(Throwable failure) { retirementFailure = failure; }
    Throwable retirementFailure() { return retirementFailure; }

    Throwable opaqueFailure() {
        return metadataFailure != null ? metadataFailure : retirementFailure;
    }

    boolean hasOpaqueFailure() {
        return retirementFailure != null || metadataFailure != null;
    }

    void recordOwnerHistory(Throwable history) {
        if (history != null && history != startupFailure
                && history != firstOwnerHistory && history != secondOwnerHistory) {
            if (firstOwnerHistory == null) firstOwnerHistory = history;
            else if (secondOwnerHistory == null) secondOwnerHistory = history;
            else retirementFailure = history;
        }
    }

    void recordUnexpectedOwnerResult() {
        retirementFailure = unexpectedRetirement;
    }

    boolean claimUnknownFatal(Error fatal) {
        boolean deliver = fatal != deliveredFatal && fatal != secondDeliveredFatal && fatal != startupFailure;
        if (deliver) {
            if (deliveredFatal == null) deliveredFatal = fatal;
            else if (secondDeliveredFatal == null) secondDeliveredFatal = fatal;
            else retirementFailure = fatal;
        }
        return deliver;
    }
}
