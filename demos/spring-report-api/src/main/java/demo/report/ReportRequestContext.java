package demo.report;

import dev.mazewall.enforcer.api.execution.InvocationContextBridge;
import dev.mazewall.spring.SpringSecurityContextBridge;
import dev.mazewall.spring.SpringTransactionEffects;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Per-request metadata only. No servlet request, connection, credentials or global receipt registry. */
final class ReportRequestContext {
    private static final ScopedValue<Receipt> CURRENT = ScopedValue.newInstance();
    static final AtomicInteger bodyEntries = new AtomicInteger();
    static final AtomicInteger cleanContexts = new AtomicInteger();
    static final class Receipt {
        final String id = UUID.randomUUID().toString();
        volatile boolean bodyEntered;
        final AtomicReference<SpringTransactionEffects.Completion> transaction = new AtomicReference<>();
        String transactionOutcome() {
            var completed = transaction.get();
            return completed == null || completed.transactions().isEmpty() ? "UNKNOWN" : completed.transactions().getFirst().outcome().name();
        }
    }
    static Receipt current() { return CURRENT.isBound() ? CURRENT.get() : null; }
    static <T> T with(Receipt receipt, Callable<T> body) throws Exception {
        return ScopedValue.where(CURRENT, receipt).call(body::call);
    }
    static void bodyStarted(String id) {
        var receipt = current();
        if (receipt != null) {
            if (!receipt.id.equals(id)) throw new IllegalStateException("Request correlation changed before body entry");
            receipt.bodyEntered = true;
            bodyEntries.incrementAndGet();
        }
    }
    static InvocationContextBridge bridge(SpringTransactionEffects effects, AtomicReference<Thread> worker) {
        return new SpringSecurityContextBridge();
    }
}
