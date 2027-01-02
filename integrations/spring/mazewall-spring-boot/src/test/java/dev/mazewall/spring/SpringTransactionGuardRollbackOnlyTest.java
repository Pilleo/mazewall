package dev.mazewall.spring;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.transaction.NoTransactionException;
import org.springframework.transaction.support.SimpleTransactionStatus;

class SpringTransactionGuardRollbackOnlyTest {
    @Test
    void returnsFalseWhenNoTransactionOrIllegalState() {
        assertFalse(SpringTransactionGuard.isCurrentTransactionRollbackOnly(() -> {
            throw new NoTransactionException("no active transaction");
        }));
        assertFalse(SpringTransactionGuard.isCurrentTransactionRollbackOnly(() -> {
            throw new IllegalStateException("not bound");
        }));
    }

    @Test
    void returnsRollbackOnlyFlagFromActiveTransaction() {
        SimpleTransactionStatus status = new SimpleTransactionStatus();
        assertFalse(SpringTransactionGuard.isCurrentTransactionRollbackOnly(() -> status));
        status.setRollbackOnly();
        assertTrue(SpringTransactionGuard.isCurrentTransactionRollbackOnly(() -> status));
    }

    @Test
    void propagatesErrorAndUnexpectedRuntimeException() {
        AssertionError fatal = new AssertionError("fatal jvm error");
        assertThrows(AssertionError.class, () -> SpringTransactionGuard.isCurrentTransactionRollbackOnly(() -> {
            throw fatal;
        }));
        IllegalArgumentException unexpected = new IllegalArgumentException("unexpected bug");
        assertThrows(IllegalArgumentException.class, () -> SpringTransactionGuard.isCurrentTransactionRollbackOnly(() -> {
            throw unexpected;
        }));
    }
}
