package dev.mazewall.spring.starter;

import dev.mazewall.enforcer.api.ReviewedOperationArtifact;
import dev.mazewall.spring.DomainLifecycle;
import dev.mazewall.spring.SpringTransactionGuard;
import java.util.Objects;

/**
 * Declarative registration binding a {@code @MazewallOperation} bean to an explicit
 * {@link DomainLifecycle} or reviewed artifact.
 */
public final class MazewallOperationRegistration {
    private final String beanName;
    private final String operationId;
    private final Class<?> contract;
    private final ReviewedOperationArtifact artifact;
    private final DomainLifecycle lifecycle;
    private final SpringTransactionGuard jdbcGuard;

    private MazewallOperationRegistration(String beanName, String operationId, Class<?> contract,
                                          ReviewedOperationArtifact artifact, DomainLifecycle lifecycle,
                                          SpringTransactionGuard jdbcGuard) {
        if (beanName == null || beanName.isBlank()) {
            throw new IllegalArgumentException("Non-blank beanName is required");
        }
        if (operationId == null || operationId.isBlank()) {
            throw new IllegalArgumentException("Non-blank operationId is required");
        }
        this.beanName = beanName;
        this.operationId = operationId;
        this.contract = contract;
        this.artifact = artifact;
        this.lifecycle = lifecycle;
        this.jdbcGuard = jdbcGuard;
    }

    /** Declares an operation binding by bean name, operation ID, and optional interface contract. */
    public static MazewallOperationRegistration forOperation(String beanName, String operationId, Class<?> contract) {
        return new MazewallOperationRegistration(
                beanName, operationId, Objects.requireNonNull(contract), null, null, null);
    }

    /** Declares an operation binding backed by a reviewed artifact and explicit domain lifecycle. */
    public static MazewallOperationRegistration forReviewedArtifact(
            ReviewedOperationArtifact artifact, DomainLifecycle lifecycle) {
        return forReviewedArtifact(artifact, lifecycle, null);
    }

    /** Declares a transactional operation binding backed by a reviewed artifact, lifecycle, and JDBC guard. */
    public static MazewallOperationRegistration forReviewedArtifact(
            ReviewedOperationArtifact artifact, DomainLifecycle lifecycle, SpringTransactionGuard jdbcGuard) {
        Objects.requireNonNull(artifact);
        Objects.requireNonNull(lifecycle);
        String beanName = artifact.getBinding().getAdapterIdentity().get("beanName");
        String operationId = artifact.getBinding().getOperationId();
        return new MazewallOperationRegistration(beanName, operationId, null, artifact, lifecycle, jdbcGuard);
    }

    public String beanName() { return beanName; }
    public String operationId() { return operationId; }
    public Class<?> contract() { return contract; }
    public ReviewedOperationArtifact artifact() { return artifact; }
    public DomainLifecycle lifecycle() { return lifecycle; }
    public SpringTransactionGuard jdbcGuard() { return jdbcGuard; }

    public boolean covers(String candidateBeanName, String candidateOperationId) {
        return beanName.equals(candidateBeanName) && operationId.equals(candidateOperationId);
    }
}
