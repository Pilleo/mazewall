package test.nativegen;

/** Intentionally drifted contract used to prove Path A fail-closed schema fingerprint checks. */
public interface DriftedFullNativeService {
    int add(int a, int b);

    String driftedExtraMethod();
}
