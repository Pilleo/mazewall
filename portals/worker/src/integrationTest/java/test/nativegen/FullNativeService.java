package test.nativegen;

import dev.mazewall.portal.Capability;
import dev.mazewall.portal.PortalBlob;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jetbrains.annotations.Nullable;

/** Full-surface contract exercised end-to-end in a GraalVM 25 Native Image worker binary. */
public interface FullNativeService {
    enum Priority {
        URGENT,
        LOW,
        MEDIUM
    }

    final class EmptyOutcome implements Outcome {
        public static final EmptyOutcome INSTANCE = new EmptyOutcome();

        private EmptyOutcome() {}
    }

    sealed interface Outcome permits RichOutcome, EmptyOutcome {}

    record Tag(String key, @Nullable String note) {}

    record RichOutcome(
            String summary,
            Priority priority,
            List<Tag> tags,
            Set<String> labels,
            Optional<Tag> primaryTag,
            Map<Priority, List<Tag>> byPriority,
            @Nullable Integer score)
            implements Outcome {}

    class DomainException extends Exception {
        public DomainException(String message) {
            super(message);
        }
    }

    class DetailedDomainException extends DomainException {
        public DetailedDomainException(String message) {
            super(message);
        }
    }

    int add(int a, int b);

    String echoText(String input);

    byte[] reverseBytes(byte[] data);

    Outcome transform(Outcome input);

    String readGrantedFile(Capability.ReadFd input);

    PortalBlob transformBlob(PortalBlob input, byte xorMask);

    String failChecked(int mode) throws DomainException, DetailedDomainException;

    default String defaultVersion() {
        return "v5-default";
    }
}
