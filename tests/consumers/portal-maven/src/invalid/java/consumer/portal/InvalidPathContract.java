package consumer.portal;

import io.mazewall.portal.processor.PortalContract;
import java.nio.file.Path;

@PortalContract
public interface InvalidPathContract {
    String read(Path path);
}
