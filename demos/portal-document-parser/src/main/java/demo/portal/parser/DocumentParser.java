package demo.portal.parser;

import dev.mazewall.portal.PortalBlob;

/** Zero-plugin Portal contract isolating untrusted image parsing inside a sandboxed worker JVM. */
public interface DocumentParser {
    ParsedDocument parseImage(PortalBlob input);
}
