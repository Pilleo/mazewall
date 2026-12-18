package io.mazewall.spring;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import org.junit.jupiter.api.Test;

class SpringOperationOriginTest {
    static class Selected {}
    static class Declaring {}

    @Test void sameOriginDoesNotInvokeUrlEqualityHandlers() throws Exception {
        var handler = new URLStreamHandler() {
            @Override protected URLConnection openConnection(URL url) { throw new AssertionError("Origin comparison opened a connection"); }
            @Override protected boolean equals(URL first, URL second) { throw new AssertionError("Origin comparison invoked URL equality"); }
        };
        var loader = new OriginLoader();
        Class<?> selected = loader.define(Selected.class, customHandlerUrl("file:/fixture/ordinary.jar", handler));
        Class<?> declaring = loader.define(Declaring.class, customHandlerUrl("file:/fixture/ordinary.jar", handler));

        assertTrue(assertDoesNotThrow(() -> SpringOperationBinder.sameOrdinaryJarOrigin(selected, declaring)));
    }

    @Test void equivalentLocalFileUrisMatchButDifferentJarsOrLoadersDoNot() throws Exception {
        var loader = new OriginLoader();
        var selected = loader.define(Selected.class, URI.create("file:/fixture/ordinary.jar").toURL());
        var declaring = loader.define(Declaring.class, URI.create("file:///fixture/ordinary.jar").toURL());
        assertTrue(SpringOperationBinder.sameOrdinaryJarOrigin(selected, declaring));
        var other = new OriginLoader();
        assertFalse(SpringOperationBinder.sameOrdinaryJarOrigin(selected, other.define(Declaring.class, URI.create("file:/fixture/ordinary.jar").toURL())));
        var different = new OriginLoader();
        assertFalse(SpringOperationBinder.sameOrdinaryJarOrigin(different.define(Selected.class, URI.create("file:/fixture/ordinary.jar").toURL()),
                different.define(Declaring.class, URI.create("file:/fixture/other.jar").toURL())));
    }

    @Test void hostAliasesAndMalformedOrMissingLocationsAreNotApproval() throws Exception {
        for (URL location : new URL[] {
                URI.create("file://localhost/fixture/ordinary.jar").toURL(),
                malformedUrl("file:/fixture/bad path.jar"),
                null,
        }) {
            var loader = new OriginLoader();
            var selected = loader.define(Selected.class, URI.create("file:/fixture/ordinary.jar").toURL());
            var declaring = loader.define(Declaring.class, location);
            assertFalse(assertDoesNotThrow(() -> SpringOperationBinder.sameOrdinaryJarOrigin(selected, declaring)));
        }
    }

    @Test void identicalMalformedLocationsAndMissingCodeSourcesDoNotMatch() throws Exception {
        var malformed = malformedUrl("file:/fixture/bad path.jar");
        var malformedLoader = new OriginLoader();
        var selected = malformedLoader.define(Selected.class, malformed);
        var declaring = malformedLoader.define(Declaring.class, malformed);
        assertFalse(SpringOperationBinder.sameOrdinaryJarOrigin(selected, declaring));

        var missingLoader = new OriginLoader();
        var selectedWithoutSource = missingLoader.defineWithCodeSource(Selected.class, null);
        var declaringWithoutSource = missingLoader.defineWithCodeSource(Declaring.class, null);
        assertFalse(SpringOperationBinder.sameOrdinaryJarOrigin(selectedWithoutSource, declaringWithoutSource));
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Intentionally non-URI URL syntax cannot be constructed via URI.create().toURL().
    @SuppressWarnings("deprecation")
    private static URL malformedUrl(String spec) throws MalformedURLException {
        return new URL(spec);
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Custom URLStreamHandler injection requires java.net.URL(URL, String, URLStreamHandler).
    @SuppressWarnings("deprecation")
    private static URL customHandlerUrl(String spec, URLStreamHandler handler) throws MalformedURLException {
        return new URL(null, spec, handler);
    }

    private static final class OriginLoader extends ClassLoader {
        OriginLoader() { super(SpringOperationOriginTest.class.getClassLoader()); }

        Class<?> define(Class<?> template, URL location) throws IOException {
            return defineWithCodeSource(template, new CodeSource(location, (Certificate[]) null));
        }

        Class<?> defineWithCodeSource(Class<?> template, CodeSource source) throws IOException {
            try (var input = template.getResourceAsStream("/" + template.getName().replace('.', '/') + ".class")) {
                assertNotNull(input);
                byte[] bytes = input.readAllBytes();
                return defineClass(template.getName(), bytes, 0, bytes.length, new ProtectionDomain(source, null, this, null));
            }
        }
    }
}
