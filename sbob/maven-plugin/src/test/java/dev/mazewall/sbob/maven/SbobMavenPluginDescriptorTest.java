package dev.mazewall.sbob.maven;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Stream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.maven.plugin.descriptor.PluginDescriptor;
import org.apache.maven.plugin.descriptor.PluginDescriptorBuilder;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

class SbobMavenPluginDescriptorTest {
    private static final int JDK_17_MAJOR = 61;

    @Test
    void compiledMainClassesTargetJdk17() throws IOException, URISyntaxException {
        Path classesRoot = Path.of(SbobXrayMojo.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        assertTrue(Files.isDirectory(classesRoot), "Expected compiled classes directory: " + classesRoot);
        List<Path> classFiles;
        try (Stream<Path> walk = Files.walk(classesRoot)) {
            classFiles = walk.filter(p -> p.toString().endsWith(".class")).sorted().toList();
        }
        assertFalse(classFiles.isEmpty(), "Expected compiled main classes under " + classesRoot);
        for (Path classFile : classFiles) {
            try (DataInputStream in = new DataInputStream(Files.newInputStream(classFile))) {
                int magic = in.readInt();
                assertEquals(0xCAFEBABE, magic, "Invalid classfile magic: " + classFile);
                in.readUnsignedShort(); // minor
                int major = in.readUnsignedShort();
                assertEquals(JDK_17_MAJOR, major, "Class " + classFile + " must target JDK 17 (major 61)");
            }
        }
    }

    @Test
    void pluginDescriptorMatchesMojoFieldsOneToOneAndParsesWithMaven() throws Exception {
        Document doc = parsePluginXml();
        Element root = doc.getDocumentElement();
        assertEquals("plugin", root.getTagName());
        assertEquals("dev.mazewall.sbob", childText(root, "groupId"));
        assertEquals("sbob-maven-plugin", childText(root, "artifactId"));
        assertEquals("sbob", childText(root, "goalPrefix"));
        assertEquals("false", childText(root, "isolatedRealm"));
        assertEquals("true", childText(root, "inheritedByDefault"));

        String descriptorVersion = childText(root, "version");
        Properties pomProps = readPomProperties();
        assertEquals("dev.mazewall.sbob", pomProps.getProperty("groupId"));
        assertEquals("sbob-maven-plugin", pomProps.getProperty("artifactId"));
        assertEquals(descriptorVersion, pomProps.getProperty("version"));

        // Verify Maven 3.9 PluginDescriptorBuilder parses plugin.xml cleanly
        try (InputStream in = openResource("META-INF/maven/plugin.xml");
                InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            PluginDescriptor descriptor = new PluginDescriptorBuilder().build(reader);
            assertEquals("dev.mazewall.sbob", descriptor.getGroupId());
            assertEquals("sbob-maven-plugin", descriptor.getArtifactId());
            assertEquals("sbob", descriptor.getGoalPrefix());
            assertEquals(4, descriptor.getMojos().size());
        }

        Map<String, Class<?>> expectedMojos = new LinkedHashMap<>();
        expectedMojos.put("xray", SbobXrayMojo.class);
        expectedMojos.put("xray-diff", SbobXrayDiffMojo.class);
        expectedMojos.put("xray-compare", SbobXrayCompareMojo.class);
        expectedMojos.put("xray-aggregate", SbobXrayAggregateMojo.class);

        Map<String, Element> actualMojos = new HashMap<>();
        NodeList mojoNodes = root.getElementsByTagName("mojo");
        assertEquals(expectedMojos.size(), mojoNodes.getLength());
        for (int i = 0; i < mojoNodes.getLength(); i++) {
            Element mojo = (Element) mojoNodes.item(i);
            actualMojos.put(childText(mojo, "goal"), mojo);
        }

        for (Map.Entry<String, Class<?>> entry : expectedMojos.entrySet()) {
            String goal = entry.getKey();
            Class<?> mojoClass = entry.getValue();
            Element mojoEl = actualMojos.get(goal);
            assertNotNull(mojoEl, "Missing mojo descriptor for goal " + goal);
            assertEquals(mojoClass.getName(), childText(mojoEl, "implementation"));
            assertEquals("verify", childText(mojoEl, "phase"));
            assertEquals("true", childText(mojoEl, "threadSafe"));
            if ("xray-aggregate".equals(goal)) {
                assertEquals("true", childText(mojoEl, "aggregator"));
                assertEquals("false", childText(mojoEl, "inheritedByDefault"));
            } else {
                assertEquals("false", childText(mojoEl, "aggregator"));
                assertEquals("true", childText(mojoEl, "inheritedByDefault"));
            }
            if ("xray".equals(goal) || "xray-diff".equals(goal)) {
                assertEquals("runtime", childText(mojoEl, "requiresDependencyResolution"));
            }

            Map<String, String> declaredFields = collectDeclaredInstanceFields(mojoClass);
            Map<String, String> descriptorParams = collectParameters(mojoEl);
            Map<String, String> descriptorConfigTypes = collectConfigurationTypes(mojoEl);
            Map<String, String> descriptorReqs = collectRequirements(mojoEl);

            assertEquals(descriptorParams.keySet(), descriptorConfigTypes.keySet(),
                    "Parameters and configuration keys must match for goal " + goal);
            for (Map.Entry<String, String> param : descriptorParams.entrySet()) {
                assertEquals(param.getValue(), descriptorConfigTypes.get(param.getKey()),
                        "Configuration implementation type mismatch for " + goal + "." + param.getKey());
            }

            Set<String> descriptorAll = new HashSet<>();
            descriptorAll.addAll(descriptorParams.keySet());
            descriptorAll.addAll(descriptorReqs.keySet());
            assertEquals(declaredFields.keySet(), descriptorAll,
                    "1-to-1 field parity mismatch for goal " + goal);

            for (Map.Entry<String, String> field : declaredFields.entrySet()) {
                String expectedType = descriptorParams.containsKey(field.getKey())
                        ? descriptorParams.get(field.getKey())
                        : descriptorReqs.get(field.getKey());
                assertEquals(field.getValue(), expectedType,
                        "Type mismatch for " + goal + "." + field.getKey());
            }
        }
    }

    private static Map<String, String> collectDeclaredInstanceFields(Class<?> mojoClass) {
        Map<String, String> fields = new LinkedHashMap<>();
        Class<?> current = mojoClass;
        while (current != null && current != Object.class && current != org.apache.maven.plugin.AbstractMojo.class) {
            for (Field field : current.getDeclaredFields()) {
                if (Modifier.isStatic(field.getModifiers()) || field.isSynthetic()) {
                    continue;
                }
                fields.put(field.getName(), field.getType().getName());
            }
            current = current.getSuperclass();
        }
        return fields;
    }

    private static Map<String, String> collectParameters(Element mojoEl) {
        Map<String, String> params = new LinkedHashMap<>();
        Element parametersEl = directChild(mojoEl, "parameters");
        assertNotNull(parametersEl);
        NodeList nodes = parametersEl.getElementsByTagName("parameter");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element param = (Element) nodes.item(i);
            String name = childText(param, "name");
            String type = childText(param, "type");
            params.put(name, type);
        }
        return params;
    }

    private static Map<String, String> collectConfigurationTypes(Element mojoEl) {
        Map<String, String> config = new LinkedHashMap<>();
        Element configEl = directChild(mojoEl, "configuration");
        assertNotNull(configEl);
        NodeList children = configEl.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node instanceof Element el) {
                config.put(el.getTagName(), el.getAttribute("implementation"));
            }
        }
        return config;
    }

    private static Map<String, String> collectRequirements(Element mojoEl) {
        Map<String, String> reqs = new LinkedHashMap<>();
        Element reqsEl = directChild(mojoEl, "requirements");
        assertNotNull(reqsEl);
        NodeList nodes = reqsEl.getElementsByTagName("requirement");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element req = (Element) nodes.item(i);
            reqs.put(childText(req, "field-name"), childText(req, "role"));
        }
        return reqs;
    }

    private static Document parsePluginXml() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        try (InputStream in = openResource("META-INF/maven/plugin.xml")) {
            return factory.newDocumentBuilder().parse(in);
        }
    }

    private static Properties readPomProperties() throws IOException {
        Properties props = new Properties();
        try (InputStream in = openResource("META-INF/maven/dev.mazewall.sbob/sbob-maven-plugin/pom.properties")) {
            props.load(in);
        }
        return props;
    }

    private static InputStream openResource(String path) {
        InputStream in = SbobMavenPluginDescriptorTest.class.getClassLoader().getResourceAsStream(path);
        assertNotNull(in, "Missing classpath resource: " + path);
        return in;
    }

    private static Element directChild(Element parent, String name) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node instanceof Element el && name.equals(el.getTagName())) {
                return el;
            }
        }
        return null;
    }

    private static String childText(Element parent, String name) {
        Element el = directChild(parent, name);
        return el == null ? null : el.getTextContent().trim();
    }
}
