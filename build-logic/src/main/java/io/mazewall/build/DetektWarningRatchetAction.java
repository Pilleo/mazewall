package io.mazewall.build;

import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.gradle.api.Action;
import org.gradle.api.GradleException;
import org.gradle.api.Task;
import org.xml.sax.InputSource;

/** Captures only immutable file locations, so execution never reaches a Gradle project. */
public final class DetektWarningRatchetAction implements Action<Task> {
    private static final Pattern FILE_BLOCK = Pattern.compile("<file name=\"([^\"]+)\">(.*?)</file>", Pattern.DOTALL);
    private static final Pattern FINDING = Pattern.compile("<error\\b.*?/>", Pattern.DOTALL);
    private static final Pattern POSITION = Pattern.compile("(line|column)=\"\\d+\"");
    private final Map<String, File> reports;
    private final Map<String, File> inventories;

    public DetektWarningRatchetAction(Map<String, File> reports, Map<String, File> inventories) {
        this.reports = new TreeMap<>(reports);
        this.inventories = new TreeMap<>(inventories);
    }

    @Override
    public void execute(Task task) {
        verify(reports, inventories, message -> task.getLogger().lifecycle("{}", message));
    }

    static void verify(Map<String, File> reports, Map<String, File> inventories, Consumer<String> log) {
        int additions = 0;
        int removals = 0;
        for (Map.Entry<String, File> report : new TreeMap<>(reports).entrySet()) {
            String key = report.getKey();
            File inventoryFile = inventories.get(key);
            if (inventoryFile == null) {
                throw new GradleException("Missing Detekt warning inventory mapping for " + key);
            }
            try {
                List<String> expected = Files.readAllLines(inventoryFile.toPath(), StandardCharsets.UTF_8);
                List<String> actual = normalize(Files.readAllLines(report.getValue().toPath(), StandardCharsets.UTF_8));
                List<String> added = subtract(actual, expected);
                List<String> removed = subtract(expected, actual);
                log.accept(key + ": " + added.size() + " added, " + removed.size() + " removed normalized Detekt warnings");
                added.forEach(finding -> log.accept("  ADDED " + finding));
                removed.forEach(finding -> log.accept("  REMOVED " + finding));
                additions += added.size();
                removals += removed.size();
            } catch (IOException failure) {
                throw new GradleException("Cannot read Detekt warning inventory for " + key, failure);
            }
        }
        if (additions != 0) {
            throw new GradleException("Detekt warning ratchet exceeded: " + additions + " added normalized findings. Remove new warnings; reviewed inventories must not grow.");
        }
        if (removals != 0) {
            throw new GradleException("Detekt warning ratchet has " + removals + " stale (removed) entries. Run './gradlew shrinkDetektWarningInventories' to lock in your cleanup.");
        }
    }

    static List<String> normalize(List<String> lines) {
        String xml = String.join("\n", lines);
        try {
            var factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            var parser = factory.newDocumentBuilder();
            parser.setErrorHandler(new org.xml.sax.helpers.DefaultHandler() {
                @Override
                public void error(org.xml.sax.SAXParseException failure) throws org.xml.sax.SAXException {
                    throw failure;
                }

                @Override
                public void fatalError(org.xml.sax.SAXParseException failure) throws org.xml.sax.SAXException {
                    throw failure;
                }
            });
            parser.parse(new InputSource(new StringReader(xml)));
        } catch (javax.xml.parsers.ParserConfigurationException | org.xml.sax.SAXException | IOException failure) {
            throw new IllegalArgumentException("Invalid Detekt XML report; cannot compare warning inventory", failure);
        }
        List<String> findings = new ArrayList<>();
        var files = FILE_BLOCK.matcher(xml);
        while (files.find()) {
            var errors = FINDING.matcher(files.group(2));
            while (errors.find()) {
                String finding = errors.group();
                if (finding.contains("severity=\"warning\"")) {
                    findings.add(files.group(1) + "|" + POSITION.matcher(finding).replaceAll("").replaceAll("\\s+", " ").trim());
                }
            }
        }
        Collections.sort(findings);
        return findings;
    }

    /** Multiset subtraction preserves duplicate warnings at distinct source positions. */
    static List<String> subtract(List<String> left, List<String> right) {
        List<String> result = new ArrayList<>(left);
        right.forEach(result::remove);
        Collections.sort(result);
        return result;
    }
}
