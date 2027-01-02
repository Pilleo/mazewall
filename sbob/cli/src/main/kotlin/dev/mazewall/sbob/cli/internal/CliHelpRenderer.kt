package dev.mazewall.sbob.cli.internal

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object CliHelpRenderer {
    private data class CommandHelp(
        val usage: String,
        val summary: String,
        val usesSharedGeneratorOptions: Boolean = false,
        val flags: List<String> = emptyList(),
        val examples: List<String> = emptyList(),
    )

    private const val SHARED_GENERATOR_OPTIONS_BLOCK =
        """
Shared generator options (generate, explain, reconcile, seal-jar, seal-classpath-dir, seal-native, benchmark-graalvm, print-jlink):
  [--adapter-jar <jar>] [--app-package <pkg>] [--assert-vendor] [--container-jar-path <path>]
  [--embed-framework-properties true|false] [--entry-class <cls> | --start-class <cls>]
  [--library-capabilities <file>] [--metadata-repo <dir>] [--native-binary-path <path>]
  [--no-builtin-library-summaries] [--observe-report <json>] [--packaging-layout <layout>]
  [--profile <name>] [--profile-name <name>] [--reference-date <YYYY-MM-DD>] [--target-jdk-home <dir>] [--waivers <file>]
        """

    private const val EXIT_CODES_BLOCK =
        """
Exit codes:
  0   Success (including --help, -h, --version, -V)
  10  ERR_INVALID_INPUT (missing/corrupt/non-UTF-8 file, archive error, or remote fetch failure)
  14  ERR_UNBOUND_REFLECTION_OR_ESCAPE (policy gate failure: --fail-on-escalation, --fail-on-escape, coverage)
  18  ERR_INVALID_CONFIGURATION (invalid CLI arguments, flags, or configuration)
  21  ERR_SBOB_INTEGRITY_VERIFICATION_FAILED (PARTIAL_UNVERIFIED without --allow-partial, seal tamper, checksum mismatch)
  23  ERR_UNSUPPORTED_PACKAGING_LAYOUT (unsupported JAR/image packaging layout)
        """

    private val commandHelp: Map<String, CommandHelp> =
        mapOf(
            "generate" to
                CommandHelp(
                    usage =
                        "sbob generate (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | " +
                            "--classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>) --output-dir <dir>",
                    summary = "Generate offline SBoB capability artifacts for a JVM application.",
                    usesSharedGeneratorOptions = true,
                    flags =
                        listOf(
                            "--output-dir <dir>              Output directory for generated SBoB artifacts",
                            "--metadata-repo <dir>           Repeatable offline GraalVM reachability metadata directory",
                            "--library-capabilities <file>   YAML library capability policy file",
                            "--no-builtin-library-summaries  Disable built-in library capability summaries",
                        ),
                    examples =
                        listOf(
                            "sbob generate --jar build/libs/app.jar --output-dir build/sbob",
                            "sbob generate --classpath-dir build/app --output-dir build/sbob --metadata-repo ./meta",
                        ),
                ),
            "explain" to
                CommandHelp(
                    usage =
                        "sbob explain (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | " +
                            "--classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>) " +
                            "[--target <selector>] [--format text|json] [--output <file>] [--sink-sites-out <file>] [--max-witnesses <n>]",
                    summary = "Explain detected OS effects, call-chain witnesses, and @SbobScope suitability.",
                    usesSharedGeneratorOptions = true,
                    flags =
                        listOf(
                            "--target <selector>      Repeatable Class#method selector for @SbobScope suitability",
                            "--format text|json       Output format (default: text)",
                            "--output <file>          Write report to file in addition to stdout",
                            "--sink-sites-out <file>  Write sink-site manifest JSON for reconcile",
                            "--max-witnesses <n>      Maximum witness chains per effect category",
                        ),
                    examples =
                        listOf(
                            "sbob explain --jar app.jar --max-witnesses 5",
                            "sbob explain --jar app.jar --target com.acme.Parser#clean --format json",
                        ),
                ),
            "diff" to
                CommandHelp(
                    usage =
                        "sbob diff --baseline <path> --candidate <path> " +
                            "[--format text|json|markdown|sarif] [--output <file>] [--fail-on-escalation]",
                    summary = "Compare two SBoB profiles and optionally fail on capability escalations.",
                    flags =
                        listOf(
                            "--baseline <path>      Baseline SBoB YAML/dir path",
                            "--candidate <path>     Candidate SBoB YAML/dir path",
                            "--format <fmt>         text | json | markdown | sarif (default: text)",
                            "--output <file>        Write rendered diff report to file",
                            "--fail-on-escalation   Exit 14 if any capability escalation is detected",
                        ),
                    examples =
                        listOf(
                            "sbob diff --baseline v1/sbob-jvm.yaml --candidate v2/sbob-jvm.yaml --fail-on-escalation",
                            "sbob diff --baseline base.yaml --candidate next.yaml --format sarif --output diff.sarif",
                        ),
                ),
            "reconcile" to
                CommandHelp(
                    usage =
                        "sbob reconcile (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | " +
                            "--classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls> | --sink-sites <file>) " +
                            "(--trace <json|yaml> | --profile-doc <json>) [--container <name>] [--format text|json] " +
                            "[--output <file>] [--sink-sites-out <file>] [--admission-draft-out <file>] " +
                            "[--fail-on-escape] [--min-coverage <pct>] [--min-steady-state-coverage <pct>]",
                    summary = "Reconcile runtime observation traces against static SBoB sink sites.",
                    usesSharedGeneratorOptions = true,
                    flags =
                        listOf(
                            "--sink-sites <file>              Pre-computed sink-sites JSON manifest",
                            "--trace <file> / --profile-doc   Runtime trace or profile JSON/YAML input",
                            "--container <name>               Filter trace to one container name",
                            "--admission-draft-out <file>     Emit draft admission policy YAML",
                            "--fail-on-escape                 Exit 14 on out-of-model runtime escapes",
                            "--min-coverage <pct>             Minimum primary observed coverage (0..100)",
                            "--min-steady-state-coverage <p>  Minimum steady-state observed coverage (0..100)",
                        ),
                    examples =
                        listOf(
                            "sbob reconcile --jar app.jar --trace observe.json --fail-on-escape",
                            "sbob reconcile --sink-sites sinks.json --profile-doc prof.json --format json --output rec.json",
                        ),
                ),
            "xray" to
                CommandHelp(
                    usage =
                        "sbob xray [<target> | --image <tar|tar.gz|oci-dir> | --rootfs-dir <dir> | --jar <path> | --dir <dir> | " +
                            "--classpath-file <file> | --gav <g:a:v[:c]> | --pom <pom.xml> | --gradle-lockfile <file> | --sbom <cdx.json>] [options]",
                    summary = "Scan a JAR/WAR, directory, classpath file, container image, rootfs, Maven GAV, POM, Gradle lockfile, or CycloneDX SBOM for OS capabilities.",
                    flags =
                        listOf(
                            "<target>                 Positional .jar/.war, pom.xml, *.lockfile, image archive, OCI dir, or JAR directory (use -- before leading '-')",
                            "--image <path>           Docker tar/tar.gz/tar.zst, OCI archive, or OCI layout directory",
                            "--rootfs-dir <dir>       Unpacked container root filesystem directory",
                            "--jar <path>             JAR/WAR/fat-JAR path",
                            "--dir <dir>              Directory of JARs/WARs/class trees",
                            "--classpath-file <file>  UTF-8 file listing one JAR/dir path per line (relative to CWD; # subject=<name>)",
                            "--gav <g:a:v[:c]>        Resolve Maven coordinate (compile+runtime closure; opt-in network)",
                            "--pom <pom.xml>          Resolve dependencies from a local Maven pom.xml before building",
                            "--gradle-lockfile <file> Resolve runtime/compile JARs from a gradle.lockfile before building",
                            "--sbom <cdx.json>        Resolve pkg:maven/ components from a CycloneDX JSON SBOM",
                            "--maven-repo <url|dir>   Repeatable Maven repository (replaces Maven Central when specified)",
                            "--m2-cache <dir>         Override local Maven cache directory (default: ~/.m2/repository)",
                            "--no-transitive          Resolve only root coordinates (default for lockfile/sbom)",
                            "--format <fmt>           text | markdown | json | sarif | html | cyclonedx (default: text)",
                            "--output <file>          Write primary report format to file",
                            "--json-out/--markdown-out/--sarif-out/--html-out/--cyclonedx-out/--text-out <file>  Write additional report formats",
                            "--entry-class <cls>      Application entry class for reachability analysis",
                            "--app-package <pkg>      Repeatable application package prefix",
                            "--extra-sinks <tsv>      Repeatable union-only extra sink catalog TSV",
                            "--platform <os/arch>     Select OCI manifest platform",
                            "--image-tag <repo:tag>   Select image tag from multi-tag archive",
                            "--max-witnesses <n>      Maximum witness chains per capability category",
                            "--target-jdk-home <dir>  Analyze against an explicit target JDK home",
                            "--allow-partial          Exit 0 instead of 21 on PARTIAL_UNVERIFIED scans",
                        ),
                    examples =
                        listOf(
                            "sbob xray build/libs/app.jar --sarif-out xray.sarif --html-out xray.html --cyclonedx-out sbom.cdx.json",
                            "sbob xray --pom pom.xml --maven-repo https://repo.maven.apache.org/maven2/ --html-out xray.html",
                            "sbob xray --gradle-lockfile gradle.lockfile --json-out xray.json",
                            "sbob xray --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 --json-out jackson.json",
                        ),
                ),
            "xray-diff" to
                CommandHelp(
                    usage =
                        "sbob xray-diff ([<baseline> <candidate>] | --baseline <json> (<candidate> | --candidate <json> | " +
                            "--image <path> | --rootfs-dir <dir> | --jar <path> | --dir <dir> | --classpath-file <file> | " +
                            "--gav <g:a:v[:c]> | --pom <pom.xml> | --gradle-lockfile <file> | --sbom <cdx.json>)) [options]",
                    summary = "Diff baseline and candidate X-Ray reports or live targets for capability escalations.",
                    flags =
                        listOf(
                            "--baseline <json>        Baseline X-Ray JSON report (optional when 2 positionals given)",
                            "--candidate <json>       Candidate X-Ray JSON report",
                            "--classpath-file <file>  Candidate UTF-8 file listing one JAR/dir path per line (relative to CWD; # subject=<name>)",
                            "--gav <g:a:v[:c]>        Resolve candidate Maven coordinate (--maven-repo, --m2-cache, --no-transitive)",
                            "--pom / --gradle-lockfile / --sbom  Resolve candidate/baseline manifest (--maven-repo, --m2-cache, --no-transitive)",
                            "--format <fmt>           text | markdown | json | sarif | html (default: text)",
                            "--output <file>          Write primary diff format to file",
                            "--json-out/--markdown-out/--sarif-out/--html-out/--text-out <file>  Write additional formats",
                            "--write-candidate <file> Persist scanned candidate X-Ray JSON",
                            "--github-summary <file>  Write bounded GitHub Step Summary Markdown (incl. suggested xray-policy.yaml)",
                            "--policy <yaml>          Advisory xray-policy.yaml (ignore / omitPaths with audit trail)",
                            "--fail-on-escalation     Exit 14 on any capability, posture, or readiness escalation",
                            "--update-baseline        Create or update JSON baseline (incompatible with --fail-on-escalation)",
                            "--allow-partial          Accept PARTIAL_UNVERIFIED candidate scans",
                        ),
                    examples =
                        listOf(
                            "sbob xray-diff before.jar after.jar --fail-on-escalation",
                            "sbob xray-diff --baseline xray-baseline.json build/libs/app.jar --html-out diff.html",
                            "sbob xray-diff --baseline base.json --gav com.google.code.gson:gson:2.11.0 --format sarif --sarif-out diff.sarif",
                        ),
                ),
            "xray-compare" to
                CommandHelp(
                    usage =
                        "sbob xray-compare ([<target>...] | [--jar <path>]... [--gav <g:a:v[:c]>]...) [--report <json>]... [options]",
                    summary = "Compare two or more JARs, images, dirs, reports, or Maven GAVs side-by-side.",
                    flags =
                        listOf(
                            "<target>...              Positional targets in comparison order (JAR, image, dir, or JSON report)",
                            "--jar <path>             Repeatable JAR input (cannot mix with positionals)",
                            "--report <json>          Repeatable pre-scanned X-Ray JSON report",
                            "--gav <g:a:v[:c]>        Repeatable Maven coordinate (cannot mix with positionals)",
                            "--maven-repo <url|dir>   Repeatable Maven repository (requires --gav)",
                            "--m2-cache <dir>         Override local Maven cache directory (requires --gav)",
                            "--no-transitive          Resolve only each root --gav JAR (requires --gav)",
                            "--format <fmt>           text | markdown | json | html (default: text)",
                            "--output <file>          Write primary comparison format to file",
                            "--json-out/--markdown-out/--html-out/--text-out <file>  Write additional formats",
                            "--extra-sinks <tsv>      Repeatable union-only extra sink catalog TSV",
                            "--target-jdk-home <dir>  Analyze against an explicit target JDK home",
                            "--max-witnesses <n>      Maximum witness chains per capability category",
                            "--allow-partial          Accept PARTIAL_UNVERIFIED live target scans",
                        ),
                    examples =
                        listOf(
                            "sbob xray-compare lib-a.jar lib-b.jar --html-out compare.html",
                            "sbob xray-compare --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 --gav com.google.code.gson:gson:2.11.0",
                            "sbob xray-compare --jar app.jar --report prev.json --format markdown",
                        ),
                ),
            "xray-aggregate" to
                CommandHelp(
                    usage = "sbob xray-aggregate (<report.json>... | --report <report.json>...) [options]",
                    summary = "Merge multiple module X-Ray JSON reports into one deduplicated, deterministic report.",
                    flags =
                        listOf(
                            "<report.json>...         Positional X-Ray JSON report paths (cannot mix with --report)",
                            "--report <json>          Repeatable X-Ray JSON report input",
                            "--subject <name>         Subject name for the aggregated report (default: aggregate)",
                            "--format <fmt>           text | markdown | json | sarif | html | cyclonedx (default: text)",
                            "--output <file>          Write primary aggregate format to file",
                            "--json-out/--markdown-out/--sarif-out/--html-out/--cyclonedx-out/--text-out <file>  Write additional formats",
                            "--max-witnesses <n>      Maximum witness chains per capability category",
                            "--allow-partial          Exit 0 instead of 21 when any input report is PARTIAL_UNVERIFIED",
                        ),
                    examples =
                        listOf(
                            "sbob xray-aggregate mod-a/target/sbob/xray/xray-report.json mod-b/target/sbob/xray/xray-report.json --subject app --html-out aggregate.html",
                            "sbob xray-aggregate --report a.json --report b.json --cyclonedx-out aggregate.cdx.json",
                        ),
                ),
            "seal-jar" to
                CommandHelp(
                    usage = "sbob seal-jar --input-jar <path> --output-jar <path>",
                    summary = "Analyze and embed verified SBoB metadata directly into a fat JAR.",
                    usesSharedGeneratorOptions = true,
                    flags = listOf("--input-jar <path>   Input JAR path", "--output-jar <path>  Output sealed JAR path"),
                    examples = listOf("sbob seal-jar --input-jar app.jar --output-jar app-sealed.jar"),
                ),
            "seal-classpath-dir" to
                CommandHelp(
                    usage = "sbob seal-classpath-dir --input-dir <dir> [--output-dir <dir>]",
                    summary = "Analyze and seal an exploded classpath directory.",
                    usesSharedGeneratorOptions = true,
                    flags = listOf("--input-dir <dir>    Source classpath directory", "--output-dir <dir>   Target sealed directory"),
                    examples = listOf("sbob seal-classpath-dir --input-dir build/app --output-dir build/app-sealed"),
                ),
            "seal-native" to
                CommandHelp(
                    usage =
                        "sbob seal-native --input-binary <elf> (--sbob-dir <dir> | --classes-dir <dir> " +
                            "[--dependency-jar <jar>] --entry-class <cls>) (--output-binary <elf> | --detached-seal <file>) [--objcopy <path>]",
                    summary = "Embed an SBoB seal section into an ELF64 native binary or write a detached seal sidecar.",
                    usesSharedGeneratorOptions = true,
                    flags =
                        listOf(
                            "--input-binary <elf>     Input ELF64 native binary",
                            "--sbob-dir <dir>         Directory produced by sbob generate",
                            "--output-binary <elf>    Output binary with embedded SBoB ELF section",
                            "--detached-seal <file>   Write detached seal sidecar instead of modifying binary",
                            "--objcopy <path>         Path to objcopy executable (default: objcopy)",
                        ),
                    examples =
                        listOf(
                            "sbob seal-native --input-binary app --sbob-dir build/sbob --output-binary app-sealed",
                            "sbob seal-native --input-binary app --sbob-dir build/sbob --detached-seal app.sbob.seal",
                        ),
                ),
            "generate-library" to
                CommandHelp(
                    usage =
                        "sbob generate-library --input-jar <path> --output <yaml> [--module <group:artifact>] " +
                            "[--version <ver>] [--baseline <yaml>] [--fail-on-escalation] [--target-jdk-home <dir>] " +
                            "[--waivers <file>] [--metadata-repo <dir>]",
                    summary = "Generate a capability ceiling YAML manifest for a library JAR.",
                    flags =
                        listOf(
                            "--input-jar <path>     Library JAR path",
                            "--output <yaml>        Output library SBoB YAML path",
                            "--baseline <yaml>      Optional baseline library YAML for diffing",
                            "--fail-on-escalation   Exit 14 if ceiling escalated relative to --baseline",
                        ),
                    examples = listOf("sbob generate-library --input-jar lib.jar --output lib-sbob.yaml"),
                ),
            "seal-library" to
                CommandHelp(
                    usage =
                        "sbob seal-library --input-jar <path> --output-jar <path> [--module <group:artifact>] " +
                            "[--version <ver>] [--target-jdk-home <dir>] [--waivers <file>] [--metadata-repo <dir>]",
                    summary = "Embed a generated library capability manifest inside a library JAR.",
                    examples = listOf("sbob seal-library --input-jar lib.jar --output-jar lib-sealed.jar"),
                ),
            "attach-signature" to
                CommandHelp(
                    usage = "sbob attach-signature --input-jar <path> --sigstore-bundle <file> --output-jar <path>",
                    summary = "Attach a validated Sigstore bundle into a sealed JAR.",
                    examples = listOf("sbob attach-signature --input-jar app-sealed.jar --sigstore-bundle bundle.json --output-jar app-signed.jar"),
                ),
            "verify-digest" to
                CommandHelp(
                    usage =
                        "sbob verify-digest (--jar <path> | --extracted-root <dir> [--require-readonly-mount] | " +
                            "--classpath-dir <dir> [--require-readonly-mount] | --native-binary <elf> [--detached-seal <file>])",
                    summary = "Verify canonical integrity digests of a sealed JAR, directory, or native binary.",
                    flags =
                        listOf(
                            "--require-readonly-mount  Fail unless target mount is read-only",
                            "--detached-seal <file>    Explicit detached seal sidecar for --native-binary",
                        ),
                    examples =
                        listOf(
                            "sbob verify-digest --jar app-sealed.jar",
                            "sbob verify-digest --native-binary app-sealed",
                        ),
                ),
            "benchmark-graalvm" to
                CommandHelp(
                    usage =
                        "sbob benchmark-graalvm (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | " +
                            "--classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>) [--output-json <file>]",
                    summary = "Compare Path A RTA edges against GraalVM points-to benchmark output.",
                    usesSharedGeneratorOptions = true,
                    flags = listOf("--output-json <file>  Write benchmark JSON report to file"),
                    examples = listOf("sbob benchmark-graalvm --jar app.jar --output-json bench.json"),
                ),
            "resilience-inventory" to
                CommandHelp(
                    usage =
                        "sbob resilience-inventory (--target <jar|dir> | --jar <path> | --extracted-root <dir> | " +
                            "--classpath-dir <dir>) [--entry-class <cls>] [--format json|text] [--output <file>]",
                    summary =
                        "Emit an advisory-only static resilience inventory (policyEligibility=false). " +
                            "Library JARs without Main-Class or --entry-class are scanned as advisory roots.",
                    usesSharedGeneratorOptions = true,
                    flags =
                        listOf(
                            "--target <path>      JAR archive or classpath directory to scan",
                            "--entry-class <cls>  Optional explicit entry class (otherwise Main-Class or all archive classes)",
                            "--format json|text   Output format (default: json)",
                            "--output <file>      Write inventory report to file",
                        ),
                    examples =
                        listOf(
                            "sbob resilience-inventory --target build/libs/app.jar --output build/resilience.json",
                        ),
                ),
            "resilience-coverage" to
                CommandHelp(
                    usage =
                        "sbob resilience-coverage --inventory <json> [--events <jsonl>]... " +
                            "[--format json|markdown] [--output <file>]",
                    summary = "Reconcile a static ResilienceInventory against KernelHound event logs (policyEligibility=false).",
                    flags =
                        listOf(
                            "--inventory <json>     Static ResilienceInventory JSON file",
                            "--events <jsonl>       Repeatable KernelHound resilience event JSONL file",
                            "--format json|markdown Output format (default: json)",
                            "--output <file>        Write coverage report to file",
                        ),
                    examples =
                        listOf(
                            "sbob resilience-coverage --inventory build/resilience.json --events build/kernelhound-resilience-events-123.jsonl --format markdown",
                        ),
                ),
            "print-jlink" to
                CommandHelp(
                    usage = "sbob print-jlink (--jar <path> | --sbob-jvm <file>) [--jlink-output <dir>]",
                    summary = "Print a deterministic minimal jlink command for a JAR or sbob-jvm.yaml.",
                    usesSharedGeneratorOptions = true,
                    flags = listOf("--jlink-output <dir>  Output path for generated jlink command (default: /opt/jre-minimal)"),
                    examples =
                        listOf(
                            "sbob print-jlink --jar app.jar --jlink-output /opt/jre-minimal",
                            "sbob print-jlink --sbob-jvm build/sbob/sbob-jvm.yaml",
                        ),
                ),
        )

    fun renderTopLevel(): String =
        buildString {
            appendLine("Usage: sbob <command> [options] | sbob --help | sbob -h | sbob --version | sbob -V")
            appendLine(SHARED_GENERATOR_OPTIONS_BLOCK.trimIndent())
            appendLine("Commands:")
            appendLine("  generate           (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>) --output-dir <dir>")
            appendLine("  explain            (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>)")
            appendLine("                     [--target <selector>] [--format text|json] [--output <file>] [--sink-sites-out <file>] [--max-witnesses <n>]")
            appendLine("  diff               --baseline <path> --candidate <path> [--format text|json|markdown|sarif] [--output <file>] [--fail-on-escalation]")
            appendLine("  reconcile          (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls> | --sink-sites <file>)")
            appendLine("                     (--trace <json|yaml> | --profile-doc <json>) [--container <name>] [--format text|json] [--output <file>]")
            appendLine("                     [--sink-sites-out <file>] [--admission-draft-out <file>] [--fail-on-escape] [--min-coverage <pct>] [--min-steady-state-coverage <pct>]")
            appendLine(
                "  xray               [<target> | --image <tar|tar.gz|oci-dir> | --rootfs-dir <dir> | --jar <path> | --dir <dir> | " +
                    "--classpath-file <file> | --gav <g:a:v[:c]> | --pom <pom.xml> | --gradle-lockfile <file> | --sbom <cdx.json>]",
            )
            appendLine("                     [--maven-repo <url|dir>]... [--m2-cache <dir>] [--no-transitive]")
            appendLine("                     [--platform <os/arch>] [--image-tag <repo:tag>] [--format text|markdown|json|sarif|html|cyclonedx] [--output <file>]")
            appendLine("                     [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--html-out <file>] [--cyclonedx-out <file>] [--text-out <file>]")
            appendLine("                     [--entry-class <cls>] [--app-package <pkg>] [--extra-sinks <tsv>]")
            appendLine("                     [--max-witnesses <n>] [--allow-partial] [--target-jdk-home <dir>]")
            appendLine(
                "  xray-diff          ([<baseline> <candidate>] | --baseline <json> " +
                    "(<candidate> | --candidate <json> | --image <path> | --rootfs-dir <dir> | --jar <path> | --dir <dir> | " +
                    "--classpath-file <file> | --gav <g:a:v[:c]> | --pom <pom.xml> | --gradle-lockfile <file> | --sbom <cdx.json>))",
            )
            appendLine("                     [--maven-repo <url|dir>]... [--m2-cache <dir>] [--no-transitive]")
            appendLine("                     [--format text|markdown|json|sarif|html] [--output <file>] [--write-candidate <file>]")
            appendLine("                     [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--html-out <file>] [--text-out <file>] [--github-summary <file>]")
            appendLine("                     [--entry-class <cls>] [--app-package <pkg>] [--extra-sinks <tsv>] [--policy <yaml>]")
            appendLine("                     [--platform <os/arch>] [--image-tag <repo:tag>] [--max-witnesses <n>] [--target-jdk-home <dir>]")
            appendLine("                     [--fail-on-escalation] [--update-baseline] [--allow-partial]")
            appendLine("  xray-compare       ([<target>...] | [--jar <path>]... [--gav <g:a:v[:c]>]...) [--report <json>]...")
            appendLine("                     [--maven-repo <url|dir>]... [--m2-cache <dir>] [--no-transitive]")
            appendLine("                     [--format text|markdown|json|html] [--output <file>]")
            appendLine("                     [--json-out <file>] [--markdown-out <file>] [--html-out <file>] [--text-out <file>]")
            appendLine("                     [--extra-sinks <tsv>]... [--target-jdk-home <dir>] [--max-witnesses <n>] [--allow-partial]")
            appendLine("  xray-aggregate     (<report.json>... | --report <report.json>...) [--subject <name>]")
            appendLine("                     [--format text|markdown|json|sarif|html|cyclonedx] [--output <file>]")
            appendLine("                     [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--html-out <file>] [--cyclonedx-out <file>] [--text-out <file>]")
            appendLine("                     [--max-witnesses <n>] [--allow-partial]")
            appendLine("  seal-jar           --input-jar <path> --output-jar <path>")
            appendLine("  seal-classpath-dir --input-dir <dir> [--output-dir <dir>]")
            appendLine("  seal-native        --input-binary <elf> (--sbob-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>)")
            appendLine("                     (--output-binary <elf> | --detached-seal <file>) [--objcopy <path>]")
            appendLine("  generate-library   --input-jar <path> --output <yaml> [--module <group:artifact>] [--version <ver>]")
            appendLine("                     [--baseline <yaml>] [--fail-on-escalation] [--target-jdk-home <dir>] [--waivers <file>] [--metadata-repo <dir>]")
            appendLine("  seal-library       --input-jar <path> --output-jar <path> [--module <group:artifact>] [--version <ver>] [--target-jdk-home <dir>] [--waivers <file>] [--metadata-repo <dir>]")
            appendLine("  attach-signature   --input-jar <path> --sigstore-bundle <file> --output-jar <path>")
            appendLine("  verify-digest      (--jar <path> | --extracted-root <dir> [--require-readonly-mount] |")
            appendLine("                     --classpath-dir <dir> [--require-readonly-mount] | --native-binary <elf> [--detached-seal <file>])")
            appendLine("  benchmark-graalvm  (--jar <path> | --extracted-root <dir> | --classpath-dir <dir> | --classes-dir <dir> [--dependency-jar <jar>] --entry-class <cls>) [--output-json <file>]")
            appendLine("  resilience-inventory (--target <jar|dir> | --jar <path> | --extracted-root <dir> | --classpath-dir <dir>) [--format json|text] [--output <file>]")
            appendLine("  resilience-coverage --inventory <json> [--events <jsonl>]... [--format json|markdown] [--output <file>]")
            appendLine("  print-jlink        (--jar <path> | --sbob-jvm <file>) [--jlink-output <dir>]")
            appendLine()
            append(EXIT_CODES_BLOCK.trimIndent())
        }

    fun renderSubcommand(subcommand: String): String {
        val help = commandHelp[subcommand] ?: return renderTopLevel()
        return buildString {
            appendLine("Usage: ${help.usage}")
            appendLine()
            appendLine(help.summary)
            if (help.flags.isNotEmpty()) {
                appendLine()
                appendLine("Options:")
                for (line in help.flags) {
                    appendLine("  $line")
                }
            }
            if (help.usesSharedGeneratorOptions) {
                appendLine()
                appendLine(SHARED_GENERATOR_OPTIONS_BLOCK.trimIndent())
            }
            appendLine()
            appendLine(EXIT_CODES_BLOCK.trimIndent())
            if (help.examples.isNotEmpty()) {
                appendLine()
                appendLine("Examples:")
                for (example in help.examples) {
                    appendLine("  $example")
                }
            }
        }
    }
}
