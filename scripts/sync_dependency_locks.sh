#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CLEAN_VERIFICATION=false
for arg in "$@"; do
    case "$arg" in
        --clean-verification)
            CLEAN_VERIFICATION=true
            ;;
        *)
            echo "Unknown option: $arg" >&2
            echo "Usage: $0 [--clean-verification]" >&2
            exit 2
            ;;
    esac
done

MANAGED_LOCKFILES=(
    "gradle.lockfile"
    "settings-gradle.lockfile"
    "build-logic/gradle.lockfile"
    "build-logic/settings-gradle.lockfile"
    "tools/ci/gradle.lockfile"
    "tools/ci/settings-gradle.lockfile"
    "platform/gradle.lockfile"
    "detekt-rules/gradle.lockfile"
    "enforcer/gradle.lockfile"
    "profiler/gradle.lockfile"
    "kernelhound/gradle.lockfile"
    "profiler-jvmti-ebpf/gradle.lockfile"
    "portals/gradle.lockfile"
    "portals/runtime/gradle.lockfile"
    "portals/codegen/gradle.lockfile"
    "portals/worker/gradle.lockfile"
    "portals/processor/gradle.lockfile"
    "portals/testing/gradle.lockfile"
    "test-support/containers/gradle.lockfile"
    "test-support/shared/gradle.lockfile"
    "test-support/native-fixtures/gradle.lockfile"
    "test-support/enforcer-fixtures/gradle.lockfile"
    "demos/cli-demo/gradle.lockfile"
    "demos/vulnerable-web-app/gradle.lockfile"
    "demos/agent-sandbox-demo/gradle.lockfile"
    "demos/sbob-demo/gradle.lockfile"
    "demos/portal-document-parser/gradle.lockfile"
    "demos/live-corridor-demo/gradle.lockfile"
    "sbob/annotations/gradle.lockfile"
    "sbob/schema/gradle.lockfile"
    "sbob/core/gradle.lockfile"
    "sbob/graalvm-feature/gradle.lockfile"
    "sbob/cli/gradle.lockfile"
    "sbob/gradle-plugin/gradle.lockfile"
    "sbob/maven-plugin/gradle.lockfile"
    "sbob/runtime/gradle.lockfile"
    "sbob/agent/gradle.lockfile"
    "sbob/spring-boot/gradle.lockfile"
    "sbob/adapters/gradle.lockfile"
    "sbob/micronaut/gradle.lockfile"
    "integrations/spring/mazewall-spring-boot/gradle.lockfile"
    "integrations/spring/mazewall-spring-boot-starter/gradle.lockfile"
)

RESOLVE_TASKS=(
    resolveVerificationArtifacts
    :platform:resolveVerificationArtifacts
    :detekt-rules:resolveVerificationArtifacts
    :enforcer:resolveVerificationArtifacts
    :profiler:resolveVerificationArtifacts
    :kernelhound:resolveVerificationArtifacts
    :profiler-jvmti-ebpf:resolveVerificationArtifacts
    :portals:resolveVerificationArtifacts
    :portals:runtime:resolveVerificationArtifacts
    :portals:codegen:resolveVerificationArtifacts
    :portals:worker:resolveVerificationArtifacts
    :portals:processor:resolveVerificationArtifacts
    :portals:testing:resolveVerificationArtifacts
    :test-support:containers:resolveVerificationArtifacts
    :test-support:shared:resolveVerificationArtifacts
    :test-support:native-fixtures:resolveVerificationArtifacts
    :test-support:enforcer-fixtures:resolveVerificationArtifacts
    :demos:cli-demo:resolveVerificationArtifacts
    :demos:vulnerable-web-app:resolveVerificationArtifacts
    :demos:agent-sandbox-demo:resolveVerificationArtifacts
    :demos:sbob-demo:resolveVerificationArtifacts
    :demos:portal-document-parser:resolveVerificationArtifacts
    :demos:live-corridor-demo:resolveVerificationArtifacts
    :sbob:annotations:resolveVerificationArtifacts
    :sbob:schema:resolveVerificationArtifacts
    :sbob:core:resolveVerificationArtifacts
    :sbob:graalvm-feature:resolveVerificationArtifacts
    :sbob:cli:resolveVerificationArtifacts
    :sbob:gradle-plugin:resolveVerificationArtifacts
    :sbob:maven-plugin:resolveVerificationArtifacts
    :sbob:runtime:resolveVerificationArtifacts
    :sbob:agent:resolveVerificationArtifacts
    :sbob:spring-boot:resolveVerificationArtifacts
    :sbob:adapters:resolveVerificationArtifacts
    :sbob:micronaut:resolveVerificationArtifacts
    :integrations:spring:mazewall-spring-boot:resolveVerificationArtifacts
    :integrations:spring:mazewall-spring-boot-starter:resolveVerificationArtifacts
)

reset_verification_metadata() {
    local target=$1
    cat > "$target" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="https://schema.gradle.org/dependency-verification https://schema.gradle.org/dependency-verification/dependency-verification-1.4.xsd">
   <configuration>
      <verify-metadata>true</verify-metadata>
      <verify-signatures>false</verify-signatures>
   </configuration>
   <components/>
</verification-metadata>
XML
}

INIT_SCRIPT="$(mktemp --suffix=.gradle.kts)"
trap 'rm -f "$INIT_SCRIPT"' EXIT

cat > "$INIT_SCRIPT" <<'GRADLE'
allprojects {
    val proj = this
    tasks.register("resolveVerificationArtifacts") {
        doLast {
            proj.buildscript.configurations
                .filter { it.isCanBeResolved }
                .forEach { cfg -> cfg.resolve() }
            proj.configurations
                .filter { it.isCanBeResolved }
                .filterNot { cfg ->
                    cfg.attributes.keySet().any { it.name == "dagp.internal.artifacts" } ||
                        cfg.attributes.getAttribute(org.gradle.api.attributes.Category.CATEGORY_ATTRIBUTE)?.name == "dependency-analysis"
                }
                .forEach { cfg -> cfg.resolve() }
        }
    }
}
GRADLE

rm -f "${MANAGED_LOCKFILES[@]}"

./gradlew -p build-logic -I "$INIT_SCRIPT" resolveVerificationArtifacts \
    --write-locks --dependency-verification=off --no-configuration-cache --console=plain
./gradlew -p tools/ci -I "$INIT_SCRIPT" resolveVerificationArtifacts \
    --write-locks --dependency-verification=off --no-configuration-cache --console=plain
./gradlew -I "$INIT_SCRIPT" -PincludeSpringIntegration=true -PincludeJvmtiEbpfProfiler=true "${RESOLVE_TASKS[@]}" \
    --write-locks --dependency-verification=off --no-configuration-cache --console=plain

if [[ "$CLEAN_VERIFICATION" == true ]]; then
    reset_verification_metadata "build-logic/gradle/verification-metadata.xml"
    reset_verification_metadata "tools/ci/gradle/verification-metadata.xml"
    reset_verification_metadata "gradle/verification-metadata.xml"
fi

./gradlew -p build-logic -I "$INIT_SCRIPT" resolveVerificationArtifacts \
    --write-verification-metadata sha256 --refresh-dependencies --max-workers=2 --no-configuration-cache --console=plain
./gradlew -p tools/ci -I "$INIT_SCRIPT" resolveVerificationArtifacts check fatJar \
    --write-verification-metadata sha256 --refresh-dependencies --max-workers=2 --no-configuration-cache --console=plain
./gradlew -I "$INIT_SCRIPT" -PincludeSpringIntegration=true -PincludeJvmtiEbpfProfiler=true "${RESOLVE_TASKS[@]}" \
    --write-verification-metadata sha256 --refresh-dependencies --max-workers=2 --no-configuration-cache --console=plain

./gradlew :verifyGradleReproducibility --console=plain
