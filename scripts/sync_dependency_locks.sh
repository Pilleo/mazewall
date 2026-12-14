#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ROOT_DEPENDENCY_TASKS=(
    buildEnvironment
    dependencies
    :platform:buildEnvironment
    :platform:dependencies
    :detekt-rules:buildEnvironment
    :detekt-rules:dependencies
    :enforcer:buildEnvironment
    :enforcer:dependencies
    :profiler:buildEnvironment
    :profiler:dependencies
    :portals:buildEnvironment
    :portals:dependencies
    :portals:runtime:buildEnvironment
    :portals:runtime:dependencies
    :portals:codegen:buildEnvironment
    :portals:codegen:dependencies
    :portals:worker:buildEnvironment
    :portals:worker:dependencies
    :test-support:containers:buildEnvironment
    :test-support:containers:dependencies
    :test-support:shared:buildEnvironment
    :test-support:shared:dependencies
    :test-support:native-fixtures:buildEnvironment
    :test-support:native-fixtures:dependencies
    :test-support:enforcer-fixtures:buildEnvironment
    :test-support:enforcer-fixtures:dependencies
    :demos:cli-demo:buildEnvironment
    :demos:cli-demo:dependencies
    :demos:vulnerable-web-app:buildEnvironment
    :demos:vulnerable-web-app:dependencies
    :demos:agent-sandbox-demo:buildEnvironment
    :demos:agent-sandbox-demo:dependencies
    :integrations:spring:mazewall-spring-boot:buildEnvironment
    :integrations:spring:mazewall-spring-boot:dependencies
    :integrations:spring:mazewall-spring-boot-starter:buildEnvironment
    :integrations:spring:mazewall-spring-boot-starter:dependencies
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

reset_verification_metadata "build-logic/gradle/verification-metadata.xml"
reset_verification_metadata "gradle/verification-metadata.xml"

./gradlew -p build-logic buildEnvironment dependencies \
    --write-locks --write-verification-metadata sha256 --refresh-dependencies --console=plain
./gradlew -PincludeSpringIntegration=true "${ROOT_DEPENDENCY_TASKS[@]}" \
    --write-locks --write-verification-metadata sha256 --refresh-dependencies --no-configuration-cache --console=plain

./gradlew :verifyGradleReproducibility --console=plain
