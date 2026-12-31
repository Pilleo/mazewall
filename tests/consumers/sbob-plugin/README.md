# SBoB Packaged Gradle Plugin Consumer

Standalone Gradle project verifying the published `dev.mazewall.sbob` Gradle plugin
and its transitive `:sbob:*` libraries from a local Maven repository without relying
on `includeBuild` or composite-build wiring.

## Automated Verification

Run from the repository root:

```bash
./gradlew :sbob:gradle-plugin:functionalTest --configuration-cache --console=plain
```

`:sbob:gradle-plugin:functionalTest` publishes `:sbob:annotations`, `:sbob:schema`,
`:sbob:core`, `:sbob:graalvm-feature`, and `:sbob:gradle-plugin` into
`build/sbob-consumer-m2`, stages third-party runtime artifacts from Gradle's module
cache into `sbob/gradle-plugin/build/sbob-consumer-thirdparty-m2`, copies this fixture
into a temporary directory, synthesizes a minimal Spring Boot 4.2 AOT Fat JAR, and
executes `verifySealedConsumerJar --offline`.
