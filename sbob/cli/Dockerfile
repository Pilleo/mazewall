FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677 AS builder

ARG CLI_JAR=sbob-cli-all.jar

RUN /opt/java/openjdk/bin/jlink \
    --add-modules java.base,java.compiler,java.instrument,java.logging,java.management,java.management.rmi,java.naming,java.net.http,java.prefs,java.rmi,java.scripting,java.security.jgss,java.security.sasl,java.sql,java.sql.rowset,java.transaction.xa,java.xml,java.xml.crypto,jdk.attach,jdk.crypto.ec,jdk.httpserver,jdk.jfr,jdk.management,jdk.net,jdk.unsupported,jdk.zipfs \
    --compress zip-6 \
    --strip-debug \
    --no-man-pages \
    --no-header-files \
    --output /opt/sbob

COPY ${CLI_JAR} /opt/sbob/lib/sbob-cli-all.jar
RUN chmod 0644 /opt/sbob/lib/sbob-cli-all.jar

FROM gcr.io/distroless/java-base-debian12:nonroot@sha256:a9930cad62d02853d7f3dede7281c4b916cbf74493c2d8d38564121aad92bf6c

COPY --from=builder /opt/sbob /opt/sbob

WORKDIR /work
USER nonroot:nonroot

ENTRYPOINT ["/opt/sbob/bin/java", "--enable-native-access=ALL-UNNAMED", "-Dfile.encoding=UTF-8", "-Dsun.jnu.encoding=UTF-8", "-jar", "/opt/sbob/lib/sbob-cli-all.jar"]
