# Cloud image: the gateway plus its configuration and policies, baked in. Policies change through a Git pull
# request and a new image (DD-14); nothing in the running app edits them. Build from the repository root:
#   docker build -f deploy/gateway.Dockerfile -t mcpgw-gateway .
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY gateway/pom.xml .
RUN mvn -q -B dependency:go-offline
COPY gateway/src ./src
RUN mvn -q -B -DskipTests package

FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 gateway && mkdir /data && chown 10001 /data
WORKDIR /app
COPY --from=build /src/target/gateway.jar /app/gateway.jar
COPY config/gateway.azure.yaml /app/config/gateway.yaml
COPY policies /app/policies
USER 10001
EXPOSE 8080 8081
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/gateway.jar", "/app/config/gateway.yaml"]
