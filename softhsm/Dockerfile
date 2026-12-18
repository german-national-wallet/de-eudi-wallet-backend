FROM eclipse-temurin:25-jre-noble@sha256:22979b66470fe2b26bfe2716793388ddcc131cc6965772f1d0383c8154138fdd

RUN apt-get update \
    && apt-get install -y --no-install-recommends softhsm2 curl \
    && rm -rf /var/lib/apt/lists/*

COPY softhsm/generated/tokens/ /var/lib/softhsm/tokens/

WORKDIR /app

ARG APP_JAR=wallet-backend.jar
COPY build/libs/${APP_JAR} /app/main.jar

CMD ["java", "--enable-native-access=ALL-UNNAMED", "-jar", "/app/main.jar"]

EXPOSE 8080
