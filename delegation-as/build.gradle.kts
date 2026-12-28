plugins {
    java
    id("org.springframework.boot")
    id("io.spring.dependency-management")
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
}

repositories {
    mavenCentral()
}

dependencies {
    implementation(project(":delegation-common"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    // Verifies the agent's Keycloak access token (RS256 against Keycloak's published keys).
    implementation("com.nimbusds:nimbus-jose-jwt:10.9.1")

    testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<Test> {
    useJUnitPlatform()
}
