pluginManagement {
    val springBootVersion: String by settings
    plugins {
        id("org.springframework.boot") version springBootVersion
        id("io.spring.dependency-management") version "1.1.7"
    }
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

rootProject.name = "consent-bound-delegation"

include("delegation-common")
include("support-console")
include("approval-app")
include("resource-server")
include("delegation-as")
