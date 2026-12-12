// Test-only EUDI wallet harness (never a qid runtime dependency).
// Pinned releases (Apache-2.0):
//   eu.europa.ec.eudi:eudi-lib-jvm-openid4vp-kt:1.0.0
//   eu.europa.ec.eudi:eudi-lib-jvm-sdjwt-kt:1.0.0
// Sources (v1.0.0 tags):
//   https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-openid4vp-kt
//   https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-sdjwt-kt
// All versions below are exact pins aligned with the v1.0.0 source catalogs;
// no dynamic versions or ranges.
//   Kotlin 2.4.20, Ktor 3.6.0, kotlinx-serialization 1.11.0,
//   coroutines 1.11.0, Nimbus JOSE+JWT 10.9.1 (SD-JWT), Nimbus OAuth2 SDK 11.37.
plugins {
    kotlin("jvm") version "2.4.20"
}

repositories {
    mavenCentral()
}

configurations.configureEach {
    resolutionStrategy {
        failOnDynamicVersions()
        failOnChangingVersions()
    }
}

dependencies {
    implementation("eu.europa.ec.eudi:eudi-lib-jvm-openid4vp-kt:1.0.0")
    implementation("eu.europa.ec.eudi:eudi-lib-jvm-sdjwt-kt:1.0.0")
    implementation("io.ktor:ktor-client-core:3.6.0")
    implementation("io.ktor:ktor-client-cio:3.6.0")
    implementation("io.ktor:ktor-client-content-negotiation:3.6.0")
    implementation("io.ktor:ktor-serialization-kotlinx-json:3.6.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    implementation("com.nimbusds:nimbus-jose-jwt:10.9.1")
    implementation("com.nimbusds:oauth2-oidc-sdk:11.37")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
}

// Keep service descriptors and signed dependencies intact on the JVM class path.
val runtimeJars = configurations.runtimeClasspath.get().filter { it.extension == "jar" }
val walletRuntime = tasks.register<Sync>("walletRuntime") {
    from(runtimeJars)
    into(layout.buildDirectory.dir("libs/runtime"))
    duplicatesStrategy = DuplicatesStrategy.FAIL
}

tasks.register<Jar>("walletJar") {
    dependsOn(walletRuntime)
    archiveFileName.set("eudi-wallet.jar")
    from(sourceSets.main.get().output)
    manifest {
        attributes["Main-Class"] = "qid.eudiwallet.MainKt"
        attributes["Class-Path"] = runtimeJars.joinToString(" ") { "runtime/${it.name}" }
    }
}
