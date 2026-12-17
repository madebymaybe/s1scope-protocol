plugins {
    kotlin("jvm") version "2.2.10"
}

group = "com.olaha"
version = "0.1.0-SNAPSHOT"

kotlin {
    jvmToolchain(25)
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(11)
}

dependencies {
    implementation("com.goterl:lazysodium-java:5.1.4")
    // Relay stream identity proofs (X25519 + BLAKE2b + ChaCha20-Poly1305).
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
}
