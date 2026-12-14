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
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
}
