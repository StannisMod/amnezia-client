plugins {
    id(libs.plugins.android.library.get().pluginId)
    id(libs.plugins.kotlin.android.get().pluginId)
}

kotlin {
    jvmToolchain(17)
}

android {
    namespace = "org.amnezia.vpn.protocol.awg"

    testOptions {
        // ProtocolConfig.processRoutes and Log are android-framework calls;
        // with default-value stubs the config round-trip is JVM-testable.
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    compileOnly(project(":utils"))
    compileOnly(project(":protocolApi"))
    implementation(project(":wireguard"))
    implementation(libs.kotlinx.coroutines)
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    // compileOnly production deps are absent from the unit-test runtime.
    testImplementation(project(":utils"))
    testImplementation(project(":protocolApi"))
}
