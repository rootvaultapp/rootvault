// A login form for testing autofill on the emulator. Not shipped.
plugins {
    id("com.android.application")
}

android {
    namespace = "io.github.rootvaultapp.testform"
    compileSdk = 37
    defaultConfig {
        applicationId = "io.github.rootvaultapp.testform"
        minSdk = 30
        targetSdk = 36
        versionCode = 1
        versionName = "1"
    }
}
