plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.cessilya.tunneling"
    compileSdk = 34
    defaultConfig {
        applicationId = "com.cessilya.tunneling"
        minSdk = 26; targetSdk = 34; versionCode = 1; versionName = "1.0.0"
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies { implementation("org.connectbot:sshlib:2.2.25"); implementation(files("libs/libv2ray.aar")) }
