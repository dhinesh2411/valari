// Valari Android companion app — root build file.
plugins {
    id("com.android.application") version "9.4.1" apply false
    // AGP 9 ships built-in Kotlin support; declaring the cached Compose plugin
    // version here aligns the Kotlin buildscript transitive versions in offline builds.
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.21" apply false
}
