// AGP 9 compiles Kotlin itself with the Kotlin Gradle plugin it depends on (2.2.10 for AGP 9.5.3); the classpath entry
// raises it to the version that ba-companion's build uses too, so that one copy serves both.
buildscript {
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.5.0")
    }
}

plugins {
    id("com.android.application") version "9.5.3" apply false
}

// Build output stays outside the repository, in a folder of the checkout's own: "main" for the main checkout, whose
// .git is a folder, else the worktree's folder name. -PbuildRoot names another one.
val checkout: File = rootDir.parentFile
val buildRoot: File = providers.gradleProperty("buildRoot").map { File(it) }.getOrElse(
    File(
        System.getenv("LOCALAPPDATA") ?: (System.getProperty("user.home") + "/.cache"),
        "coding_bench/splitwire/build/android/" + if (File(checkout, ".git").isDirectory) "main" else checkout.name,
    )
)
allprojects {
    layout.buildDirectory.set(File(buildRoot, project.name))
}
