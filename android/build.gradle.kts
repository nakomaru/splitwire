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
