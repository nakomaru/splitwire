import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import javax.inject.Inject
import org.gradle.process.ExecOperations

plugins {
    id("com.android.application")
}

// The version comes from the commit: its day in Tokyo time and its short hash, with "-dev" while the checkout has
// uncommitted changes. versionCode counts the minutes from 2025-01-01 UTC to the commit.
fun git(vararg args: String): String = runCatching {
    providers.exec {
        commandLine("git", *args)
        isIgnoreExitValue = true
    }.standardOutput.asText.get().trim()
}.getOrDefault("")

val commit = git("log", "-1", "--format=%ct %h").split(" ")
val commitSeconds = commit.getOrNull(0)?.toLongOrNull()
val dirty = git("status", "--porcelain", "--untracked-files=no").isNotEmpty()

android {
    namespace = "com.artemon.splitwire"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        applicationId = "com.artemon.splitwire"
        minSdk = 29
        targetSdk = 37
        versionCode = commitSeconds?.let { ((it - 1735689600L) / 60).toInt() } ?: 1
        versionName = (commitSeconds?.let {
            DateTimeFormatter.ofPattern("yyyy.MM.dd").withZone(ZoneId.of("Asia/Tokyo")).format(Instant.ofEpochSecond(it)) + "-" + commit[1]
        } ?: "0.0") + if (dirty || commitSeconds == null) "-dev" else ""
        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    // The app installs from this computer only, so the computer's debug key signs it. A debug build would let anyone
    // with USB debugging read the tunnels' keys.
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    // The engine is a program, which Android runs only from a file that the installer unpacked.
    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += "**/libsplitwire.so"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

// Builds the engine with the Go toolchain on the PATH. Its name has the form that the installer unpacks.
abstract class GoEngine @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection

    @get:Internal
    abstract val repository: DirectoryProperty

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @TaskAction
    fun build() {
        val library = output.file("arm64-v8a/libsplitwire.so").get().asFile
        library.parentFile.mkdirs()
        exec.exec {
            workingDir = repository.get().asFile
            environment(mapOf("GOOS" to "android", "GOARCH" to "arm64", "CGO_ENABLED" to "0"))
            commandLine("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", library.path, "./cmd/splitwire-android")
        }
    }
}

val repo: File = rootDir.parentFile
val goEngine = tasks.register<GoEngine>("goEngine") {
    repository.set(repo)
    sources.from(fileTree(repo) { include("go.mod", "go.sum", "cmd/splitwire-android/**", "internal/**/*.go") })
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(goEngine, GoEngine::output)
    }
}
