# SplitWire on Android

The app runs the same engine as SplitWire on Windows, with any number of
tunnels at once, each for all apps, for chosen ones, or for all but chosen
ones. It needs Android 10 and a 64-bit ARM phone.

## Build

With Go, a JDK of version 17 or later and the Android SDK, on Windows:

```
cd android
.\gradlew.bat :app:assembleRelease
```

The APK is `app\outputs\apk\release\app-release.apk` in
`%LOCALAPPDATA%\coding_bench\splitwire\build\android\main`. A Gradle task
builds the engine first, with `go` from the `PATH`; it needs no NDK, because
the engine has no C code. `--project-cache-dir=<folder>` keeps Gradle's own
cache out of the repository too. `adb install -r <file>` puts the APK on a
phone.
Android updates an app only from the same signing key, which is the debug key
that the Android tools made on that computer.

## Tunnels

A tunnel comes from a `.conf` file, from the clipboard, from a `vless://`
link that another app opens, or is written by hand. The text is the same as
on Windows: WireGuard, AmneziaWG or a `[VLESS]` section, with `Mode` and
`App` under `[SplitWire]`. On Android an `App` is a package name such as
`org.mozilla.firefox`, with `*` for any part, and the app picker writes
them.

Turning a tunnel on asks Android once for permission to be a VPN. Android
runs one VPN app at a time, so another one turns off. The Quick Settings
tile turns the last tunnels on and off. Android's own Always-on VPN setting
starts them with the phone, and with "Block connections without VPN" nothing
leaves outside the VPN, also none of the apps that a split keeps out.

## How it fits into Android

- The app has no libraries besides Android's own. `VpnService` and the
  screens are Java, and the engine is a program that the app starts.
- The two talk over a Unix socket whose name is random, and the app checks
  that the caller has its own user ID. The app sends the tunnels, the
  network's DNS servers and the VPN's adapter, and the engine asks for a new
  adapter whenever the tunnels need other routes or apps.
- While every running tunnel is for chosen apps, Android itself keeps all
  other apps out of the VPN, and their packets never reach the engine.
- For other splits the engine asks the app who owns each new connection. If
  Android doesn't say within two seconds while a tunnel is for chosen apps,
  the connection is blocked instead of leaving outside the tunnel.
- With the kill switch on, a tunnel whose text has a mistake blocks what no
  other tunnel takes until it is corrected or turned off.
- When the engine stops by accident, the adapter stays and blocks what it
  carried until the engine is back.

## Privacy

- Tunnels and their private keys stay in the app's private storage, outside
  backups and transfers to a new phone. The screen that shows them does not
  appear in screenshots or in the list of recent apps.
- The app reads the list of installed apps, for the picker and the splits.
  Nothing but tunnel traffic leaves the phone.

## Limits

- DNS lookups come from Android and not from the app that needs them, so
  they do not follow a split.
- Apps with one shared user ID split together.
- 32-bit phones and emulators on PCs would need the NDK, which Go uses for
  them.
