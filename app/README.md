# WysseTemp app (Shizuku client)

Small Android app that runs the WysseTemp engine without a PC, using
[Shizuku](https://shizuku.rikka.app/) for shell (uid 2000) access.

## What it does

- shows whether Shizuku is running and asks for its permission;
- lets you pick the manager to late-load (Auto / KernelSU / ReSukiSU /
  SukiSU-Ultra / KernelSU-Next) — passed to the engine as
  `WYSSE_MANAGER_PKG`;
- pushes the bundled engine to `/data/local/tmp/wyssetemp` (base64 over
  Shizuku, chunked — no stdin needed);
- starts `./timer fake` detached, tails the log, and reports `KSU_LOADED` plus
  `su -c id`;
- Honor devices catalog (`catalog/devices.json` via jsDelivr with raw
  fallback): highlights the current device, "not found" state, custom profile
  editor and "Copy device info" (clipboard) instead of a GitHub issue;
- Modules screen: `ksud module list` with enable/disable toggles;
- AutoSync (every 15 min + BOOT_COMPLETED): checks Shizuku/root/boot counter,
  auto-runs the engine when Shizuku is up, re-arms the oom guard, drops page
  caches and copies the newest kernel crash dump to
  `/sdcard/Download/WysseTemp/kernel_logs/`;
- auto-update check against GitHub Releases, first-run disclaimer, ru/en by
  system language, light/dark green theme, Unbounded + Onest fonts;
- has `Только загрузить движок` (push only) and `Проверить Shizuku (id)` test
  buttons.

## Requirements

- Shizuku installed and running. Without root it must be started via ADB or
  wireless debugging after each reboot; with root it can start itself.
- Android 8+ (minSdk 26), arm64 device.

## Install

Build (needs JDK 17+, Android SDK build-tools + platform):

```powershell
.\app\build.ps1 -SdkRoot C:\android-sdk
adb install -r .\app\out\WysseTemp.apk
```

The script uses `aapt2` + `javac` + `d8` + `apksigner` directly (no Gradle).
It also needs these Shizuku artifacts unpacked under
`<SdkRoot>\aar\{api-12.2.0,provider-12.2.0,aidl-12.2.0}` (classes.jar from
each AAR) — `api 12.2.0` is the last version that exposes `newProcess`.

Note: `aapt2` on Windows cannot handle non-ASCII paths, so build from an
ASCII-only directory (copy `app/` to e.g. `C:\wst-app` and pass
`-SdkRoot C:\wst-sdk`).

## Limits

- The exploit is one run per boot: after a failed run the engine parks and
  only a reboot clears it. Do not kill the parked process.
- The app must not be used as a root manager; it only starts the engine.
