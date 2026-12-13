# Ecosystem: public temporary-root projects

Links worth knowing. All are third-party projects with their own licenses — check
before reusing code. We do not vendor them; this page is a map, not an endorsement.

## The exploit we use

- [zjns/CVE-2026-98260](https://github.com/zjns/CVE-2026-98260) — the original
  POSIX-timer vs `execve` engine this repo vendors (MIT).
- [fynks/awesome-temporary-root](https://github.com/fynks/awesome-temporary-root) —
  curated catalog of loaders, devices and modules for temporary root (DirtyFrag,
  GhostLock, timer bugs). Best starting point for other devices.
- [awesome-android-root temporary-root-solutions](https://github.com/awesome-android-root/awesome-android-root/blob/main/docs/rooting-guides/temporary-root-solutions.md) —
  another overview of the same field.

## Loaders for other CVEs / devices

| project | device / CVE | notes |
|---|---|---|
| [zenyxx-xd/RootMyVivo](https://github.com/zenyxx-xd/RootMyVivo) | vivo/iQOO, CVE-2026-43499 | Shizuku/ADB transport, manager picker, payload catalog |
| [JoinChang/ghostlock](https://github.com/JoinChang/ghostlock) | CVE-2026-43499 | GhostLock kernel exploit, temp root + KernelSU |
| [YuKongA/ghostlock-app](https://github.com/YuKongA/ghostlock-app) | multiple | kernel-profile list of supported devices |
| [Exo1i/opd2415-…-cve-2026-64560-ksu](https://github.com/Exo1i/opd2415-6.6.118-cve-2026-64560-ksu) | OnePlus Pad 3 | payload port + companion APK, 6.6.118 |
| [ymh001/meizu21-ghostlock-root](https://github.com/ymh001/meizu21-ghostlock-root) | Meizu 21 | GhostLock + KernelSU late-load |
| [Github-Oriented-Programmer/GhostLock-CVE-2026-43499-ZTE_A2322_4.19](https://github.com/Github-Oriented-Programmer/GhostLock-CVE-2026-43499-ZTE_A2322_4.19) | ZTE A2322, 4.19 | module activation via `ksud late-load` |
| [mitschud/DirtyFrag](https://github.com/mitschud/DirtyFrag) | DirtyFrag | another memory-corruption loader family |
| [xorpix/Root-My-Galaxy-Ultra](https://github.com/xorpix/Root-My-Galaxy-Ultra) | Samsung Galaxy Ultra | GhostLock-based |

## Managers (late-load side)

- [tiann/KernelSU](https://github.com/tiann/KernelSU) — `ksud late-load`, uapi 7.
- [ReSukiSU](https://github.com/ReSukiSU/ReSukiSU) — fork with rescue/late-load, uapi 4.
- [SukiSU-Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra) — another KernelSU fork
  with the same `libksud.so` late-load entry point.

## How this repo differs

WysseTemp targets one specific build (`HEY3-W00`, GKI 5.15.194 `ab15936612`) and
ships the whole chain: vendored engine + profile, known-good binary, PC runner
(`wyssetemp.py`), on-device Shizuku app with manager picker, a stress tester
(`tester/`) and a safe tweak module. Other projects above cover more devices;
combine the ideas, not the binaries.
