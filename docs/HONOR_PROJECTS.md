# Honor temporary-root projects on GitHub

A map of public Honor/MagicOS projects around temporary root. Status labels are
the upstream's own claims — we did not re-verify other people's hardware runs.
Check the exact model, firmware build and `uname -r` before running anything.

## Loaders and device ports

| Project | Device | Bug / method | Notes |
|---|---|---|---|
| [WysseTemp](https://github.com/chipupelasmolokom9-ops/honor-temp-root) | Pad 10 `HEY3-W00` | CVE-2026-98260 | This repo: vendored zjns engine, Shizuku/ADB launcher, KernelSU/ReSukiSU late-load, tester app, release v1.0 |
| [honor-anb-an00-root](https://github.com/Chuniex-0631/honor-anb-an00-root) | 80 Pro Flat `ANB-AN00` | GhostLock | Shizuku flow, pinned KernelSU v3.3.0, own LKM; upstream compatibility table |
| [CVE-2026-98260-BRM-AN00](https://github.com/sganggs/CVE-2026-98260-BRM-AN00) | Win2 `BRM-AN00` | CVE-2026-98260 | MagicOS 11 / Android 17, `6.18.21`; Shizuku app or ADB → BakaSU |
| [GhostLock-Honor90-REA-AN00](https://github.com/anVzdGFtb25/GhostLock-Honor90-REA-AN00) | 90 `REA-AN00` | GhostLock | KernelSU LKM loader, only `9.0.0.200SP1` marked verified |
| [honor90-ghostlock](https://github.com/cyrrp/honor90-ghostlock) | 90 global `REA-NX9` | GhostLock | Fork of the H80GT port, several MagicOS builds listed |
| [GhostLock-HonorFne](https://github.com/MSEDGE-CORE/GhostLock-HonorFne) | 70 / 60 / 60 Pro `FNE-AN00` etc. | GhostLock | Custom KernelSU late-load, PC-side `run_root` scripts |
| [magic5-one-click-root](https://github.com/Sakuramoe233/magic5-one-click-root) | Magic5 `PGT-AN00` | GhostLock | PC one-click → BakaSU / KernelSU LKM |
| [honor-ldy-an00-ghostlock](https://github.com/iodn/honor-ldy-an00-ghostlock) | Magic8 Pro Air `LDY-AN00` | GhostLock | Root shell over authorised ADB |
| [honor-pad9-ghostlock](https://github.com/vexpaer/honor-pad9-ghostlock) | Pad 9 `HEY2-W09` | GhostLock | Ephemeral KernelSU late-load, no partition writes — closest sibling to this project |
| [CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) | MagicPad3 Pro `YLP-W00` | CVE-2026-98260 | PoC/EXP with uid-0 shell + KernelSU app |
| [HOneClick](https://github.com/superboyyy/HOneClick) | Magic9 Pro Max `WKL-AN20/AN80` | CVE-2026-64560 / 98260 | On-device exploit generator for `6.18` KMI images |
| [GhostLock-Honor90-REA-AN00](https://github.com/anVzdGFtb25/GhostLock-Honor90-REA-AN00) | 90 | GhostLock | (duplicate of the row above — kept because forks diverge) |

## Calibration and research

| Project | What it gives |
|---|---|
| [ExtractKit](https://github.com/qq2770355800/ExtractKit) | Honor/MagicOS calibration: kallsyms and struct offsets from the device's own boot image, `g<hash>`-strict profile match, 74 kernel profiles (candidates, not runs) |
| [GhostLock App profiles](https://github.com/YuKongA/ghostlock-app/blob/main/docs/kernel_profiles/SUPPORTED_DEVICES.md) | `uname -r` profile list for multi-brand loaders, Honor included |
| [awesome-temporary-root — Honor](https://github.com/fynks/awesome-temporary-root/blob/main/docs/devices/honor.md) | The maintained catalog this page is derived from |
| [V4bel/InfinityCore](https://github.com/V4bel/InfinityCore) | Disclosure of CVE-2026-98260 (POSIX CPU timers UAF) |
| [Sesame (formerly GhostLock)](https://github.com/topics/ghostlock) | Umbrella name for GhostLock + InfinityCore Timer loaders on `5.10`–`6.12` |

## Managers that late-load works with

| Manager | Notes |
|---|---|
| [KernelSU](https://github.com/tiann/KernelSU) | `ksud late-load`, uapi 7 |
| [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next) | fork with its own `libksud.so` |
| [SukiSU Ultra / Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) | renamed fork, different package name |
| [BakaSU](https://github.com/Baka-SU/BakaSU) | formerly ReSukiSU; payload feeds still say `resukisu` |

## How to judge a random Honor port

1. It must name the **exact** model (`HEY3-W00`), firmware build and full
   `uname -r`; a matching KMI is not enough.
2. Check whether the loader writes partitions or only patches memory. Only the
   latter is temporary root.
3. Read the license. Several ports ship without one (all rights reserved), so
   you can use them but not republish the code.
4. For Pad 10 specifically, only this repo currently ships a loader tested on
   `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612`.
