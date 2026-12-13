# Draft: PR to `fynks/awesome-temporary-root`

Target file: `docs/devices/honor.md` — add one row to **Supported builds**.

## PR title

```
docs(honor): add HONOR Pad 10 (HEY3-W00) CVE-2026-98260 report
```

## PR body

```markdown
Adds a tested Honor Pad 10 port for `CVE-2026-98260` (POSIX CPU timer UAF).

**Device**
- Model: HONOR Pad 10 `HEY3-W00`, device `HNHEY3-Q1`
- OS: MagicOS `10.0.0.136C636E4R104P1` (Android 16)
- Kernel: `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612`, KMI `android13-5.15`, 4 KB pages
- Bootloader: locked, `user` build; nothing is written to partitions

**Loader**
- [WysseTemp](https://github.com/chipupelasmolokom9-ops/honor-temp-root) — Shizuku/ADB launcher for the vendored zjns `CVE-2026-98260` engine, then `libksud.so late-load --kmi android13-5.15`.
- Release tested: [v1.0](https://github.com/chipupelasmolokom9-ops/honor-temp-root/releases/tag/v1.0)

**Evidence (on hardware, 2026-12-13)**
```
$ uname -r
5.15.194-android13-8-00038-g853eb7b6b965-ab15936612

$ adb shell 'grep -i kernelsu /proc/modules'
kernelsu 233472 1 - Live ...

$ adb shell su -c id
uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0
```
Manager status: ReSukiSU `v4.2.0-rc3` reports `Working` (LKM, uapi 4); KernelSU `v3.3.2` (uapi 7) also late-loads. SELinux stays **Enforcing** after the load. Root lives until a full reboot.

**Notes**
- One exploit run per boot; a failed run parks a process that must stay alive until reboot.
- `ksud unload` on this late-loaded module panics the kernel — reboot instead.
- No SUSFS/kernel-level hiding (stock GKI), so banking/anti-cheat detection is not guaranteed.

**Checklist**
- [x] Exact model, firmware build, full `uname -r` and page size recorded
- [x] Tested on owned hardware
- [x] Loader source and release are public
- [x] Bootloader stays locked; no partition writes
```

## Row to insert into `docs/devices/honor.md`

Insert after the HONOR Pad 9 row:

```markdown
| HONOR Pad 10<br><kbd>Tested</kbd><br>[Source](https://github.com/chipupelasmolokom9-ops/honor-temp-root) | HEY3-W00 / HNHEY3-Q1 | MagicOS `10.0.0.136C636E4R104P1` (Android 16), `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` (KMI `android13-5.15`, 4 KB)<br>Loader: [WysseTemp](https://github.com/chipupelasmolokom9-ops/honor-temp-root) (`CVE-2026-98260`; Shizuku/ADB, KernelSU or ReSukiSU late-load, `uid=0(root)` / `u:r:ksu:s0`, SELinux Enforcing; release v1.0) |
```
