# WysseTemp — Honor Pad Temp Root

Temporary root for a **locked-bootloader** Honor Pad 10: no partition writes, no
boot image patching. The exploit gives a `uid=0` credential, then KernelSU /
ReSukiSU is loaded **in memory** through the manager's own `libksud.so late-load`.
Reboot removes everything.

**Download:** [Releases v1.2](https://github.com/chipupelasmolokom9-ops/honor-temp-root/releases/tag/v1.2) - `WysseTemp-1.2.apk` (Shizuku client; includes the stable SELinux fix). Previous: [v1.1](https://github.com/chipupelasmolokom9-ops/honor-temp-root/releases/tag/v1.1), [v1.0](https://github.com/chipupelasmolokom9-ops/honor-temp-root/releases/tag/v1.0) (client + `WysseTempTester-1.0.apk`).

## What's new in v1.2

- **Stable root (main fix).** The old permissive stage zeroed 7 bytes before
  `selinux_state` - those bytes are the tail of `sel_netport_hash`, so the next
  socket bind to a port `== 255 (mod 256)` hit `__list_add_valid` in
  `sel_netport_sid()` and panicked the kernel (within minutes to a couple of
  hours). The engine now zeroes `selinux_state + 0` instead, restores
  `initialized` with a pointer plant (`P | 1` - the kernel reads `bool` fields
  as bit 0 of the byte), reloads the stock policy through `sidtab_convert`
  while permissive, then runs `ksud late-load`. Result: `su` in `u:r:ksu:s0`,
  `Enforcing`, no delayed panic. Details: `docs/RESEARCH_LOG.md` section 11.
- **`/data/adb` cleanup** before late-load - Zygisk Next leftovers (`zygisksu/`,
  hidden `service.d/.zn_cleanup.sh`, `.feature_config`, `module_configs`).
- **Kernel crash auto-log.** The stage script and AutoSync copy the newest
  Honor `dumplog/*/last_kmsg` + `faultdetect/history.log` to
  `/sdcard/Download/WysseTemp/kernel_logs/` (readable without root).
- **App 1.2.** Honor devices catalog ("not found" + custom profile), "Copy
  device info" instead of a GitHub issue, Modules screen (`ksud module list`,
  enable/disable), AutoSync every 15 min (Shizuku/root/boot counter, oom guard
  re-arm, `drop_caches`, kernel log copy), auto-update check, first-run
  disclaimer, ru/en by system language, light/dark green theme, Unbounded +
  Onest fonts.

Verified on:

| | |
|---|---|
| Device | Honor Pad 10 `HEY3-W00` (`HNHEY3-Q1`), MagicOS 10 (Android 16) |
| Kernel | `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` (GKI 5.15) |
| Bootloader | locked, `user` build |
| Exploit | CVE-2026-98260 — UAF in `posix-cpu-timers` vs `execve` |
| Result | `su -c id` → `uid=0(root) ... context=u:r:ksu:s0` |
| Managers | KernelSU v3.3.2 (uapi 7), ReSukiSU v4.2.0-rc3 (uapi 4) |
| Lifetime | until reboot |

## Screenshots

| App | Settings | Tester |
|---|---|---|
| ![](docs/screenshots/main.png) | ![](docs/screenshots/settings.png) | ![](docs/screenshots/tester.png) |

## Quick start

Requirements: platform-tools (`adb`), USB debugging, the manager APK of your
choice installed (KernelSU, SukiSU-Ultra, ReSukiSU — the runner picks the first
`libksud.so` it finds).

```powershell
# one-command runner: reboot -> exploit -> late-load -> verify su
python wyssetemp\wyssetemp.py
```

or double-click `wyssetemp\root.bat`.

Options:

```text
--attempts N    boots to try (default 8; the exploit is a per-boot lottery)
--no-reboot     reuse the current boot
--real          only the uid-0 shell stage, skip KernelSU
--adb PATH      explicit adb.exe
```

Manual path:

```sh
adb push backup/hey3-w09-ab15936612/timer /data/local/tmp/wyssetemp/timer
adb shell "chmod 755 /data/local/tmp/wyssetemp/timer"
adb shell "cd /data/local/tmp/wyssetemp && setsid ./timer fake > fake.log 2>&1 </dev/null &"
adb shell "cat /data/local/tmp/wyssetemp/fake.log | tail -20"
```

Success in the log:

```text
[fake] child uid=0 euid=0; forking worker
[ksu] ksud=.../lib/arm64/libksud.so version=ksud 4.2.0-rc3 (uapi: 4)
[ksu] late-load rc=0
KSU_LOADED
```

```sh
adb shell su -c id
# uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0
```

## How it works (short)

1. `signal->exec_update_lock` is held by 48 POSIX-timer readers; the victim's
   `execve` fails with `-EINTR` after `release_task()` already freed the task —
   a use-after-free window.
2. A page spray reclaims the freed order-1 page; a stale timer node is planted
   so `rb_erase()` writes a pointer (`rb_parent`) of our choosing.
3. `fake` mode points `task->cred` at a forged `cred` (full caps, `sid=kernel`,
   uid/euid 0) — `getuid()` in the child confirms the write.
4. SELinux is switched to permissive in memory only, `panic_on_warn` cleared,
   then the manager's `libksud.so late-load --kmi android13-5.15` patches the
   kernel in memory and loads the LKM. The manager then reports **Working**.
5. The engine parks (holds the fake cred page). One exploit run per boot:
   a reboot is the only clean reset.

## Limits

- One attempt per boot: after a failed run the process must stay parked.
  Killing it can make `init` reuse a stale timer node and panic the kernel.
- Root is temporary and appears only after boot; modules that require boot-time
  hooks (Zygisk, Shamiko) cannot attach to the already-running zygote. A
  `stop; start` framework restart can inject Zygisk Next, but on this device it
  once ended in a full reboot (parked exploit + zygote restart).
- No kernel-level hiding (SUSFS needs a custom kernel): anti-cheat/banking
  detection cannot be guaranteed. `Wild Detector` (Native Detector base) passes
  all basic checks; deep anti-cheats may still detect kernel patching.
- `ksud unload` on a late-loaded module crashes this kernel — do not use it.

## How it was done

A detailed research log — offsets from `vmlinux`/BTF, the `exec_update_lock`
choice, the order-1 spray statistics, the `real_cred`-vs-`cred` trap, the
KASLR slide ordering bug, manager late-load results and every failure mode we
hit — is in [`docs/RESEARCH_LOG.md`](docs/RESEARCH_LOG.md).

## Layout

- `engine/` — vendored zjns/CVE-2026-98260 engine (MIT) with the HEY3-W00
  profile and 5.15 lock fixes.
- `backup/hey3-w09-ab15936612/` — known-good binary + sources + log.
- `wyssetemp.py` / `root.bat` — reboot/retry/verify runner.
- `docs/RESEARCH_LOG.md` — how the exploit was adapted and verified, step by step.
- `docs/MANAGER.md` — manager late-load details and confirmed matrix.
- `docs/ECOSYSTEM.md` — public temporary-root projects, other CVEs and managers.
- `docs/HONOR_PROJECTS.md` — Honor/MagicOS temporary-root ports, calibration tools and managers.
- `docs/MODULES.md` — what module kinds work with a late-load root and how to run them.
- `docs/IDEAS.md` — backlog of possible improvements.

## Legal

For research and your own device only. The exploit may panic or reboot the
device; there is no warranty. Do not use it on devices you do not own.

## Credits

- zjns — original CVE-2026-98260 engine (MIT), see `engine/LICENSE.zjns`.
- KernelSU / ReSukiSU — userspace late-load support.
