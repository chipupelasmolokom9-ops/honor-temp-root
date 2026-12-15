# WysseTemp v1.2 — stable root + app update

Temporary in-memory root for the **HONOR Pad 10 HEY3-W00** (MagicOS 10 / Android 16,
kernel `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612`), bootloader stays
locked, no partition writes, reboot removes everything.

Asset: **`WysseTemp-1.2.apk`** (Shizuku client; bundles the fixed engine).
The raw engine binary is also in `backup/hey3-w09-ab15936612/timer`
(311872 bytes, sha256 `e8e4997b83c9ce3b...`).

## Fixes (engine)

- **Fixed the periodic kernel panics / reboots (main fix).**
  The previous "permissive" stage wrote zero to `selinux_state - 7`. In this
  kernel the 7 bytes before `selinux_state` are the tail of `sel_netport_hash`
  (bucket 255, `list.prev`). Corrupting them caused `list_add corruption` ->
  `kernel BUG at lib/list_debug.c:29` inside `sel_netport_sid()` on the next
  socket bind to a port `== 255 (mod 256)` — typically 5-120 s or ~2 hours
  after root. Reproduced from Honor `dumplog/*/last_kmsg` and fixed:
  - zero `selinux_state + 0` (offsets 0..7) instead of `-7`, leaving
    `sel_netport_hash` untouched;
  - restore `selinux_state.initialized` (+2) with a pointer plant writing
    `P | 1` (the compiler reads `bool` fields as bit 0 of the byte, so an even
    aligned pointer reads as `false`!);
  - reload the stock policy while still permissive
    (`/sys/fs/selinux/policy` -> `/sys/fs/selinux/load`), which now takes the
    proper `sidtab_convert` path and restores the exact `policycap` bitmap;
  - then `ksud late-load`, then `echo 1 > enforce`.
  Result: `su -c id` -> `uid=0(root) ... context=u:r:ksu:s0`, `getenforce` ->
  `Enforcing`, `kernelsu` Live, no delayed panic.
- **`/data/adb` cleanup before late-load** (marker
  `/data/local/tmp/wyssetemp/clean_modules`): removes Zygisk Next leftovers
  (`zygisksu/`, hidden `service.d/.zn_cleanup.sh`, `.feature_config`,
  `module_configs`, `.umount`, module dirs) — this also caused reboots right
  after `KSU_LOADED`.
- `oom guard` now only writes `oom_score_adj` when the process `comm` is
  `timer` (previous build could touch PID 1).
- `panic_on_warn` is only zeroed when procfs reports it as 1 (no more wasted
  plant attempts).
- **Kernel crash auto-log**: the stage script and AutoSync copy the newest
  Honor `dumplog/*/last_kmsg` and `faultdetect/history.log` to
  `/sdcard/Download/WysseTemp/kernel_logs/` (`kmsg_<timestamp>.txt`,
  `fault_history.txt`, world-readable, `sync`ed) — survives reboot and does
  not need root to read.

## App 1.2

- Honor devices catalog (`catalog/devices.json` via jsDelivr, raw fallback):
  highlights the current device, shows "not found" + custom profile form, and
  "Copy device info" to clipboard instead of opening a GitHub issue.
- Modules screen: `ksud module list` with enable/disable toggles.
- AutoSync every 15 min (+ BOOT_COMPLETED / MY_PACKAGE_REPLACED): checks
  Shizuku / root / boot counter, auto-starts the engine when Shizuku is up,
  re-arms the oom guard, drops page caches and copies kernel crash dumps
  (`sync.log` records `cache=dropped`, `klog=ok`).
- Auto-update check against GitHub Releases; first-run disclaimer; ru/en by
  system language; light/dark green theme; Unbounded + Onest fonts; progress
  with %/ETA and return from the manager.
- **fix:** NPE in the auto-update check when the update banner view is not
  built yet (`updateInfo`/`updateCard` were touched from the background check
  started in `onCreate`) - this crashed the 1.1 client on launch as soon as a
  newer release appeared.

## Upgrade

Install `WysseTemp-1.2.apk` over the old version (`adb install -r` or tap the
APK). If the pad is rooted, reboot first to start from a clean boot; a second
exploit run in the same boot always parks. One run per boot; after a failed
run the engine stays parked — only a reboot clears it.

## Notes

- Tested on HONOR Pad 10 `HEY3-W00` (Android 16, kernel 5.15.194) with
  ReSukiSU v4.2.0-rc3 and KernelSU v3.3.2 (late-load).
- Previous releases: v1.1 (device catalog, copy device info, custom profiles),
  v1.0 (first public client + tester).
- Full technical details: `docs/RESEARCH_LOG.md` (sections 10 and 11).
