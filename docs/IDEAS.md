# Backlog / ideas for WysseTemp

Everything below is a candidate improvement; nothing here is a promise.

## App

- [x] Modules screen: `ksud module list`, enable / disable per module
- [ ] Install a module zip from the app (SAF picker + `ksud module install`)
- [ ] Run module stage scripts (`post-fs-data`, `services`) from the app after late-load
- [ ] Panic guard: before running, check `/proc/modules` for non-stock kernel drivers
      loaded in this boot and warn "foreign kernel module detected — reboot first"
- [ ] Panic detector: if `uptime` is small after a run, show "looks like a kernel panic"
- [ ] "SELinux permissive for N seconds" toggle with countdown and auto-`enforce=1`
- [ ] Auto re-root after reboot: start Shizuku (wireless debugging) + run the engine
- [ ] Share/export the log as a file (currently clipboard only for device info)
- [ ] History of runs (time, result, manager, attempt count)
- [ ] Save a profile for any device and sync it to `catalog/devices.json` via PR

## Engine / root

- [ ] Profiles catalog for more Honor devices (HEY2-W09, ANB-AN00, etc.) in
      `catalog/` with per-device payloads where licenses allow
- [ ] Spray calibration: cache warm-up and order-1-only sends to reduce `hit=0`
- [ ] Try to restore `task->cred` to the real cred after late-load (reduce the
      parked dangling pointer window) — verify carefully, may need a new write mode
- [ ] Auto-detect manager and KMI on device; fall back to `ksud` if no manager
- [ ] Support for other KSU-family managers' package names in the picker

## Modules

- [ ] Test whether `/system` overlay modules mount during the real late-load stage
- [ ] Safe mode toggle: temporarily disable all modules (rename `modules` dir)
- [ ] Ship the `wyssetemp-edge` tweak module as a release asset and install it
      from the app's Modules screen

## Docs / community

- [ ] Screenshots of the Modules screen in README
- [ ] English translation of the Russian docs / a bilingual README
- [ ] PRs to awesome-temporary-root for new devices once tested
- [ ] Troubleshooting page (panic, parking, adb offline, manager not detecting)
