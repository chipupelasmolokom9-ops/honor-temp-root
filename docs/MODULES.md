# Modules with a late-load root

WysseTemp loads KernelSU with `ksud late-load` **after boot**. That changes what
modules can do. Summary:

| Module kind | Works? | Notes |
|---|---|---|
| `post-fs-data.sh` / `service.sh` scripts | ✅ tested | `ksud late-load` runs the module stage scripts; in the app: `su -c /data/adb/ksu/bin/ksud post-fs-data` then `... services` |
| `resetprop` / `system.prop` values | ✅ tested | `resetprop` is a symlink to `ksud` in `/data/adb/ksu/bin` |
| `ksud module install / enable / disable / uninstall / list` | ✅ tested | install works; enabling/disabling takes effect on the next late-load or after running the stage scripts |
| Module `action.sh` | ✅ | run via `ksud module action <id>` (only if the module defines it) |
| `/system` overlay (`system/` inside the module) | ⚠️ untested | manual `ksud post-fs-data` from a shell did not mount it; whether the real late-load stage mounts it for already-started zygote has not been verified |
| Zygisk / Shamiko / LSPosed | ❌ | zygote is already running; Zygisk Next could only inject after `stop; start`, which on this pad once ended in a full reboot |
| Kernel modules (`*.ko`), SUSFS, kernel drivers | ❌/⚠️ | stock locked kernel: no matching KMI module; and any foreign kernel driver in the same boot as the parked exploit can panic |

## In the app

`Настройки → Модули` lists what `ksud module list` returns and lets you toggle
`enable` / `disable` per module. Toggling only changes the module flag; scripts
run on the next late-load (or after you run the stage commands manually).

## Manual stage run (while root is active)

```sh
su -c /data/adb/ksu/bin/ksud post-fs-data
su -c /data/adb/ksu/bin/ksud services
su -c /data/adb/ksu/bin/ksud module list
```

## Safety rules for our setup

- One exploit run per boot; don't load other kernel drivers/rootkit cheats while
  WysseTemp is parked (see `docs/RESEARCH_LOG.md` and the panic notes).
- `ksud unload` on a late-loaded module panics this kernel — reboot instead.
- Fewer modules = fewer ways to destabilise a root that already lives in a
  fragile parked state.
- A failed late-load leaves the exploit parked; only a reboot cleans it.

## What "most modules work" means here

Script/prop modules — the bulk of tweak/optimization modules — work, because
late-load executes their stage scripts. Boot-time modules (overlay mounts,
Zygisk injection, early-boot hooks) do not, because the system is already up.
