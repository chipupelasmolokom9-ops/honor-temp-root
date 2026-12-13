# WysseTemp Edge — safe UI/game tweaks

Conservative module for the late-load WysseTemp root. It does **not** touch
`/system`, does **not** patch the kernel and can be fully undone.

## What it changes

| change | why | risk |
|---|---|---|
| `window/transition/animator_animation_scale = 0.5` | UI feels snappier without disabling animations | none, a normal Android setting |
| `debug.sf.latch_unsignaled = 1` | SurfaceFlinger latches unsignaled buffers, slightly lower frame latency | low, prop only |
| `read_ahead_kb = 256` (per block device) | mild read-ahead bump for game assets | low, saved and restored |

Nothing here is a "magic" boost: no governor changes, no `vm.*` surgery, no
thermal or scheduler hacks. Everything is reversible.

## Install

```sh
# build the zip (PowerShell)
powershell -File build.ps1
adb push out/wyssetemp-edge.zip /data/local/tmp/
adb shell "su -c '/data/adb/ksu/bin/ksud module install /data/local/tmp/wyssetemp-edge.zip'"
adb shell "su -c '/data/adb/ksu/bin/ksud post-fs-data; /data/adb/ksu/bin/ksud services'"
adb shell "su -c 'cat /data/local/tmp/wyssetemp-edge.log'"
```

## Revert

```sh
adb shell "su -c 'sh /data/adb/modules/wyssetemp-edge/revert.sh'"
```

or just reboot: root is gone anyway, and `revert.sh` restores the saved values.

## Notes

- Requires the manager's userspace (`ksud`) to run the module stages; we
  trigger them with `ksud post-fs-data` / `ksud services` after late-load.
- `read_ahead` originals are stored in `/data/adb/wyssetemp-edge/` so
  `revert.sh` can restore them.
- If `settings put` fails (SELinux), the module logs it and leaves the value
  untouched.
