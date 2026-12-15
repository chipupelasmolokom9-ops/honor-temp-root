# Research log: how WysseTemp was built

Working notes from the HEY3-W00 session (December 2026). Everything below was
verified on the device unless marked as a hypothesis.

## 0. Goal and constraints

Honor Pad 10 `HEY3-W00`, bootloader locked, `user` build, SELinux enforcing,
kernel `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` (GKI `android13-5.15`).
Requirements: temporary root only, no partition writes, reboot wipes it, a
KernelSU-family manager must end up working (`su` in `u:r:ksu:s0`).

Termux was ruled out immediately: it runs as `untrusted_app` without tracefs,
so the timer/exec race cannot be driven from it. All work happens over ADB
(`shell`, uid 2000, domain `u:r:shell:s0`, tracefs available).

## 1. Choosing the engine

We vendored **zjns/CVE-2026-98260** (MIT) instead of extending our own
`src/uid0.c`: its `fake` mode already ends with a late-load of an installed
manager through `libksud.so`, which is exactly the required primitive. The
engine is copied to `engine/` with the license and notes.

Derived primitives:

- `./timer` — real-credit zero-write (`cred->uid = 0`), gives `uid=0` in
  `u:r:shell:s0`; used for diagnostics.
- `./timer fake` — forged `cred` (full caps, `sid=kernel`, uid/euid 0) plus
  `ksud late-load`.

## 2. Profile for this build

Offsets and addresses came from `vmlinux.elf`, `System.map` and BTF for the
exact build (`ab15936612`), then were re-checked against the running kernel:

| field | value | how |
|---|---|---|
| `timer_site` | `0xffffffc00827e288` | static symbol of the timer base |
| `timer_low21` | `0x7e288` | low 21 bits used by the spray matcher |
| `cred_low21` | `0x18a6dc` | `prepare_creds` call site |
| `off_task_cred` | `0x798` | disassembly of `__arm64_sys_getuid` |
| `copy_process_low21` | `0x1322c8` | leak scan anchor |
| `task_alloc_bytes` | `0x1200` | task slab size |
| `selinux_state`, `panic_on_warn`, `root_user`, `init_user_ns`, `init_ucounts`, `init_groups` | see `engine/profiles.h` | static symbols, KASLR-slid at runtime |

`off_task_cred = 0x798` was confirmed two ways: `ldr x8, [x8, #0x798]` /
`ldr w8, [x8, #4]` in `__arm64_sys_getuid`, and a NULL-write test that panicked
the kernel as soon as the child was woken.

## 3. Lock selection (5.15 specifics)

On this kernel only `signal->exec_update_lock` is a killable lock reachable
from the timer path (readers open `/proc/<pid>/mem`). The `mprotect`-based
lockers used by the upstream engine hang `execve` inside `mmap_read_lock`, so
they are disabled (`LOCKERS 0`).

The killer thread runs pinned to CPU 0 without `sched_yield`. The vulnerable
attempt is detected from the zombie's `comm`: `yexec` means `execve` aborted
(the UAF window was hit); any other name means the exec succeeded and the child
is reaped normally (safe retry).

## 4. Credential leak

`scan_cred_allocs()` finds the child's `cred` (`R`) by scanning the kmalloc
trace for the `prepare_creds` call site, then filters by size/count
(`cred_req=0xb0`, `cred_alloc=0xc0`, `cred_compact=1`). The leaked call-site
address also gives the **KASLR slide**: `site - STATIC_CRED_SITE`
(`0xffffffc00818a6dc`), which must be page-aligned.

Getting the slide from the leak (instead of from the first plant) turned out to
be essential: data-symbol writes (`selinux_state`, `panic_on_warn`) must happen
**before** the fake-cred plant, because that plant trips a
`WARN_ON_ONCE(RB_EMPTY_NODE)` inside `release_task()`, and with
`panic_on_warn=1` the kernel panics before the write lands.

## 5. Page spray

The freed task lives in an order-1 page. The spray keeps 8 threads sending
8 KiB datagrams with a stale timer node payload (`parent`, `target`) and
records every `mm_page_alloc` from the kmem trace. The engine counts
`ord1_ours` (order-1 pages actually allocated by our sockets) and `writes`;
a hit is `hit=1` plus `free_seen=1`.

Observed on this device:

- good boot: `hit=1`, `ord1_ours` 1 500–15 000, target page reclaimed in
  0.5–2 s;
- bad boot: `ord1_ours` 250 000–350 000 with `hit=0` — the freed block is
  split by order-0 allocations or stays in a SLUB partial list, so the
  order-1 marker never matches;
- forcing the ftrace ids (`alloc=262`, `free=260`) fixed a boot where the
  pairing heuristic swapped them (`alloc=260/free=262`) and calibration
  failed.

## 6. Fake cred and the `status` trap

First fake-cred attempts looked like failures because the child still reported
uid 2000. The reason: `/proc/<pid>/status` shows `real_cred`, while `getuid()`
reads `task->cred`. The child was changed to report its own `getuid()/geteuid()`
over a pipe; the write then showed garbage uids (`uid=-128 euid=-120`), which
proved `task->cred` had been replaced. Zeroing `cred->uid` and `cred->euid`
in the forged page produced `uid=0 euid=0`.

## 7. Late-load

With uid 0, SELinux permissive (in-memory zero write, ~4 plant rounds) and
`panic_on_warn=0`, the worker runs a generated `ksu_stage.sh`:

1. find the manager's `libksud.so` (ReSukiSU first, then KernelSU, then a
   fallback `ksud`);
2. `libksud.so late-load --kmi android13-5.15 --allow-shell --package-name ...`;
3. wait for `^kernelsu ` in `/proc/modules`, print `KSU_LOADED`;
4. restore `echo 1 > /sys/fs/selinux/enforce` (root keeps working in enforcing
   because the `ksu` domain carries its own rules).

First success was KernelSU v3.3.2 (`uapi 7`), later ReSukiSU v4.2.0-rc3
(`uapi 4`); in both cases `su -c id` returned `uid=0 ... u:r:ksu:s0`, and the
manager UI reported the module as working.

## 8. Failure modes we hit

- **`ksud unload`** on a late-loaded module kills this kernel (tested once:
  `Killed`, device rebooted). Never unload; reboot instead.
- **Module scripts at late-load**: leaving Zygisk Next installed made the next
  boot load KSU and then reboot on its own. Fix: optional marker
  `/data/local/tmp/wyssetemp/clean_modules` makes the stage script remove
  `/data/adb/modules/*` before late-load.
- **Zygisk Next after late-load**: `stop; start` did inject it
  (`zn-nsdaemon-zygote` appeared), but the framework restart plus a parked
  exploit ended in a full reboot. Treat Zygisk as experimental here.
- **Two exploit runs in one boot**: the second always parks (`hit=0`,
  `page_free` garbage). One run per boot is a hard rule.
- **Broken quoting in the first `ksu_stage.sh`** (`; fi` on its own line)
  masked a successful late-load; the run printed `late-load rc=0` but not
  `KSU_LOADED`.

## 9. Verification set

- `grep -i kernelsu /proc/modules` → `kernelsu ... Live`.
- `su -c id` → `uid=0(root) ... context=u:r:ksu:s0`.
- `su 10180 -c 'cat /proc/self/attr/current'` → `u:r:ksu:s0` (app-domain root
  can read `/data/app` and `/data/media/0/Android/data`).
- RootChecker reports root properly installed; Wild Detector (Native Detector
  base) passes all basic checks; Standoff 2 starts without a root warning.

## 10. 2026-12-15: post-load reboots and the `/data/adb` cleanup

After a day of experiments the pad started rebooting itself 30-60 s after
`KSU_LOADED` on every attempt. Reinstalling the manager from scratch did not
help. A diagnostic dump written by the stage script (while still uid 0,
before `ksud late-load`) showed the real leftovers in `/data/adb`:

- `/data/adb/zygisksu/` (Zygisk Next state);
- a hidden `/data/adb/service.d/.zn_cleanup.sh` — the old glob `service.d/*`
  never matched dotfiles, so the previous cleanup missed it;
- `/data/adb/ksu/.feature_config`, `/data/adb/ksu/module_configs/`,
  `/data/adb/ksu/.umount` and an old `.allowlist` entry list.

The stage script now, when `/data/local/tmp/wyssetemp/clean_modules` exists,
dumps all of the above into the log and removes `/data/adb/zygisksu`,
`module_configs`, `.feature_config`, `.umount`, every file in `service.d` /
`post-fs-data.d` (`find -mindepth 1 -delete` for dotfiles too) and everything
under `modules/` and `modules_update/` before `late-load`.

Result: first clean run reached `late-load rc=0`, `KSU_LOADED`, `su` →
`uid=0(root) ... u:r:ksu:s0`, `getenforce` → `Enforcing`, and the pad stayed
up without the usual 30-60 s reboot (root and `kernelsu Live` still fine
minutes later). Build with the fix: `timer` 310848 bytes
(sha256 `c7fdcdd436784123…`).

Note: after a hard reboot during a crashed exploit run, recently written files
in `/data/local/tmp` can come back as all-NUL bytes (f2fs rollback of
un-checkpointed writes). Always verify the pushed `timer` sha256 before
running; a zero-filled binary does nothing.

## 11. 2026-12-15 (evening): SELinux netport panic and the real fix

Root cause of the periodic reboots after `KSU_LOADED` (about every 1-2 hours,
`AP_S_PANIC` in `faultdetect/history.log`): the old "permissive" stage wrote
eight zero bytes at `selinux_state - 7`. In this kernel the last 7 bytes before
`selinux_state` are the tail of `sel_netport_hash` (bucket 255 `list.prev`).
Zeroing them left `head.prev = 0x78`; the first socket bind to a port
`== 255 (mod 256)` then hit `__list_add_valid` inside `sel_netport_sid()` ->
`kernel BUG at lib/list_debug.c:29` -> panic. Confirmed with the dumps in
`/data/vendor/log/reliability/dumplog/*/last_kmsg`.

Fix (stage script + plant primitive):
- zero `selinux_state + 0` (offsets 0..7) instead of `-7`: enforcing=0,
  checkreqprot=0, initialized=0, policycap[0..4]=0; `sel_netport_hash` stays
  untouched.
- restore `initialized` with a pointer plant ("ptr" mode, target
  `selinux_state + 2`, using `node->__rb_parent_color = P | 1`). Kernel detail:
  `bool` fields are read by the compiler as bit 0 of the byte (`ldarb` +
  `tbz w10,#0`), so an aligned pointer (even low byte) reads as *false*.
  `parent = pcval & ~3 = P` points at a fake rb_node inside the sprayed page;
  rb_next() safety for the cached-leftmost case uses `P->__rb_right = node`,
  `P->__rb_parent = 0`.
- while still permissive the stage script reloads the stock policy
  (`dd if=/sys/fs/selinux/policy of=/sys/fs/selinux/load bs=4194304`), which
  now takes the proper `sidtab_convert` path (initialized=1) and restores the
  exact policycap bitmap; then `ksud late-load`, then `echo 1 > enforce`.
- `oom guard` only writes oom_score_adj when the process comm is `timer`.
- `panic_on_warn` is only zeroed when the procfs read returns 1.

Reboots before `KSU_LOADED` (when the pointer plant wrote an even pointer or
the policy was reloaded with initialized=0) were different failure modes:
a first-load reload with `initialized=0` builds a fresh sidtab without the old
SIDs (`called before initial load_policy` / `unrecognized SID`), and KernelSU's
own `setenforce(true)` then killed the system within seconds.

Result: `KSU_LOADED`, `su` -> `uid=0 ... u:r:ksu:s0`, `Enforcing`, pad alive
15+ minutes with no panic (previously 5-120 s or ~2 h). Final build: `timer`
311360 bytes (sha256 `12f3f5991a8b94da...`).
