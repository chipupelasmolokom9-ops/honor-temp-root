# Менеджер: late-load LKM (`WysseTemp`)

## Суть

KernelSU / SukiSU-Ultra / ReSukiSU работают как LKM — модуль `.ko`, который цепляет
`prctl`, `faccessat`, `stat` и даёт `su`. Для обычной загрузки `insmod` требует:

- `CAP_SYS_MODULE` (в ядре проверяется `caps`);
- `modules_disabled = 0` (на стоке стоит 1);
- совпадения **vermagic** и **CRC символов** (`CONFIG_MODVERSIONS=y`);
- подписи модуля (`CONFIG_MODULE_SIG_FORCE` на стоке выключен,
  `sig_enforce` не выставлен) — неподписанный модуль принимается с taint.

`WysseTemp` обходит всё это: **не грузит модуль через `insmod`**, а патчит
ядро в памяти через `ksud late-load` (kallsyms + jump labels), поэтому
vermagic/CRC/подписи не важны, а `modules_disabled` не проверяется.

Проверка на HEY3-W09 (`5.15.194-android13-8-00038-g853eb7b6b965-ab15936612`):
`./timer fake` → `late-load rc=0` → `kernelsu ... Live` в `/proc/modules` →
`su -c id` даёт `uid=0 ... context=u:r:ksu:s0`.

## Что подтверждено на устройстве

| Менеджер | Версия | UAPI | Результат |
|---|---|---|---|
| ReSukiSU | v4.2.0-rc3 (35171) | 4 | `KSU_LOADED`, `su` = `u:r:ksu:s0`, UI: **Working** (LKM, режим «Jailbreak») |
| KernelSU | v3.3.2 (32767) | 7 | `KSU_LOADED`, `su` = `u:r:ksu:s0` |

Важно: надпись **«Jailbreak»** в ReSukiSU — это штатное имя LKM-режима
(«jailbreak mode»), а не ошибка. Менеджер видит загруженный модуль и пишет,
что root работает.

SELinux после загрузки снова **Enforcing** — это делает сам загрузчик
(`echo 1 > /sys/fs/selinux/enforce` в конце скрипта). Root при этом полностью
рабочий: домен `u:r:ksu:s0` разрешён политикой, permissive нужен был только
на время `late-load`.

## Сборка

```powershell
# 1. Собрать движок под HEY3-W09
#    clang --target=aarch64-linux-android35 -O2 -std=gnu11 -static -fno-pic \
#      -I engine engine/timer.c -o out/timer -pthread

# 2. Поставить менеджер (ReSukiSU или KernelSU) — движок сам найдёт его libksud.so
adb install -r -g ReSukiSU.apk

# 3. Запуск (одна попытка на загрузку)
adb push out/timer /data/local/tmp/wyssetemp/timer
adb shell "cd /data/local/tmp/wyssetemp && setsid ./timer fake > fake.log 2>&1 </dev/null &"
```

Или всё сразу, с ретраями по ребутам:

```powershell
.\run_until_ksu.ps1 -Adb "C:\platform-tools\adb.exe" -Binary "..\zjns\timer\timer" -Attempts 8
```

Успех в логе:

```
[ksu] ksud=.../com.resukisu.resukisu-.../lib/arm64/libksud.so pkg=com.resukisu.resukisu version=ksud 4.2.0-rc3 (uapi: 4)
[ksu] late-load rc=0
KSU_LOADED
```

```sh
adb shell su -c id     # uid=0 ... context=u:r:ksu:s0
```

## Статус

- [x] `cred`/`task_struct` leak (профиль HEY3-W09: `timer_site`, `cred_low21`,
      `off_task_cred=0x798`, `copy_process_low21=0x1322c8`, `task_alloc=0x1200`)
- [x] real cred zero-write → `uid=0`, `u:r:shell:s0` (`./timer`, стабильно)
- [x] 48 читателей `exec_update_lock` → `-EINTR` у жертвы; `mprotect`-локеры
      на 5.15 не годятся (exec виснет в `mmap_read_lock`) — отключены
- [x] детект уязвимой попытки по `comm` зомби (`yexec` = exec сорвался)
- [x] fake cred (full caps, `sid=kernel`) — запись в `task->cred`
- [x] `KSU_LOADED` — `ksud late-load` на ReSukiSU и KernelSU
- [x] `su` → `uid=0`, `context=u:r:ksu:s0`; менеджер показывает Working
- [ ] `hello.ko` через CI (fallback; workflow упирается в OOM на ThinLTO)
- [ ] стабильность: ~40–50% на загрузку, добивается ретраями (1–3 ребута)

## Ограничения

- Рут живёт до ребута; загрузчик locked, разделы не пишутся.
- Один прогон на загрузку: после неудачи процесс паркуется (держит zомби),
  чистая перезагрузка — только `adb reboot`.
- При `parking without reap` не убивать процесс вручную: init может
  переиспользовать stale node и уронить ядро.
