# Менеджеры: путь к late-load LKM (`WysseTemp`)

## Зачем модуль

KernelSU / SukiSU-Ultra / ReSukiSU в режиме LKM — это `.ko`, который хукает
`prctl`, `faccessat`, `stat` и отдаёт `su`. Загрузка требует:

- `CAP_SYS_MODULE` (даёт стадия `caps`);
- `modules_disabled = 0` (на устройстве уже 0);
- совпадение **vermagic** и **CRC символов** (`CONFIG_MODVERSIONS=y`);
- отключённой проверки подписи (`CONFIG_MODULE_SIG_FORCE` в конфиге нет,
  `sig_enforce` не форсится) — неподписанный модуль грузится с taint.

Ограничения этой сборки:

| Параметр | Значение | Следствие |
|---|---|---|
| `CONFIG_MODVERSIONS` | `y` | нужен точный `Module.symvers` |
| `CONFIG_MODULE_FORCE_LOAD` | не задан | `insmod -f` не обойдёт CRC |
| `CONFIG_MODULE_SIG_ALL` | `y` | модуль подпишется ключом сборки (устройство его не знает, но `sig_enforce` выключен) |
| release | `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` | vermagic должен совпасть байт в байт |

Поэтому «просто взять чужой `ksu_lkm.ko`» не выйдет — нужен модуль, собранный
из **того же дерева** ядра с **тем же `.config`**.

## Сборка через GitHub Actions

Workflow: [`.github/workflows/build-lkm.yml`](../.github/workflows/build-lkm.yml).

1. Запушить репозиторий на GitHub.
2. Actions → `build-gki-lkm` → **Run workflow**.
3. Workflow клонирует `kernel/common` на коммит
   `853eb7b6b965cb9491769c38ee08ee6e9532fe69` (это и есть `-g853eb7b6b965`),
   подставляет `kernel.config`, выставляет
   `LOCALVERSION="-android13-8-00038-g853eb7b6b965-ab15936612"`,
   собирает `Image` и `modules` (получая `Module.symvers` с CRC), затем
   собирает канарейку `lkm/hello/hello.ko`.
4. Скачать артефакт `lkm-artifacts` (`hello.ko`, `Module.symvers`, `.config`).

## Проверка на устройстве

```sh
adb push hello.ko /data/local/tmp/cve98260/hello.ko
# получить caps (./uid0 caps) и в helper'е:
#   finit_module(fd, "", 0)  либо insmod /data/local/tmp/cve98260/hello.ko
adb shell dmesg | grep wyssetemp   # "hello, init_module works"
```

Если `init_module` вернул `EPERM` — не хватает `CAP_SYS_MODULE`/SID; если
`EINVAL`/`ENOEXEC` — не совпал vermagic/CRC (проверить `strings hello.ko |
grep vermagic` и сравнить с `modinfo` любого `/vendor/lib/modules/*.ko`).

## Дальше: KernelSU / SukiSU

После успешной канарейки — тот же `make M=...` для `kernel/` из
[KernelSU](https://github.com/tiann/KernelSU) (или SukiSU-Ultra) в том же
workflow (шаг «Build KernelSU LKM», сейчас `continue-on-error`). Загруженный
модуль даёт `su` и менеджер видит ядро.

Режим **WysseTemp** в менеджере: статус «Temporary root», баннер «reboot
removes root», Re-arm вместо патча boot, запрет автоустановки.

## Рабочий путь: движок zjns (рекомендуется)

Проверенный на устройстве путь — вендоренный движок
[`engine/`](../engine/NOTES.md) (MIT, zjns/CVE-2026-98260) с нашим профилем:

```powershell
# 1. собрать движок под HEY3-W09
#    clang --target=aarch64-linux-android35 -O2 -std=gnu11 -static -fno-pic \
#      -I engine engine/timer.c -o out/timer -pthread

# 2. установить менеджер KernelSU (нужен libksud.so)
adb install -r -g KernelSU_v3.3.2.apk

# 3. один прогон на загрузку
.\wyssetemp.ps1            # сам ребутнёт, зальёт и дождётся вердикта
```

Успех:

```
[+] fake cred A=... selinux_state=...
[ksu] ksud=.../lib/arm64/libksud.so version=ksud 3.x (uapi: 6)
KSU_LOADED
```

```sh
adb shell su -c id     # uid=0 ... context=u:r:ksu:s0
```

## Текущий статус

- [x] `cred`/`task_struct` leak (профиль HEY3-W09: `timer_site`, `cred_low21`,
      `off_task_cred=0x798`, `copy_process_low21=0x1322c8`, `task_alloc=0x1200`)
- [x] real cred zero-write → `uid=0`, `u:r:shell:s0` (`./timer`, проверено)
- [x] 48 читателей `exec_update_lock` → `-EINTR` стабильно; `mprotect`-локеры
      на 5.15 мешают (exec висит в `mmap_read_lock`) — отключены
- [x] детект уязвимой попытки по `comm` зомби (`yexec` = exec сорвался)
- [x] fake cred (full caps, `sid=kernel`) — запись указателя в `task->cred`
- [ ] `KSU_LOADED` (ksud late-load) — в работе
- [ ] `hello.ko` через собранный CI (fallback, workflow упирается в OOM на ThinLTO)
