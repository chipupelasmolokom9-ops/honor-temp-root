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

## Текущий статус

- [x] `selinux_state.enforcing = 0` (zero-write, проверено: `seltest` → `SEL_WRITE_OK`)
- [x] `cred`/`task_struct` leak + запись указателя (fake cred, full caps, `sid=kernel`)
- [x] 48 читателей `exec_update_lock` → `-EINTR` наступает стабильно
- [x] детект уязвимой попытки по `comm` зомби (`yexec` = exec сорвался)
- [ ] `hello.ko` грузится (workflow + `finit_module`)
- [ ] KernelSU/SukiSU LKM
