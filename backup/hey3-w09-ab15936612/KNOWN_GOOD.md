# Known-good: HONOR Pad 10 HEY3-W00, temporary root

Зафиксированная рабочая сборка WysseTemp (проверена 2026-12-13).

## Устройство

- HONOR Pad 10, `HEY3-W00`, серийник скрыт
- ядро `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612`
- загрузчик locked, разделы не пишутся
- SELinux Enforcing

## Артефакты

| файл | SHA-256 |
|---|---|
| `timer` | `ADCEBEA3795D00CF88941D2B9D3DDB3F402D3DB349112417E8DF5548CD8EEB7E` |

Сборка: `clang --target=aarch64-linux-android35 -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I. -ffunction-sections -fdata-sections timer.c -o timer -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro -pthread`

## Что подтверждено этим бинарником

- fake cred (запись в `task->cred`) → `uid=0 euid=0`
- `ksud late-load` (KernelSU 3.3.2 uapi 7 и ReSukiSU 4.2.0-rc3 uapi 4)
- `su -c id` → `uid=0(root) ... context=u:r:ksu:s0`
- ReSukiSU UI: Working (LKM, «Jailbreak»)
- `su` от имени app uid (10180) тоже `u:r:ksu:s0`, `/data/app` читается
- модуль-скрипты (`post-fs-data.sh`, `service.sh`) и `resetprop` работают

## Запуск

```sh
adb push timer /data/local/tmp/wyssetemp/timer
adb shell "cd /data/local/tmp/wyssetemp && setsid ./timer fake > fake.log 2>&1 </dev/null &"
```

Или с ретраями по ребутам:

```powershell
.\run_until_ksu.ps1 -Adb "C:\platform-tools\adb.exe" -Binary "backup\hey3-w09-ab15936612\timer" -Attempts 8
```

## Ограничения

- одна попытка на загрузку; при `parking without reap` — только `adb reboot`;
- `ksud unload` на late-load модуле роняет ядро (проверено) — не использовать;
- overlay-модули (`system/` внутри модуля) вручную не монтируются; проверка на late-load — в работе.
