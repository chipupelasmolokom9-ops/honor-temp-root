# Engine: zjns/CVE-2026-98260, adapted for Honor Pad 10 (HEY3-W00)

Вендоренная копия [zjns/CVE-2026-98260](https://github.com/zjns/CVE-2026-98260) (MIT,
см. `LICENSE.zjns`, `README.zjns.md`), адаптированная под наше ядро
`5.15.194-android13-8-00038-g853eb7b6b965-ab15936612`.

Движок делает то, чего не умел наш `src/uid0.c`:

- `./timer` — real cred zero-write → `uid=0`, `u:r:shell:s0`;
- `./timer fake` — fake cred (full caps) + **late-load установленного KernelSU**
  через `libksud.so` → `su` в `u:r:ksu:s0`.

## Что изменено относительно upstream zjns

1. **Профиль HEY3-W00** в `profiles.h` (`match = 853eb7b6b965`,
   KMI `android13-5.15`, `cred_compact = 1`, `need_sgid_euid_fix = 1`).
2. **Читатели `exec_update_lock`** (`start_readers`/`stop_readers`, 48 процессов
   на `open("/proc/<pid>/mem")`) — на 5.15 killable-лок это `exec_update_lock`,
   а не `mmap_lock`.
3. **Убраны `mprotect`-локеры** (`LOCKERS 0`): на 5.15 exec-поток успевает взять
   `exec_update_lock` и потом висит в `mmap_read_lock`, сигнал не рвёт exec.
4. **Киллер на CPU0 без `sched_yield`** — успевает отправить SIGKILL сразу после
   `de_thread`, пока exec-поток ещё в критической секции.
5. **Гейт по `comm` зомби**: `yexec` = exec сорвался (UAF есть), иначе exec
   выиграл гонку (таймеры почищены, страницу реюзать бессмысленно) — такой
   зомби безопасно реюзается и попытка повторяется.
6. **Буфер трейса 32 МБ** (`/buffer_size_kb`), иначе события `mm_page_alloc`
   теряются и `hit` не детектится.
7. **На промахе (`hit=0`) зомби удерживается**, а не реюзается: реюз чужой
   страницы = паника в `cleanup_timerqueue`.
8. **Проверка результата по факту**: `fake`-стадия после каждого растения будит
   ребёнка и смотрит `uid`; пока он 2000 — повторяет. Аналогично для
   `fake_uid`-фикса.

## Сборка

```powershell
.\build.ps1 engine\timer.c engine\profiles.h
```

(или вручную clang-ом с `--target=aarch64-linux-android35 -static -fno-pic ...`).

## Запуск

```sh
adb push timer /data/local/tmp/wyssetemp/timer
adb shell chmod 755 /data/local/tmp/wyssetemp/timer

# uid-0 shell
adb shell '/data/local/tmp/wyssetemp/timer'

# KernelSU (нужен установленный me.weishu.kernelsu)
adb shell 'cd /data/local/tmp/wyssetemp && setsid ./timer fake > fake.log 2>&1 </dev/null &'
adb shell 'tail -30 /data/local/tmp/wyssetemp/fake.log'   # ждём KSU_LOADED
adb shell 'su -c id'                                       # u:r:ksu:s0
```

## Важно

- Один прогон на загрузку. Повторный триггер в той же загрузке опасен (stale nodes).
- Никогда не убивать запаркованный процесс: `init` реюзит удержанные ноды → паника.
- После успеха `fake` родитель паркуется и держит страницу fake cred через сокеты;
  единственная безопасная очистка — ребут.
