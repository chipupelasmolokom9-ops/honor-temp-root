package com.wyssetemp.root;

import java.util.Locale;

/** Tiny two-language table: Russian for ru/uk/be/kk, English otherwise. */
final class L {

    static boolean ru() {
        String lang = Locale.getDefault().getLanguage();
        return "ru".equals(lang) || "uk".equals(lang) || "be".equals(lang) || "kk".equals(lang);
    }

    static String s(String key) {
        boolean r = ru();
        switch (key) {
            case "checking": return r ? "Проверка Shizuku…" : "Checking Shizuku…";
            case "sh_off": return r ? "Shizuku не запущен" : "Shizuku is not running";
            case "sh_off_sub": return r ? "Запусти Shizuku и вернись сюда" : "Start Shizuku and come back";
            case "sh_ok": return r ? "Shizuku готов" : "Shizuku is ready";
            case "sh_ok_sub": return r ? "Можно запускать" : "Ready to go";
            case "sh_ok_sub2": return r ? "Движок пойдёт через shell" : "Engine runs through the shell";
            case "sh_denied": return r ? "Нет доступа Shizuku" : "Shizuku access denied";
            case "sh_denied_sub": return r ? "Разреши доступ в Shizuku" : "Allow access inside Shizuku";
            case "sh_need": return r ? "Нужен доступ Shizuku" : "Shizuku access needed";
            case "sh_asking": return r ? "Запрашиваю разрешение…" : "Requesting permission…";
            case "sh_unavail": return r ? "Shizuku недоступен" : "Shizuku unavailable";
            case "device": return r ? "Устройство" : "Device";
            case "kernel": return r ? "Ядро" : "Kernel";
            case "manager": return r ? "Менеджер" : "Manager";
            case "get_root": return r ? "Получить рут" : "Get root";
            case "working": return r ? "Работаю…" : "Working…";
            case "working_sub": return r ? "Обычно 1–3 минуты" : "Usually 1–3 minutes";
            case "done": return r ? "Готово: рут работает" : "Done: root is live";
            case "done_sub": return r ? "su в u:r:ksu:s0" : "su in u:r:ksu:s0";
            case "fail": return r ? "Не вышло" : "Failed";
            case "fail_sub": return r ? "Нужен ребут и ещё попытка" : "Reboot and try again";
            case "see_log": return r ? "Смотри лог" : "See the log";
            case "error": return r ? "Ошибка" : "Error";
            case "log": return r ? "Лог" : "Log";
            case "clear": return r ? "очистить" : "clear";
            case "placeholder":
                return r ? "пока пусто — нажми «Получить рут»" : "empty — press “Get root”";
            case "footer":
                return r ? "WysseTemp 1.1 · открытый код на GitHub"
                         : "WysseTemp 1.1 · open source on GitHub";
            case "add_own": return r ? "Добавить свой профиль" : "Add your own profile";
            case "cp_name": return r ? "Название (например HONOR Pad X)" : "Name (e.g. HONOR Pad X)";
            case "cp_kernel": return r ? "Ядро (uname -r)" : "Kernel (uname -r)";
            case "save": return r ? "Сохранить" : "Save";
            case "own_profile": return r ? "свой профиль" : "custom profile";
            case "not_found": return r ? "Устройство не найдено в каталоге" : "Device not found in the catalog";
            case "copy_info": return r ? "Скопировать данные устройства" : "Copy device info";
            case "copied": return r ? "Данные скопированы" : "Device info copied";
            case "propose": return r ? "Предложить разработчику →" : "Propose to the maintainer →";
            case "pick_existing": return r ? "Или выбери лоадер для другого устройства из списка ниже." : "Or pick a loader for another device from the list below.";
            case "modules": return r ? "Модули" : "Modules";
            case "modules_hint": return r ? "Список модулей KernelSU. Включение/выключение — через ksud; скрипты применятся при следующем late-load." : "KernelSU module list. Enable/disable via ksud; scripts run on the next late-load.";
            case "modules_empty": return r ? "Модулей нет (или root не активен)" : "No modules (or root is not active)";
            case "enable": return r ? "Вкл" : "On";
            case "disable": return r ? "Выкл" : "Off";
            case "disabled": return r ? "выключен" : "disabled";
            case "devices": return r ? "Устройства Honor" : "Honor devices";
            case "devices_hint": return r ? "Рабочие лоадеры для других моделей Honor — каталог обновляется с GitHub." : "Working loaders for other Honor models — catalog is fetched from GitHub.";
            case "status_tested": return r ? "проверено" : "tested";
            case "status_experimental": return r ? "эксперим." : "experimental";
            case "current": return r ? "твоё устройство" : "your device";
            case "open_loader": return r ? "Открыть лоадер →" : "Open loader →";
            case "auto_sync": return r ? "Авто-синхронизация Shizuku + рут (каждые 15 мин)" : "Auto-sync Shizuku + root (every 15 min)";
            case "settings": return r ? "Настройки" : "Settings";
            case "auto_update": return r ? "Проверять обновления автоматически" : "Check for updates automatically";
            case "check_now": return r ? "Проверить сейчас" : "Check now";
            case "upd_fail": return r ? "Не удалось проверить (нет сети?)" : "Check failed (no network?)";
            case "upd_available": return r ? "Доступно обновление" : "Update available";
            case "up_to_date": return r ? "У тебя последняя версия" : "You are up to date";
            case "download": return r ? "Скачать" : "Download";
            case "disc_title":
                return r ? "Важно: прочитай перед запуском" : "Important: read before running";
            case "accept": return r ? "Принимаю" : "I accept";
            case "exit": return r ? "Выйти" : "Exit";
            case "disc_text":
                return r ? (
                        "Приложение использует публичный эксплойт ядра (CVE-2026-98260) и загружает KernelSU в память.\n\n" +
                        "• Только для твоего собственного устройства.\n" +
                        "• Возможны паники ядра, внезапные перезагрузки и потеря несохранённых данных.\n" +
                        "• Гарантия производителя может быть аннулирована. Разделы и загрузчик не изменяются, " +
                        "но рут всё равно может быть замечен приложениями и античитами.\n" +
                        "• Мы не несём ответственности за гарантию, данные, аккаунты, блокировки и любые другие последствия.\n\n" +
                        "Продолжая, ты принимаешь эти условия."
                ) : (
                        "This app uses a public kernel exploit (CVE-2026-98260) and loads KernelSU into memory.\n\n" +
                        "• For your own device only.\n" +
                        "• Kernel panics, sudden reboots and loss of unsaved data are possible.\n" +
                        "• The manufacturer warranty may be void. Partitions and the bootloader are not modified, " +
                        "but apps and anti-cheats may still detect root.\n" +
                        "• We are not responsible for warranty, data, accounts, bans or any other consequences.\n\n" +
                        "By continuing you accept these terms."
                );
            case "greet": return r ? "Мы рады видеть вас" : "Welcome";
            default: return key;
        }
    }

    static String[] greetingTails() {
        return ru() ? new String[]{"", ", мистер", ", мисс"}
                    : new String[]{"", ", mister", ", miss"};
    }

    static String[] managers() {
        return new String[]{
                ru() ? "Авто (рекомендуется)" : "Auto (recommended)",
                "KernelSU", "ReSukiSU", "SukiSU-Ultra", "KernelSU-Next"
        };
    }
}
