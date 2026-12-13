package com.wyssetemp.root;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.method.ScrollingMovementMethod;
import android.view.Gravity;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.Arrays;

import rikka.shizuku.Shizuku;

/** Minimal WysseTemp client: runs the engine through Shizuku (shell uid). */
public class MainActivity extends Activity {

    private static final int REQ = 0x5754;
    private static final String DIR = "/data/local/tmp/wyssetemp";

    private TextView status;
    private TextView logView;
    private Spinner spinner;
    private Button runBtn;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean busy = false;

    private static final String[] NAMES = {
            "Авто (что найдётся)", "KernelSU", "ReSukiSU", "SukiSU-Ultra", "KernelSU-Next"
    };
    private static final String[] PKGS = {
            "", "me.weishu.kernelsu", "com.resukisu.resukisu",
            "com.sukisu.ultra", "com.rifsxd.ksunext"
    };

    private final Shizuku.OnRequestPermissionResultListener permListener =
            (requestCode, grantResult) -> {
                if (requestCode != REQ) return;
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    setStatus("Shizuku: доступ выдан");
                    runBtn.setEnabled(true);
                } else {
                    setStatus("Shizuku: в доступе отказано");
                    runBtn.setEnabled(false);
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
        Shizuku.addRequestPermissionResultListener(permListener);
        refreshShizuku();
    }

    private View buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(32, 32, 32, 32);

        TextView title = new TextView(this);
        title.setText("WysseTemp — временный KernelSU");
        title.setTextSize(20);
        root.addView(title);

        status = new TextView(this);
        status.setTextSize(14);
        status.setPadding(0, 12, 0, 12);
        root.addView(status);

        TextView label = new TextView(this);
        label.setText("Менеджер:");
        root.addView(label);

        spinner = new Spinner(this);
        spinner.setAdapter(new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_dropdown_item, NAMES));
        root.addView(spinner);

        runBtn = new Button(this);
        runBtn.setText("Получить рут");
        runBtn.setEnabled(false);
        runBtn.setOnClickListener(v -> onRunClicked());
        root.addView(runBtn);

        Button test = new Button(this);
        test.setText("Проверить Shizuku (id)");
        test.setOnClickListener(v -> new Thread(() -> append("$ id\n" + sh("id") + "\n")).start());
        root.addView(test);

        Button pushBtn = new Button(this);
        pushBtn.setText("Только загрузить движок");
        pushBtn.setOnClickListener(v -> new Thread(() -> {
            boolean ok = pushEngine();
            append(ok ? "движок загружен\n" : "движок НЕ загружен\n");
        }).start());
        root.addView(pushBtn);

        Button clear = new Button(this);
        clear.setText("Очистить лог");
        clear.setOnClickListener(v -> logView.setText(""));
        root.addView(clear);

        logView = new TextView(this);
        logView.setTextSize(11);
        logView.setGravity(Gravity.START);
        logView.setTextIsSelectable(true);
        logView.setMovementMethod(new ScrollingMovementMethod());
        ScrollView scroller = new ScrollView(this);
        scroller.addView(logView);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(scroller, lp);
        return root;
    }

    private void refreshShizuku() {
        try {
            if (!Shizuku.pingBinder()) {
                setStatus("Shizuku не запущен. Запусти Shizuku и открой экран снова.");
                runBtn.setEnabled(false);
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                setStatus("Shizuku: готов");
                runBtn.setEnabled(true);
            } else {
                setStatus("Нужно разрешение Shizuku — запрашиваю…");
                Shizuku.requestPermission(REQ);
            }
        } catch (Throwable t) {
            setStatus("Shizuku недоступен: " + t);
            runBtn.setEnabled(false);
        }
    }

    private void onRunClicked() {
        if (busy) return;
        if (!Shizuku.pingBinder()
                || Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
            refreshShizuku();
            return;
        }
        busy = true;
        runBtn.setEnabled(false);
        final String pkg = PKGS[Math.max(0, spinner.getSelectedItemPosition())];
        new Thread(() -> runExploit(pkg)).start();
    }

    /** Pushes the bundled engine over Shizuku without relying on stdin. */
    private boolean pushEngine() {
        try {
            byte[] data = readAsset("timer");
            String b64 = Base64.encodeToString(data, Base64.NO_WRAP);
            append("== загрузка движка (" + data.length + " байт) ==\n");
            sh("/system/bin/rm -f " + DIR + "/timer.b64; mkdir -p " + DIR);

            final int step = 48000;
            for (int off = 0; off < b64.length(); off += step) {
                String chunk = b64.substring(off, Math.min(b64.length(), off + step));
                String r = sh("printf '%s' '" + chunk + "' >> " + DIR + "/timer.b64");
                if (r != null && r.contains("error")) {
                    append(r);
                    return false;
                }
            }
            String fin = sh("/system/bin/base64 -d " + DIR + "/timer.b64 > " + DIR + "/timer.new && "
                    + "/system/bin/chmod 755 " + DIR + "/timer.new && /system/bin/mv -f " + DIR + "/timer.new " + DIR + "/timer && rm -f " + DIR + "/timer.b64 && echo PUSHED");
            append(fin.trim() + "\n");
            return fin.contains("PUSHED");
        } catch (Throwable t) {
            append("push error: " + t + "\n");
            return false;
        }
    }

    private void runExploit(String pkg) {
        try {
            if (!pushEngine()) {
                append("! не удалось загрузить движок\n");
                finish(false);
                return;
            }

            String env = pkg.isEmpty() ? "" : "WYSSE_MANAGER_PKG='" + pkg + "' ";
            String run = "cd " + DIR + " && rm -f app.log && "
                    + "(" + env + "/system/bin/setsid ./timer fake > app.log 2>&1 </dev/null &) && "
                    + "echo STARTED";
            append("== запуск: " + (pkg.isEmpty() ? "авто" : pkg) + " ==\n");
            String startOut = sh(run);
            append(startOut.trim() + "\n");
            if (!startOut.contains("STARTED")) {
                append("! движок не стартовал\n");
                finish(false);
                return;
            }

            int seen = 0;
            long deadline = System.currentTimeMillis() + 15 * 60 * 1000L;
            boolean loaded = false, parked = false;
            while (System.currentTimeMillis() < deadline) {
                Thread.sleep(1500);
                String all = sh("cat " + DIR + "/app.log 2>/dev/null");
                if (all == null) all = "";
                if (all.length() > seen) {
                    append(all.substring(seen));
                    seen = all.length();
                    if (all.contains("KSU_LOADED")) { loaded = true; break; }
                    if (all.contains("parking without reap")) { parked = true; break; }
                }
            }
            if (loaded) {
                append("\n== KSU_LOADED, проверяю su ==\n");
                append(sh("su -c id") + "\n");
                append(sh("grep -i kernelsu /proc/modules") + "\n");
                finish(true);
            } else {
                append(parked ? "\n! движок запарковался (неудача) — нужен ребут\n"
                              : "\n! вердикта нет за 15 минут\n");
                finish(false);
            }
        } catch (Throwable t) {
            append("Ошибка: " + t + "\n");
            finish(false);
        }
    }

    private void finish(boolean ok) {
        busy = false;
        ui.post(() -> {
            runBtn.setEnabled(true);
            setStatus(ok ? "Готово: рут работает" : "Не вышло (см. лог)");
        });
    }

    private String sh(String cmd) {
        try {
            String[] env = {"PATH=/sbin:/system/sbin:/system/bin:/system/xbin", "HOME=/"};
            Process p = Shizuku.newProcess(new String[]{"sh", "-c", cmd + " 2>&1"}, env, null);
            String out = readAll(p.getInputStream());
            p.waitFor();
            return out;
        } catch (Throwable t) {
            return "sh error: " + t;
        }
    }

    private static String readAll(InputStream is) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
        return bos.toString("UTF-8");
    }

    private byte[] readAsset(String name) throws Exception {
        try (InputStream is = getAssets().open(name)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[1 << 16];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }

    private void append(String s) {
        ui.post(() -> logView.append(s));
    }

    private void setStatus(String s) {
        ui.post(() -> status.setText(s));
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(permListener);
        super.onDestroy();
    }
}
