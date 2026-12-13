package com.wyssetemp.tester;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.app.ActivityManager;
import android.os.Bundle;
import android.widget.CheckBox;
import android.os.Handler;
import android.os.Looper;
import android.text.method.ScrollingMovementMethod;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import rikka.shizuku.Shizuku;

/** Watches whether the temporary root survives: calls `su -c id` on a timer. */
public class MainActivity extends Activity {

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final SimpleDateFormat time = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private boolean dark;
    private int cBg, cCard, cAccent, cText, cMuted, cLine, cOk, cBad;
    private Typeface fBody, fBodyMedium, fTitle;

    private TextView status, counters, logView;
    private Button startBtn;
    private Spinner durationSpinner;
    private CheckBox stressBox;
    private int ticks;

    private volatile boolean running;
    private int ok, fail, streak, best;
    private long startedAt;
    private long lastUptime = -1;

    private static final int REQ = 0x5453;
    private static final int INTERVAL_MS = 15_000;
    private static final int[] MINUTES = {5, 10, 30, 60};

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        dark = (getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        pickColors();
        loadFonts();
        if (getActionBar() != null) getActionBar().hide();
        Window w = getWindow();
        w.setStatusBarColor(cBg);
        w.setNavigationBarColor(cBg);
        w.getDecorView().setSystemUiVisibility(dark ? 0
                : (View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR));
        setContentView(buildUi());
    }

    private void pickColors() {
        if (dark) {
            cBg = 0xFF06120C; cCard = 0xFF0E2417; cAccent = 0xFF4ADE80;
            cText = 0xFFE9F7EE; cMuted = 0xFF8DB3A0; cLine = 0x1FFFFFFF;
            cOk = 0xFF4ADE80; cBad = 0xFFFF8080;
        } else {
            cBg = 0xFFF2FBF5; cCard = 0xFFFFFFFF; cAccent = 0xFF127A47;
            cText = 0xFF0B1F14; cMuted = 0xFF5E7A6B; cLine = 0x12000000;
            cOk = 0xFF12864E; cBad = 0xFFB3261E;
        }
    }

    private void loadFonts() {
        try {
            fBody = tf("fonts/Onest.ttf", 400);
            fBodyMedium = tf("fonts/Onest.ttf", 600);
            fTitle = tf("fonts/Unbounded.ttf", 600);
        } catch (Throwable t) {
            fBody = Typeface.DEFAULT;
            fBodyMedium = Typeface.DEFAULT_BOLD;
            fTitle = Typeface.DEFAULT_BOLD;
        }
    }

    private Typeface tf(String asset, int weight) {
        return new Typeface.Builder(getAssets(), asset)
                .setFontVariationSettings("'wght' " + weight)
                .setWeight(weight)
                .build();
    }

    private View buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(cBg);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(34), dp(20), dp(26));
        scroll.addView(root);

        root.addView(text("WysseTemp Tester", 22, cText, fTitle));
        TextView sub = text("проверка, что рут не отваливается", 13, cMuted, fBody);
        sub.setPadding(0, dp(4), 0, dp(16));
        root.addView(sub);

        LinearLayout card = card();
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        inner.setPadding(dp(18), dp(16), dp(18), dp(16));
        card.addView(inner);

        status = text("не запущен", 17, cText, fBodyMedium);
        inner.addView(status);
        counters = text("успешно 0 · сбоев 0", 13, cMuted, fBody);
        counters.setPadding(0, dp(4), 0, dp(12));
        inner.addView(counters);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.addView(text("Длительность:", 13, cMuted, fBody),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        durationSpinner = new Spinner(this);
        String[] labels = new String[MINUTES.length];
        for (int i = 0; i < MINUTES.length; i++) labels[i] = MINUTES[i] + " мин";
        durationSpinner.setAdapter(new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_dropdown_item, labels));
        durationSpinner.setSelection(1);
        row.addView(durationSpinner);
        inner.addView(row);

        stressBox = new CheckBox(this);
        stressBox.setText("Нагружать систему (память, браузер)");
        stressBox.setTypeface(fBodyMedium);
        stressBox.setTextColor(cText);
        stressBox.setTextSize(14);
        stressBox.setChecked(true);
        inner.addView(stressBox);
        root.addView(card, margins(0, 0, 0, 12));

        startBtn = new Button(this);
        startBtn.setText("Начать тест");
        startBtn.setTextSize(16);
        startBtn.setAllCaps(false);
        startBtn.setTypeface(fBodyMedium);
        startBtn.setTextColor(dark ? 0xFF052412 : 0xFFFFFFFF);
        startBtn.setBackground(round(cAccent, 22));
        startBtn.setStateListAnimator(null);
        startBtn.setOnClickListener(v -> toggle());
        root.addView(startBtn, margins(0, 0, 0, 12, dp(56)));

        LinearLayout logCard = card();
        LinearLayout logInner = new LinearLayout(this);
        logInner.setOrientation(LinearLayout.VERTICAL);
        logInner.setPadding(dp(18), dp(14), dp(18), dp(14));
        logCard.addView(logInner);
        logInner.addView(text("События", 14, cText, fBodyMedium));
        logView = text("", 11, cMuted, Typeface.MONOSPACE);
        logView.setMovementMethod(new ScrollingMovementMethod());
        ScrollView ls = new ScrollView(this);
        ls.addView(logView);
        logInner.addView(ls, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(320)));
        root.addView(logCard);
        return scroll;
    }

    private void toggle() {
        if (running) {
            running = false;
            startBtn.setText("Начать тест");
            status.setText("остановлено");
            return;
        }
        ok = fail = streak = best = 0;
        ticks = 0;
        running = true;
        startedAt = System.currentTimeMillis();
        status.setText("идёт тест…");
        startBtn.setText("Остановить");
        logView.setText("");
        log("старт, интервал 15 с");
        ui.postDelayed(this::tick, 300);
    }

    private void tick() {
        if (!running) return;
        new Thread(() -> {
            ticks++;
            if (stressBox != null && stressBox.isChecked()) stress(ticks);
            boolean good = checkRoot();
            String up = uptime();
            ui.post(() -> {
                if (good) { ok++; streak++; best = Math.max(best, streak); }
                else { fail++; streak = 0; }
                long left = Math.max(0, MINUTES[durationSpinner.getSelectedItemPosition()] * 60
                        - (System.currentTimeMillis() - startedAt) / 1000);
                counters.setText("успешно " + ok + " · сбоев " + fail
                        + " · подряд " + streak + " (макс " + best + ") · осталось " + left + " с");
                status.setText(good ? "рут на месте" : "рут пропал!");
                status.setTextColor(good ? cOk : cBad);
                if (!good) log("✗ su не ответил");
                else if (fail == 0 && ok % 10 == 0) log("✓ " + ok + " проверок подряд");
                if (up != null && !up.isEmpty()) log("uptime: " + up);
                if (left <= 0) { running = false; startBtn.setText("Начать тест");
                    log("тест завершён: успешно " + ok + ", сбоев " + fail);
                    status.setText(fail == 0 ? "итог: рут стабилен" : "итог: были сбои");
                } else {
                    ui.postDelayed(MainActivity.this::tick, INTERVAL_MS);
                }
            });
        }).start();
    }

    private boolean checkRoot() {
        // Only the app's own su grant is tested: that is what "root" means here.
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = r.readLine()) != null) sb.append(line);
            p.waitFor();
            return sb.toString().contains("uid=0");
        } catch (Throwable t) {
            return false;
        }
    }

    private void stress(int n) {
        try {
            ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
            ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
            am.getMemoryInfo(mi);
            long avail = mi.availMem / (1024 * 1024);
            byte[] hog = new byte[96 * 1024 * 1024];
            for (int i = 0; i < hog.length; i += 4096) hog[i] = (byte) i;
            Thread.sleep(2500);
            hog = null;
            System.gc();
            String extra = "";
            if (n % 5 == 0) {
                Intent web = new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"));
                web.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try { startActivity(web); extra = " +браузер"; } catch (Throwable ignored) { }
            }
            if (n % 7 == 0) {
                try { Runtime.getRuntime().exec(new String[]{"su", "-c", "am kill-all"}).waitFor(); extra += " +kill-all"; } catch (Throwable ignored) { }
            }
            log("нагрузка: свободно " + avail + " МБ" + extra);
        } catch (Throwable t) {
            log("нагрузка не удалась: " + t);
        }
    }

    private String uptime() {
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"/system/bin/cat", "/proc/uptime"});
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String s = r.readLine();
            p.waitFor();
            if (s == null) return "";
            double up = Double.parseDouble(s.split("\\s+")[0]);
            long cur = (long) up;
            String out = cur + " с";
            if (lastUptime > 0 && cur + 5 < lastUptime) out += " (был ребут)";
            lastUptime = cur;
            return out;
        } catch (Throwable t) {
            return "";
        }
    }

    private void log(String s) {
        ui.post(() -> logView.append(time.format(new Date()) + "  " + s + "\n"));
    }

    private LinearLayout card() {
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable g = round(cCard, 24);
        g.setStroke(Math.max(1, dp(0.6f)), cLine);
        v.setBackground(g);
        return v;
    }

    private GradientDrawable round(int color, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(radiusDp));
        return g;
    }

    private TextView text(String s, int sp, int color, Typeface tf) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        t.setTypeface(tf);
        return t;
    }

    private LinearLayout.LayoutParams margins(int l, int t, int r, int b) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.setMargins(dp(l), dp(t), dp(r), dp(b));
        return p;
    }

    private LinearLayout.LayoutParams margins(int l, int t, int r, int b, int h) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, h);
        p.setMargins(dp(l), dp(t), dp(r), dp(b));
        return p;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private int dp(float v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    @Override
    protected void onDestroy() {
        running = false;
        super.onDestroy();
    }
}
