package com.wyssetemp.root;

import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.widget.EditText;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ColorMatrix;
import android.graphics.ColorMatrixColorFilter;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffXfermode;
import android.graphics.Shader;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.Toast;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.io.InputStream;

import rikka.shizuku.Shizuku;

/** WysseTemp: temporary KernelSU launcher over Shizuku. */
public class MainActivity extends Activity {

    private static final int REQ = 0x5754;
    private static final String DIR = "/data/local/tmp/wyssetemp";
    private static final String VERSION = "1.2";
    private static final String[] CATALOG_URLS = {
            "https://cdn.jsdelivr.net/gh/chipupelasmolokom9-ops/honor-temp-root@main/catalog/devices.json",
            "https://raw.githubusercontent.com/chipupelasmolokom9-ops/honor-temp-root/main/catalog/devices.json"
    };
    private static final String API_LATEST =
            "https://api.github.com/repos/chipupelasmolokom9-ops/honor-temp-root/releases/latest";

    private static final String[] NAMES = L.managers();
    private static final String[] PKGS = {
            "", "me.weishu.kernelsu", "com.resukisu.resukisu",
            "com.sukisu.ultra", "com.rifsxd.ksunext"
    };

    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean busy = false;

    private boolean dark;
    private int cBg, cCard, cAccent, cAccentSoft, cText, cMuted, cLine, cDanger, cOk;
    private Typeface fBody, fBodyMedium, fTitle;

    private TextView statusTitle, statusSub, logView, greet;
    private Spinner spinner;
    private Button runBtn, pushBtn;
    private ValueAnimator pulse;
    private View statusCard, dot, managerCard;
    private ProgressBar bar;
    private View updateCard;
    private TextView updateInfo;
    private long startedAt;
    private int progressPct;

    private final Shizuku.OnRequestPermissionResultListener permListener =
            (code, result) -> {
                if (code != REQ) return;
                if (result == PackageManager.PERMISSION_GRANTED) {
                    setStatus(L.s("sh_ok"), L.s("sh_ok_sub"), false);
                    runBtn.setEnabled(true);
                    if (pushBtn != null) pushBtn.setEnabled(true);
                } else {
                    setStatus(L.s("sh_denied"), L.s("sh_denied_sub"), true);
                    runBtn.setEnabled(false);
                    if (pushBtn != null) pushBtn.setEnabled(false);
                }
            };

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
        w.getDecorView().setSystemUiVisibility(
                dark ? 0 : (View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR));

        if (!getPreferences(MODE_PRIVATE).getBoolean("accepted", false)) {
            setContentView(buildDisclaimer());
        } else {
            startMain();
        }
    }

    private void startMain() {
        setContentView(buildUi());
        Shizuku.addRequestPermissionResultListener(permListener);
        refreshShizuku();
        if (getPreferences(MODE_PRIVATE).getBoolean("autoUpdate", true)) checkUpdates(false, null);
        if (getSharedPreferences(AutoSync.PREFS, MODE_PRIVATE).getBoolean("enabled", false))
            AutoSync.schedule(this);
    }

    private View buildUpdateCard() {
        LinearLayout card = card(cCard, 24);
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.HORIZONTAL);
        inner.setGravity(Gravity.CENTER_VERTICAL);
        inner.setPadding(dp(18), dp(14), dp(18), dp(14));
        updateInfo = text("", 13, cText, fBodyMedium);
        inner.addView(updateInfo, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView go = text(L.s("download"), 13, cAccent, fBodyMedium);
        go.setPadding(dp(10), dp(6), dp(4), dp(6));
        go.setOnClickListener(v -> openUrl("https://github.com/chipupelasmolokom9-ops/honor-temp-root/releases/latest"));
        inner.addView(go);
        card.addView(inner);
        return card;
    }

    private void showSettings() {
        ScrollView sc = new ScrollView(this);
        sc.setFillViewport(true);
        sc.setBackgroundColor(cBg);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(16) + statusBarHeight(), dp(20), dp(26));
        sc.addView(root);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView back = text("‹", 26, cAccent, fBody);
        back.setPadding(dp(2), 0, dp(14), 0);
        back.setOnClickListener(v -> startMain());
        top.addView(back);
        top.addView(text(L.s("settings"), 22, cText, fTitle));
        root.addView(top, margins(0, 0, 0, 16));

        LinearLayout card = card(cCard, 24);
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        inner.setPadding(dp(18), dp(16), dp(18), dp(16));
        inner.addView(text("WysseTemp " + VERSION, 13, cMuted, fBody));

        CheckBox auto = new CheckBox(this);
        auto.setText(L.s("auto_update"));
        auto.setTypeface(fBodyMedium);
        auto.setTextColor(cText);
        auto.setTextSize(14);
        auto.setChecked(getPreferences(MODE_PRIVATE).getBoolean("autoUpdate", true));
        auto.setOnCheckedChangeListener((b, v) ->
                getPreferences(MODE_PRIVATE).edit().putBoolean("autoUpdate", v).apply());
        inner.addView(auto);

        CheckBox sync = new CheckBox(this);
        sync.setText(L.s("auto_sync"));
        sync.setTypeface(fBodyMedium);
        sync.setTextColor(cText);
        sync.setTextSize(14);
        SharedPreferences sp = getSharedPreferences(AutoSync.PREFS, MODE_PRIVATE);
        sync.setChecked(sp.getBoolean("enabled", false));
        sync.setOnCheckedChangeListener((b, v) -> {
            sp.edit().putBoolean("enabled", v).apply();
            if (v) AutoSync.schedule(this); else AutoSync.cancel(this);
        });
        inner.addView(sync);

        TextView result = text("", 13, cMuted, fBody);
        result.setPadding(0, dp(8), 0, dp(8));
        inner.addView(result);

        Button check = new Button(this);
        check.setText(L.s("check_now"));
        check.setAllCaps(false);
        check.setTypeface(fBodyMedium);
        check.setTextColor(cAccent);
        check.setBackground(round(cAccentSoft, 18));
        check.setStateListAnimator(null);
        check.setOnClickListener(v -> checkUpdates(true, result));
        inner.addView(check, margins(0, 0, 0, 8, dp(46)));

        Button devices = new Button(this);
        devices.setText(L.s("devices"));
        devices.setAllCaps(false);
        devices.setTypeface(fBodyMedium);
        devices.setTextColor(cAccent);
        devices.setBackground(round(cAccentSoft, 18));
        devices.setStateListAnimator(null);
        devices.setOnClickListener(v -> showDevices());
        inner.addView(devices, margins(0, 0, 0, 8, dp(46)));

        Button modules = new Button(this);
        modules.setText(L.s("modules"));
        modules.setAllCaps(false);
        modules.setTypeface(fBodyMedium);
        modules.setTextColor(cAccent);
        modules.setBackground(round(cAccentSoft, 18));
        modules.setStateListAnimator(null);
        modules.setOnClickListener(v -> showModules());
        inner.addView(modules, margins(0, 0, 0, 0, dp(46)));
        card.addView(inner);
        root.addView(card);
        setContentView(sc);
    }

    private void checkUpdates(boolean manual, TextView out) {
        new Thread(() -> {
            String tag = null, apk = null;
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(API_LATEST).openConnection();
                c.setConnectTimeout(8000);
                c.setReadTimeout(8000);
                c.setRequestProperty("Accept", "application/vnd.github+json");
                c.setRequestProperty("User-Agent", "WysseTemp");
                if (c.getResponseCode() == 200) {
                    BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream()));
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = r.readLine()) != null) sb.append(line);
                    String body = sb.toString();
                    java.util.regex.Matcher m = java.util.regex.Pattern
                            .compile("\"tag_name\"\\s*:\\s*\"([^\"]+)\"").matcher(body);
                    if (m.find()) tag = m.group(1);
                    m = java.util.regex.Pattern
                            .compile("\"browser_download_url\"\\s*:\\s*\"([^\"]+\\.apk)\"").matcher(body);
                    if (m.find()) apk = m.group(1);
                }
            } catch (Throwable ignored) {
            }

            final String t = tag, a = apk;
            ui.post(() -> {
                if (t == null) {
                    if (out != null) out.setText(manual ? L.s("upd_fail") : "");
                    return;
                }
                boolean newer = versionNewer(t, VERSION);
                if (out != null) out.setText(newer ? L.s("upd_available") + " " + t : L.s("up_to_date"));
                // updateCard/updateInfo only exist once the settings screen was built;
                // the background check also runs from onCreate, so guard against null
                if (newer && updateInfo != null && updateCard != null) {
                    updateInfo.setText(L.s("upd_available") + " " + t);
                    updateCard.setVisibility(View.VISIBLE);
                    updateCard.setOnClickListener(v -> openUrl(a != null ? a
                            : "https://github.com/chipupelasmolokom9-ops/honor-temp-root/releases/latest"));
                }
            });
        }).start();
    }

    private static boolean versionNewer(String tag, String current) {
        int[] a = nums(tag), b = nums(current);
        for (int i = 0; i < Math.max(a.length, b.length); i++) {
            int x = i < a.length ? a[i] : 0;
            int y = i < b.length ? b[i] : 0;
            if (x != y) return x > y;
        }
        return false;
    }

    private static int[] nums(String s) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\d+").matcher(s);
        java.util.List<Integer> l = new java.util.ArrayList<>();
        while (m.find()) l.add(Integer.parseInt(m.group()));
        int[] r = new int[l.size()];
        for (int i = 0; i < r.length; i++) r[i] = l.get(i);
        return r;
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Throwable ignored) {
        }
    }

    private static final String KSUD = "/data/adb/ksu/bin/ksud";

    private void showModules() {
        ScrollView sc = new ScrollView(this);
        sc.setFillViewport(true);
        sc.setBackgroundColor(cBg);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(16) + statusBarHeight(), dp(20), dp(26));
        sc.addView(root);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView back = text("‹", 26, cAccent, fBody);
        back.setPadding(dp(2), 0, dp(14), 0);
        back.setOnClickListener(v -> showSettings());
        top.addView(back);
        top.addView(text(L.s("modules"), 22, cText, fTitle));
        root.addView(top, margins(0, 0, 0, 6));

        TextView hint = text(L.s("modules_hint"), 12, cMuted, fBody);
        hint.setPadding(0, 0, 0, dp(12));
        root.addView(hint);

        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        root.addView(list);
        setContentView(sc);
        loadModules(list);
    }

    private void loadModules(LinearLayout list) {
        new Thread(() -> {
            String out = sh("su -c '" + KSUD + " module list 2>&1'");
            final String data = out == null ? "" : out;
            ui.post(() -> {
                list.removeAllViews();
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\{[^{}]*\\}").matcher(data);
                int n = 0;
                while (m.find()) {
                    String obj = m.group();
                    String id = field(obj, "id");
                    if (id == null) continue;
                    String name = field(obj, "name");
                    String ver = field(obj, "version");
                    boolean enabled = "true".equalsIgnoreCase(field(obj, "enabled"));
                    list.addView(moduleCard(list, id, name == null ? id : name, ver, enabled),
                            margins(0, 0, 0, 10));
                    n++;
                }
                if (n == 0) {
                    TextView empty = text(L.s("modules_empty"), 13, cMuted, fBody);
                    empty.setPadding(0, dp(8), 0, dp(8));
                    list.addView(empty);
                    TextView raw = text(data.trim(), 11, cMuted, Typeface.MONOSPACE);
                    raw.setPadding(0, 0, 0, dp(8));
                    list.addView(raw);
                }
            });
        }).start();
    }

    private View moduleCard(LinearLayout list, String id, String name, String ver, boolean enabled) {
        LinearLayout card = card(cCard, 22);
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.HORIZONTAL);
        inner.setGravity(Gravity.CENTER_VERTICAL);
        inner.setPadding(dp(16), dp(12), dp(16), dp(12));
        card.addView(inner);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.addView(text(name, 14, cText, fBodyMedium));
        col.addView(text(id + (ver != null ? " · " + ver : "") + (enabled ? "" : " · " + L.s("disabled")),
                11, enabled ? cMuted : cDanger, fBody));
        inner.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView toggle = text(enabled ? L.s("disable") : L.s("enable"), 13, cAccent, fBodyMedium);
        toggle.setPadding(dp(10), dp(6), dp(4), dp(6));
        toggle.setOnClickListener(v -> new Thread(() -> {
            sh("su -c '" + KSUD + " module " + (enabled ? "disable " : "enable ") + id + " 2>&1'");
            ui.post(() -> loadModules(list));
        }).start());
        inner.addView(toggle);
        return card;
    }

    private void showDevices() {
        ScrollView sc = new ScrollView(this);
        sc.setFillViewport(true);
        sc.setBackgroundColor(cBg);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(16) + statusBarHeight(), dp(20), dp(26));
        sc.addView(root);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView back = text("‹", 26, cAccent, fBody);
        back.setPadding(dp(2), 0, dp(14), 0);
        back.setOnClickListener(v -> showSettings());
        top.addView(back);
        top.addView(text(L.s("devices"), 22, cText, fTitle));
        root.addView(top, margins(0, 0, 0, 6));

        TextView hint = text(L.s("devices_hint"), 12, cMuted, fBody);
        hint.setPadding(0, 0, 0, dp(12));
        root.addView(hint);

        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        root.addView(list);
        setContentView(sc);
        addCustomCards(list);

        new Thread(() -> {
            String body = null;
            for (String url : CATALOG_URLS) {
                try {
                    java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
                    c.setConnectTimeout(8000);
                    c.setReadTimeout(8000);
                    c.setRequestProperty("User-Agent", "WysseTemp");
                    if (c.getResponseCode() == 200) {
                        BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream()));
                        StringBuilder sb = new StringBuilder();
                        String line;
                        while ((line = r.readLine()) != null) sb.append(line);
                        body = sb.toString();
                        break;
                    }
                } catch (Throwable ignored) {
                }
            }
            final String data = body;
            ui.post(() -> {
                list.removeAllViews();
                addCustomCards(list);
                if (data == null) {
                    list.addView(text(L.s("upd_fail"), 13, cDanger, fBody));
                    return;
                }
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\{[^{}]*\\}").matcher(data);
                int count = 0;
                boolean matched = false;
                while (m.find() && count < 40) {
                    String obj = m.group();
                    String name = field(obj, "name");
                    String model = field(obj, "model");
                    String dev = field(obj, "device");
                    String kernel = field(obj, "kernel");
                    String method = field(obj, "method");
                    String status = field(obj, "status");
                    String loader = field(obj, "loader");
                    String url = field(obj, "url");
                    if (name == null) continue;
                    boolean current = same(Build.MODEL, model) || same(Build.DEVICE, dev)
                            || like(Build.MODEL, model) || like(Build.DEVICE, dev);
                    if (current) matched = true;
                    list.addView(deviceCard(name, model, kernel, method, loader, status, url, current),
                            margins(0, 0, 0, 10));
                    count++;
                }
                if (!matched) list.addView(notFoundCard(), 0);
                list.addView(listFooter());
            });
        }).start();
    }

    private static String field(String obj, String key) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"").matcher(obj);
        return m.find() ? m.group(1) : null;
    }

    private static boolean like(String a, String b) {
        if (a == null || b == null) return false;
        String x = a.toLowerCase(java.util.Locale.US).replace(" ", "");
        String y = b.toLowerCase(java.util.Locale.US).replace(" ", "");
        return x.contains(y) || y.contains(x);
    }

    private static boolean same(String a, String b) {
        if (a == null || b == null) return false;
        return a.trim().equalsIgnoreCase(b.trim());
    }

    private void copyDeviceInfo() {
        String info = "Device: " + Build.MODEL + "\n"
                + "Codename: " + Build.DEVICE + "\n"
                + "Kernel: " + System.getProperty("os.version", "?") + "\n"
                + "Android: " + Build.VERSION.RELEASE + "\n"
                + "ABI: " + (Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "?");
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("WysseTemp device", info));
            Toast.makeText(this, L.s("copied"), Toast.LENGTH_SHORT).show();
        } catch (Throwable t) {
            Toast.makeText(this, String.valueOf(t), Toast.LENGTH_SHORT).show();
        }
    }

    private void addCustomProfile() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);
        final EditText name = new EditText(this);
        name.setHint(L.s("cp_name"));
        final EditText kernel = new EditText(this);
        kernel.setHint(L.s("cp_kernel"));
        box.addView(name); box.addView(kernel);

        new AlertDialog.Builder(this)
                .setTitle(L.s("add_own"))
                .setView(box)
                .setPositiveButton(L.s("save"), (d, w) -> {
                    String n = name.getText().toString().trim();
                    String k = kernel.getText().toString().trim();
                    if (n.isEmpty()) return;
                    String cur = getPreferences(MODE_PRIVATE).getString("custom", "");
                    cur = (cur.isEmpty() ? "" : cur + "\n") + n + "|" + k;
                    getPreferences(MODE_PRIVATE).edit().putString("custom", cur).apply();
                    showDevices();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void addCustomCards(LinearLayout list) {
        String cur = getPreferences(MODE_PRIVATE).getString("custom", "");
        if (cur.isEmpty()) return;
        for (String line : cur.split("\n")) {
            String[] p = line.split("\\|");
            if (p.length < 1 || p[0].isEmpty()) continue;
            String n = p[0];
            String k = p.length > 1 ? p[1] : "";
            String u = p.length > 2 ? p[2] : null;
            list.addView(deviceCard(n, L.s("own_profile"), k, "", null,
                    "experimental", u, true), margins(0, 0, 0, 10));
        }
    }

    private View listFooter() {
        LinearLayout card = card(cCard, 22);
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        inner.setPadding(dp(16), dp(12), dp(16), dp(12));
        card.addView(inner);

        TextView add = text(L.s("add_own"), 13, cAccent, fBodyMedium);
        add.setPadding(0, dp(6), 0, dp(8));
        add.setOnClickListener(v -> addCustomProfile());
        inner.addView(add);

        TextView copy = text(L.s("copy_info"), 13, cAccent, fBodyMedium);
        copy.setPadding(0, dp(2), 0, dp(6));
        copy.setOnClickListener(v -> copyDeviceInfo());
        inner.addView(copy);
        return card;
    }

    private View notFoundCard() {
        String model = Build.MODEL;
        String dev = Build.DEVICE;
        String kernel = System.getProperty("os.version", "?");
        LinearLayout card = card(dark ? 0xFF2A1A12 : 0xFFFFF6E5, 22);
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        inner.setPadding(dp(16), dp(14), dp(16), dp(14));
        card.addView(inner);

        inner.addView(text(L.s("not_found"), 15, cText, fBodyMedium));
        inner.addView(text(model + " · " + dev + " · " + kernel, 11, cMuted, fBody));

        TextView copy = text(L.s("copy_info"), 13, cAccent, fBodyMedium);
        copy.setPadding(0, dp(10), 0, dp(2));
        copy.setOnClickListener(v -> copyDeviceInfo());
        inner.addView(copy);

        TextView own = text(L.s("add_own"), 13, cAccent, fBodyMedium);
        own.setPadding(0, dp(12), 0, dp(2));
        own.setOnClickListener(v -> addCustomProfile());
        inner.addView(own);

        TextView pick = text(L.s("pick_existing"), 12, cMuted, fBody);
        pick.setPadding(0, dp(6), 0, dp(2));
        inner.addView(pick);
        return card;
    }

    private View deviceCard(String name, String model, String kernel, String method,
                            String loader, String status, String url, boolean current) {
        LinearLayout card = card(current ? blend(cCard, cAccent, dark ? 0.16f : 0.10f) : cCard, 22);
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        inner.setPadding(dp(16), dp(14), dp(16), dp(14));
        card.addView(inner);

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(text(name, 15, cText, fBodyMedium),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        boolean ok = "tested".equalsIgnoreCase(status);
        TextView chip = text(ok ? L.s("status_tested") : L.s("status_experimental"),
                10, ok ? cOk : cDanger, fBodyMedium);
        chip.setPadding(dp(8), dp(3), dp(8), dp(3));
        chip.setBackground(round(ok ? cAccentSoft : (dark ? 0x22FF8080 : 0x14B3261E), 10));
        head.addView(chip);
        inner.addView(head);

        TextView sub = text((model == null ? "" : model) + (current ? " · " + L.s("current") : ""),
                12, cAccent, fBody);
        sub.setPadding(0, dp(3), 0, dp(2));
        inner.addView(sub);

        if (kernel != null) inner.addView(text(kernel, 11, cMuted, fBody));
        if (method != null) inner.addView(text(method, 11, cMuted, fBody));
        if (loader != null) inner.addView(text("Loader: " + loader, 11, cMuted, fBody));

        if (url != null) {
            TextView open = text(L.s("open_loader"), 12, cAccent, fBodyMedium);
            open.setPadding(0, dp(8), 0, dp(2));
            open.setOnClickListener(v -> openUrl(url));
            inner.addView(open);
        }
        return card;
    }

    private View buildDisclaimer() {
        ScrollView sc = new ScrollView(this);
        sc.setFillViewport(true);
        sc.setBackground(new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{cBg, blend(cBg, cAccent, dark ? 0.05f : 0.06f)}));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(22), dp(40), dp(22), dp(28));
        sc.addView(root);

        root.addView(text("WysseTemp", 26, cText, fTitle));
        TextView t = text(L.s("disc_title"), 15, cAccent, fBodyMedium);
        t.setPadding(0, dp(10), 0, dp(12));
        root.addView(t);

        TextView body = text(L.s("disc_text"), 14, cText, fBody);
        body.setLineSpacing(dp(4), 1f);
        root.addView(body);

        Button accept = new Button(this);
        accept.setText(L.s("accept"));
        accept.setTextSize(16);
        accept.setTypeface(fBodyMedium);
        accept.setAllCaps(false);
        accept.setTextColor(dark ? 0xFF052412 : 0xFFFFFFFF);
        accept.setBackground(round(cAccent, 22));
        accept.setStateListAnimator(null);
        accept.setOnClickListener(v -> {
            getPreferences(MODE_PRIVATE).edit().putBoolean("accepted", true).apply();
            startMain();
        });
        root.addView(accept, margins(0, 22, 0, 8, dp(56)));

        Button exit = secondary(L.s("exit"), v -> finish());
        root.addView(exit, margins(0, 0, 0, 0, dp(46)));
        return sc;
    }

    private void pickColors() {
        if (dark) {
            cBg = 0xFF06120C;
            cCard = 0xFF0E2417;
            cAccent = 0xFF4ADE80;
            cAccentSoft = 0x244ADE80;
            cText = 0xFFE9F7EE;
            cMuted = 0xFF8DB3A0;
            cLine = 0x1FFFFFFF;
            cDanger = 0xFFFF8080;
            cOk = 0xFF4ADE80;
        } else {
            cBg = 0xFFF2FBF5;
            cCard = 0xFFFFFFFF;
            cAccent = 0xFF127A47;
            cAccentSoft = 0x1F127A47;
            cText = 0xFF0B1F14;
            cMuted = 0xFF5E7A6B;
            cLine = 0x12000000;
            cDanger = 0xFFB3261E;
            cOk = 0xFF12864E;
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
        scroll.setFitsSystemWindows(true);
        GradientDrawable bg = new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{cBg, blend(cBg, cAccent, dark ? 0.05f : 0.06f)});
        scroll.setBackground(bg);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(16) + statusBarHeight(), dp(20), dp(26));
        scroll.addView(root);

        root.addView(buildHeader(), margins(0, 0, 0, 16));
        statusCard = buildStatusCard();
        statusCard.setOnClickListener(v -> refreshShizuku());
        root.addView(statusCard, margins(0, 0, 0, 14));
        root.addView(buildInfoCard(), margins(0, 0, 0, 14));
        managerCard = buildManagerCard();
        root.addView(managerCard, margins(0, 0, 0, 14));

        runBtn = new Button(this);
        runBtn.setText(L.s("get_root"));
        runBtn.setTextSize(16);
        runBtn.setTypeface(fBodyMedium);
        runBtn.setTextColor(dark ? 0xFF052412 : 0xFFFFFFFF);
        runBtn.setAllCaps(false);
        runBtn.setStateListAnimator(null);
        runBtn.setBackground(new RippleDrawable(
                ColorStateList.valueOf(dark ? 0x33FFFFFF : 0x33FFFFFF),
                round(cAccent, 22), null));
        runBtn.setEnabled(false);
        runBtn.setOnClickListener(v -> onRunClicked());
        root.addView(runBtn, margins(0, 0, 0, 10, dp(56)));



        root.addView(buildLogCard(), margins(0, 0, 0, 0));

        TextView footer = text(L.s("footer"), 11, cMuted, fBody);
        footer.setPadding(0, dp(14), 0, 0);
        footer.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW,
                        Uri.parse("https://github.com/chipupelasmolokom9-ops/honor-temp-root")));
            } catch (Throwable ignored) {
            }
        });
        root.addView(footer);
        return scroll;
    }

    private View buildHeader() {
        LinearLayout h = new LinearLayout(this);
        h.setOrientation(LinearLayout.HORIZONTAL);
        h.setGravity(Gravity.CENTER_VERTICAL);

        Bitmap logo = null;
        try (InputStream is = getAssets().open("logo.jpg")) {
            logo = BitmapFactory.decodeStream(is);
        } catch (Throwable ignored) {
        }
        if (logo != null) {
            RoundedImage iv = new RoundedImage(this, dp(18));
            iv.setScaleType(ImageView.ScaleType.CENTER_CROP);
            iv.setImageBitmap(logo);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(56), dp(56));
            lp.setMargins(0, 0, dp(14), 0);
            h.addView(iv, lp);
        }

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        TextView title = text("WysseTemp", 28, cText, fTitle);
        col.addView(title);

        greet = text(greeting(), 13, cMuted, fBody);
        greet.setPadding(0, dp(3), 0, 0);
        col.addView(greet);
        h.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView gear = text("⚙", 22, cMuted, fBody);
        gear.setPadding(dp(10), dp(6), dp(2), dp(6));
        gear.setOnClickListener(v -> showSettings());
        h.addView(gear);
        return h;
    }

    private View buildStatusCard() {
        LinearLayout card = card(cCard, 24);
        LinearLayout st = new LinearLayout(this);
        st.setOrientation(LinearLayout.HORIZONTAL);
        st.setGravity(Gravity.CENTER_VERTICAL);
        st.setPadding(dp(18), dp(16), dp(18), dp(16));

        dot = text("●", 20, cMuted, fBody);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        dlp.setMargins(0, 0, dp(12), 0);
        st.addView(dot, dlp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        statusTitle = text(L.s("checking"), 17, cText, fBodyMedium);
        statusSub = text("", 12, cMuted, fBody);
        statusSub.setPadding(0, dp(3), 0, 0);
        col.addView(statusTitle);
        col.addView(statusSub);
        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        bar.setProgress(0);
        bar.setVisibility(View.GONE);
        bar.setProgressTintList(ColorStateList.valueOf(cAccent));
        bar.setProgressBackgroundTintList(ColorStateList.valueOf(cLine));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(6));
        blp.setMargins(0, dp(10), 0, 0);
        col.addView(bar, blp);
        st.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        card.addView(st);
        return card;
    }

    private View buildInfoCard() {
        LinearLayout card = card(cCard, 24);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(18), dp(6), dp(18), dp(6));
        card.addView(col);
        addInfoRow(col, L.s("device"), safe(Build.MODEL) + " · " + safe(Build.DEVICE));
        addInfoRow(col, L.s("kernel"), System.getProperty("os.version", "?"));
        addInfoRow(col, "Android", Build.VERSION.RELEASE + " · "
                + (Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "?"));
        return card;
    }

    private View buildManagerCard() {
        LinearLayout card = card(cCard, 24);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(14), dp(18), dp(14));

        TextView title = text(L.s("manager"), 13, cMuted, fBody);
        card.addView(title);

        spinner = new Spinner(this);
        spinner.setAdapter(new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_dropdown_item, NAMES));
        spinner.setPadding(dp(2), dp(2), dp(2), dp(2));
        card.addView(spinner);

        return card;
    }

    private View buildLogCard() {
        LinearLayout card = card(cCard, 24);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(12), dp(18), dp(12));

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(text(L.s("log"), 14, cText, fBodyMedium),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView clear = text(L.s("clear"), 12, cAccent, fBodyMedium);
        clear.setPadding(dp(8), dp(6), dp(2), dp(6));
        clear.setOnClickListener(v -> logView.setText(""));
        head.addView(clear);
        card.addView(head);

        logView = text("", 11, cMuted, Typeface.MONOSPACE);
        logView.setHint(L.s("placeholder"));
        ScrollView ls = new ScrollView(this);
        ls.addView(logView);
        card.addView(ls, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(170)));
        return card;
    }

    private String greeting() {
        return L.s("greet");
    }

    /** Duotone the photo into the app palette so it matches the green theme. */
    private Bitmap stylePhoto(Bitmap src) {
        if (src == null) return null;
        int w = src.getWidth(), h = src.getHeight();
        Bitmap out = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
        Canvas c = new Canvas(out);
        Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);

        ColorMatrix cm = new ColorMatrix();
        cm.setSaturation(0.2f);
        p.setColorFilter(new ColorMatrixColorFilter(cm));
        c.drawBitmap(src, 0, 0, p);

        p.setColorFilter(null);
        p.setColor(cAccent);
        p.setAlpha(dark ? 115 : 90);
        p.setXfermode(new PorterDuffXfermode(PorterDuff.Mode.MULTIPLY));
        c.drawRect(0, 0, w, h, p);

        p.setXfermode(null);
        p.setShader(new LinearGradient(0, h * 0.55f, 0, h,
                0x00000000, dark ? 0xD006120C : 0x30FFFFFF, Shader.TileMode.CLAMP));
        c.drawRect(0, 0, w, h, p);
        p.setShader(null);
        return out;
    }

    private int statusBarHeight() {
        int id = getResources().getIdentifier("status_bar_height", "dimen", "android");
        return id > 0 ? getResources().getDimensionPixelSize(id) : dp(26);
    }

    private void addInfoRow(LinearLayout parent, String k, String v) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.VERTICAL);
        r.setPadding(0, dp(9), 0, dp(9));
        r.addView(text(k, 12, cMuted, fBody));
        r.addView(text(v, 14, cText, fBodyMedium));
        parent.addView(r);
        View sep = new View(this);
        sep.setBackgroundColor(cLine);
        parent.addView(sep, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(0.5f))));
    }

    private Button secondary(String label, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(13);
        b.setAllCaps(false);
        b.setTypeface(fBodyMedium);
        b.setTextColor(cAccent);
        b.setBackground(round(cAccentSoft, 18));
        b.setStateListAnimator(null);
        b.setOnClickListener(l);
        return b;
    }

    private LinearLayout card(int color, int radius) {
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable g = round(color, radius);
        g.setStroke(Math.max(1, dp(0.6f)), cLine);
        v.setBackground(g);
        v.setElevation(dp(1));
        return v;
    }

    private GradientDrawable round(int color, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(radiusDp));
        return g;
    }

    private static int blend(int base, int accent, float t) {
        int r = (int) (Color.red(base) * (1 - t) + Color.red(accent) * t);
        int g = (int) (Color.green(base) * (1 - t) + Color.green(accent) * t);
        int b = (int) (Color.blue(base) * (1 - t) + Color.blue(accent) * t);
        return Color.rgb(r, g, b);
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

    private LinearLayout.LayoutParams weight() {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        p.setMargins(dp(4), 0, dp(4), 0);
        return p;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private int dp(float v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private static String safe(String s) {
        return TextUtils.isEmpty(s) ? "?" : s;
    }

    private void refreshShizuku() {
        try {
            if (!Shizuku.pingBinder()) {
                setStatus(L.s("sh_off"), L.s("sh_off_sub"), true);
                runBtn.setEnabled(false);
                if (pushBtn != null) pushBtn.setEnabled(false);
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                setStatus(L.s("sh_ok"), L.s("sh_ok_sub2"), false);
                runBtn.setEnabled(true);
                if (pushBtn != null) pushBtn.setEnabled(true);
            } else {
                setStatus(L.s("sh_need"), L.s("sh_asking"), false);
                Shizuku.requestPermission(REQ);
            }
        } catch (Throwable t) {
            setStatus(L.s("sh_unavail"), String.valueOf(t.getMessage()), true);
            runBtn.setEnabled(false);
            if (pushBtn != null) pushBtn.setEnabled(false);
        }
    }

    private void setStatus(String title, String sub, boolean error) {
        ui.post(() -> {
            statusTitle.setText(title);
            statusSub.setText(sub);
            int color = error ? cDanger : cOk;
            if (dot instanceof TextView) ((TextView) dot).setTextColor(color);
            if (statusCard != null) {
                GradientDrawable g = round(error ? cCard : blend(cCard, cAccent, dark ? 0.10f : 0.08f), 24);
                g.setStroke(Math.max(1, dp(0.8f)), error ? 0x33FF6B6B : (dark ? 0x554ADE80 : 0x33127A47));
                statusCard.setBackground(g);
            }
        });
    }

    private void startPulse() {
        ui.post(() -> {
            stopPulse();
            if (!(dot instanceof TextView)) return;
            pulse = ValueAnimator.ofFloat(1f, 0.35f, 1f);
            pulse.setDuration(1100);
            pulse.setRepeatCount(ValueAnimator.INFINITE);
            pulse.addUpdateListener(a -> ((TextView) dot).setAlpha((float) a.getAnimatedValue()));
            pulse.start();
        });
    }

    private void stopPulse() {
        if (pulse != null) { pulse.cancel(); pulse = null; }
        if (dot != null) dot.setAlpha(1f);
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
        setStatus(L.s("working"), L.s("working_sub"), false);
        startPulse();
        final String pkg = PKGS[Math.max(0, spinner.getSelectedItemPosition())];
        new Thread(() -> runExploit(pkg)).start();
    }

    private boolean pushEngine() {
        try {
            byte[] data = readAsset("timer");
            String b64 = Base64.encodeToString(data, Base64.NO_WRAP);
            append("== загрузка движка (" + data.length + " байт) ==\n");
            sh("/system/bin/rm -f " + DIR + "/timer.b64; /system/bin/mkdir -p " + DIR);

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
                    + "/system/bin/chmod 755 " + DIR + "/timer.new && /system/bin/mv -f " + DIR + "/timer.new "
                    + DIR + "/timer && /system/bin/rm -f " + DIR + "/timer.b64 && echo PUSHED");
            append(fin.trim() + "\n");
            return fin.contains("PUSHED");
        } catch (Throwable t) {
            append("push error: " + t + "\n");
            return false;
        }
    }

    private void setProgress(int p, String label) {
        progressPct = Math.max(progressPct, Math.min(100, p));
        long elapsed = Math.max(1, (System.currentTimeMillis() - startedAt) / 1000);
        long left = progressPct > 3
                ? Math.max(3, (long) (elapsed * (100.0 - progressPct) / progressPct))
                : 90;
        final int pp = progressPct;
        final long l = left;
        ui.post(() -> {
            if (bar != null) {
                bar.setVisibility(View.VISIBLE);
                bar.setProgress(pp);
            }
            statusSub.setText(pp + "% · ~" + l + " с" + (label == null ? "" : " · " + label));
        });
    }

    private void runExploit(String pkg) {
        try {
            startedAt = System.currentTimeMillis();
            progressPct = 0;
            ui.post(() -> {
                logView.setText("");
                runBtn.setVisibility(View.GONE);
                if (managerCard != null) managerCard.setVisibility(View.GONE);
            });
            append("1/4 · Загружаю движок…\n");
            setProgress(4, "старт");
            if (!pushEngine()) {
                append("✗ движок не загрузился\n");
                finish(false);
                return;
            }
            append("✓ движок на месте\n");
            setProgress(15, "движок загружен");

            String env = pkg.isEmpty() ? "" : "WYSSE_MANAGER_PKG='" + pkg + "' ";
            String run = "cd " + DIR + " && rm -f app.log && "
                    + "(" + env + "/system/bin/setsid ./timer fake > app.log 2>&1 </dev/null &) && "
                    + "echo STARTED";
            append("2/4 · Эксплойт (" + (pkg.isEmpty() ? "авто" : pkg) + ")…\n");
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
                    if (all.contains("hit=1")) setProgress(35, "страница захвачена");
                    if (all.contains("panic_on_warn")) setProgress(48, "настройка ядра");
                    if (all.contains("fake cred A=")) setProgress(62, "fake cred готов");
                    if (all.contains("forking worker") || all.contains("late-load"))
                        setProgress(82, "подключаю менеджер");
                    if (all.contains("KSU_LOADED")) { loaded = true; break; }
                    if (all.contains("parking without reap")) { parked = true; break; }
                }
            }
            if (loaded) {
                append("3/4 · KernelSU загружен, проверяю su…\n");
                setProgress(95, "проверка su");
                append(sh("su -c id") + "\n");
                append("4/4 · Готово\n");
                setProgress(100, "готово");
                setStatus(L.s("done"), L.s("done_sub"), false);
                // the manager pops up right after late-load; come back to us
                Thread.sleep(6500);
                sh("am start -n com.wyssetemp.app/com.wyssetemp.root.MainActivity");
                finish(true);
            } else {
                append(parked ? "\n! движок запарковался — нужен ребут\n"
                              : "\n! вердикта нет за 15 минут\n");
                setStatus(L.s("fail"), parked ? L.s("fail_sub") : L.s("see_log"), true);
                finish(false);
            }
        } catch (Throwable t) {
            append("Ошибка: " + t + "\n");
            setStatus(L.s("error"), String.valueOf(t.getMessage()), true);
            finish(false);
        }
    }

    private void finish(boolean ok) {
        busy = false;
        ui.post(() -> {
            stopPulse();
            runBtn.setVisibility(View.VISIBLE);
            runBtn.setEnabled(true);
            if (managerCard != null) managerCard.setVisibility(View.VISIBLE);
            if (bar != null) bar.setVisibility(View.GONE);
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
        ui.post(() -> {
            logView.append(s);
            View parent = (View) logView.getParent();
            if (parent != null) parent.post(() -> {
                if (parent instanceof ScrollView)
                    ((ScrollView) parent).fullScroll(View.FOCUS_DOWN);
            });
        });
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(permListener);
        super.onDestroy();
    }

    /** Rounded-corner ImageView without AndroidX. */
    static class RoundedImage extends ImageView {
        private final Path path = new Path();
        private final RectF rect = new RectF();
        private final float radius;

        RoundedImage(android.content.Context c, float radius) {
            super(c);
            this.radius = radius;
        }

        @Override
        protected void onDraw(Canvas canvas) {
            path.reset();
            rect.set(0, 0, getWidth(), getHeight());
            path.addRoundRect(rect, radius, radius, Path.Direction.CW);
            canvas.save();
            canvas.clipPath(path);
            super.onDraw(canvas);
            canvas.restore();
        }
    }
}
