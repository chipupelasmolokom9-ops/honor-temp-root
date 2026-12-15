package com.wyssetemp.root;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

import rikka.shizuku.Shizuku;

/**
 * Periodic sync between Shizuku, WysseTemp root state and the boot counter.
 * Scheduled with AlarmManager every 15 minutes and on BOOT_COMPLETED.
 */
public class AutoSync extends BroadcastReceiver {

    static final String PREFS = "autosync";
    static final String CHANNEL = "wyssetemp_sync";
    static final String DIR = "/data/local/tmp/wyssetemp";
    static final long INTERVAL_MS = 15 * 60 * 1000L;
    static final int REQ_CODE = 0x5757;

    @Override
    public void onReceive(Context ctx, Intent intent) {
        final PendingResult pr = goAsync();
        final Context app = ctx.getApplicationContext();
        try {
            if (app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("enabled", false))
                schedule(app);
        } catch (Throwable ignored) {
        }
        new Thread(() -> {
            try {
                sync(app);
            } catch (Throwable ignored) {
            } finally {
                pr.finish();
            }
        }).start();
    }

    private static void sync(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        StringBuilder log = new StringBuilder();
        log.append("[").append(new java.util.Date()).append("] ");

        boolean shizuku = false;
        try {
            shizuku = Shizuku.pingBinder()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable ignored) {
        }
        log.append("shizuku=").append(shizuku ? "ok" : "down");

        boolean root = false;
        if (shizuku) {
            String out = sh("su -c id 2>&1");
            root = out != null && out.contains("uid=0");
        }
        log.append(" root=").append(root ? "ok" : "no");

        int boot = -1;
        try {
            boot = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
        } catch (Throwable ignored) {
        }
        int lastBoot = sp.getInt("boot", -1);
        boolean rebooted = boot != -1 && lastBoot != -1 && boot != lastBoot;
        if (boot != -1) sp.edit().putInt("boot", boot).apply();
        log.append(" boot=").append(boot).append(rebooted ? " (reboot)" : "");

        if (root) {
            // keep the parked exploit safe: re-arm oom guard and drop page cache
            String m = sh("su -c 'for p in $(ps -A -o PID,NAME | awk \'$2==\"timer\"{print $1}\'); do echo -1000 > /proc/$p/oom_score_adj 2>/dev/null; done; sync; echo 1 > /proc/sys/vm/drop_caches 2>/dev/null; echo DROP_OK'");
            log.append(" cache=").append(m != null && m.contains("DROP_OK") ? "dropped" : "fail");
            // auto-log: keep the newest Honor kernel crash dumps (dumplog/last_kmsg)
            // in /sdcard/Download/WysseTemp/kernel_logs before the system cleans them
            String kl = sh("su -c 'L=/data/media/0/Download/WysseTemp/kernel_logs; mkdir -p $L; chmod 777 /data/media/0/Download/WysseTemp $L 2>/dev/null; for k in $(ls -1t /data/vendor/log/reliability/dumplog 2>/dev/null | grep -E \"^[0-9]\" | head -3); do cp /data/vendor/log/reliability/dumplog/$k/last_kmsg $L/kmsg_$k.txt 2>/dev/null; chmod 644 $L/kmsg_$k.txt 2>/dev/null; done; tail -20 /data/log/reliability/faultdetect/history.log > $L/fault_history.txt 2>/dev/null; chmod 644 $L/fault_history.txt 2>/dev/null; sync; echo KLOG_OK'");
            log.append(" klog=").append(kl != null && kl.contains("KLOG_OK") ? "ok" : "fail");
        }

        boolean autoRoot = sp.getBoolean("autoRoot", true);
        if (shizuku && !root && autoRoot) {
            log.append(" -> auto root...");
            boolean ok = runEngine(ctx);
            log.append(" ").append(ok ? "launched" : "failed");
            sp.edit().putLong("lastAutoRoot", System.currentTimeMillis()).apply();
        }

        sp.edit()
                .putBoolean("lastShizuku", shizuku)
                .putBoolean("lastRoot", root)
                .putLong("lastCheck", System.currentTimeMillis())
                .putBoolean("lastRebooted", rebooted)
                .apply();

        appendLog(ctx, log.toString());
        notify(ctx, shizuku, root, rebooted);
    }

    private static boolean runEngine(Context ctx) {
        try {
            byte[] data = readAsset(ctx, "timer");
            String b64 = Base64.encodeToString(data, Base64.NO_WRAP);
            sh("/system/bin/rm -f " + DIR + "/timer.b64; /system/bin/mkdir -p " + DIR);
            final int step = 48000;
            for (int off = 0; off < b64.length(); off += step) {
                String chunk = b64.substring(off, Math.min(b64.length(), off + step));
                sh("printf '%s' '" + chunk + "' >> " + DIR + "/timer.b64");
            }
            String fin = sh("/system/bin/base64 -d " + DIR + "/timer.b64 > " + DIR + "/timer.new && "
                    + "/system/bin/chmod 755 " + DIR + "/timer.new && /system/bin/mv -f " + DIR + "/timer.new "
                    + DIR + "/timer && /system/bin/rm -f " + DIR + "/timer.b64 && echo PUSHED");
            if (fin == null || !fin.contains("PUSHED")) return false;
            String out = sh("cd " + DIR + " && rm -f app.log && "
                    + "/system/bin/setsid ./timer fake > app.log 2>&1 </dev/null & echo STARTED");
            return out != null && out.contains("STARTED");
        } catch (Throwable t) {
            return false;
        }
    }

    private static String sh(String cmd) {
        try {
            String[] env = {"PATH=/sbin:/system/sbin:/system/bin:/system/xbin", "HOME=/"};
            Process p = Shizuku.newProcess(new String[]{"sh", "-c", cmd + " 2>&1"}, env, null);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            InputStream is = p.getInputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            p.waitFor();
            return bos.toString("UTF-8");
        } catch (Throwable t) {
            return "sh error: " + t;
        }
    }

    private static byte[] readAsset(Context ctx, String name) throws Exception {
        try (InputStream is = ctx.getAssets().open(name)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[1 << 16];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }

    private static void appendLog(Context ctx, String line) {
        try {
            // keep it simple: also write into the shared app log if root is available
            String cur = "";
            java.io.File f = new java.io.File(ctx.getFilesDir(), "sync.log");
            if (f.exists()) {
                try (java.io.InputStream in = new java.io.FileInputStream(f)) {
                    ByteArrayOutputStream b = new ByteArrayOutputStream();
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
                    cur = b.toString("UTF-8");
                }
            }
            if (cur.length() > 16000) cur = cur.substring(cur.length() - 8000);
            try (OutputStream os = new java.io.FileOutputStream(f, false)) {
                os.write((cur + line + "\n").getBytes("UTF-8"));
            }
        } catch (Throwable ignored) {
        }
    }

    private static void notify(Context ctx, boolean shizuku, boolean root, boolean rebooted) {
        try {
            NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            if (Build.VERSION.SDK_INT >= 26) {
                nm.createNotificationChannel(new NotificationChannel(CHANNEL, "WysseTemp sync",
                        NotificationManager.IMPORTANCE_LOW));
            }
            Intent i = new Intent(ctx, MainActivity.class);
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            PendingIntent pi = PendingIntent.getActivity(ctx, 0, i,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            String text = "Shizuku: " + (shizuku ? "ok" : "down")
                    + " · рут: " + (root ? "ok" : "нет")
                    + (rebooted ? " · был ребут" : "");
            Notification.Builder b = Build.VERSION.SDK_INT >= 26
                    ? new Notification.Builder(ctx, CHANNEL)
                    : new Notification.Builder(ctx);
            b.setSmallIcon(android.R.drawable.stat_notify_sync)
                    .setContentTitle("WysseTemp")
                    .setContentText(text)
                    .setContentIntent(pi)
                    .setAutoCancel(true);
            nm.notify(1, b.build());
        } catch (Throwable ignored) {
        }
    }

    static void schedule(Context ctx) {
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            PendingIntent pi = pending(ctx);
            am.setInexactRepeating(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    SystemClock.elapsedRealtime() + 60_000L, INTERVAL_MS, pi);
        } catch (Throwable ignored) {
        }
    }

    static void cancel(Context ctx) {
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            am.cancel(pending(ctx));
        } catch (Throwable ignored) {
        }
    }

    private static PendingIntent pending(Context ctx) {
        Intent i = new Intent(ctx, AutoSync.class);
        return PendingIntent.getBroadcast(ctx, REQ_CODE, i,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }
}
