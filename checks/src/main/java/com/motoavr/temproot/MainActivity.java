package com.motoavr.temproot;

import android.app.Activity;
import android.content.ClipData;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.text.InputType;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import rikka.shizuku.Shizuku;

/**
 * Avr Temp Root 2.0-checks: read-only prerequisite checker for the
 * LaudaRoot Wacom chain. No exploit binary or root flow is included in this
 * build. All device-side checks run as uid 2000 through Shizuku and the
 * resulting log can be shared as a .txt attachment.
 */
public class MainActivity extends Activity {

    private static final String TAG = "AvrTempRootChecks";
    private static final String VERSION = "2.0-checks";

    private static final String KERNEL =
            "6.12.58-android16-6-ga0924fec0959-ab16880834-4k";

    private static final String TMP = "/data/local/tmp";

    private static final String[] ENV = {
            "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            "HOME=/",
            "TMPDIR=/data/local/tmp",
            "ANDROID_DATA=/data",
            "ANDROID_ROOT=/system"
    };

    private static final int REQ_SHIZUKU = 4242;

    private static final String[] KNOWN_MANAGERS = {
            "me.weishu.kernelsu",
            "me.weishu.kernelsu.pr",
            "com.rifsxd.ksunext",
            "com.sukisu.ultra"
    };

    private static final int C_BG = 0xFF0E1116;
    private static final int C_CARD = 0xFF171C24;
    private static final int C_LOG_BG = 0xFF0A0D12;
    private static final int C_TEXT = 0xFFE6EDF3;
    private static final int C_MUTED = 0xFF8B949E;
    private static final int C_GREEN = 0xFF238636;
    private static final int C_BLUE = 0xFF1F6FEB;
    private static final int C_GREY = 0xFF30363D;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final StringBuilder logBuf = new StringBuilder();
    private final Object logLock = new Object();

    private TextView statusView;
    private TextView logView;
    private ScrollView scroll;
    private Button btnShizuku;
    private Button btnChecks;
    private Button btnManager;
    private Button btnLogs;

    private volatile boolean busy;
    private volatile String managerPkg;
    private volatile boolean managerChecked;
    private volatile boolean detectingManager;

    private final Runnable renderTask = this::renderLog;

    private final Shizuku.OnBinderReceivedListener binderListener = () -> {
        log("[*] Shizuku binder connected");
        managerChecked = false;
        refresh();
    };

    private final Shizuku.OnRequestPermissionResultListener permListener = (code, grantResult) -> {
        log("[*] Shizuku permission "
                + (grantResult == 0 ? "GRANTED" : "DENIED (code " + grantResult + ")"));
        if (grantResult == 0) managerChecked = false;
        refresh();
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setContentView(buildUi());

        try {
            Shizuku.addBinderReceivedListenerSticky(binderListener);
            Shizuku.addRequestPermissionResultListener(permListener);
        } catch (Throwable t) {
            log("[!] Shizuku listener setup: " + t);
        }
        log("Avr Temp Root " + VERSION + " — read-only prerequisite checks — kernel "
                + System.getProperty("os.version"));
        log("[*] This build runs no exploit. It only checks the prerequisites for the "
                + "LaudaRoot Wacom chain as uid 2000.");
        refresh();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!busy) managerChecked = false;
        refresh();
    }

    @Override
    protected void onDestroy() {
        try {
            Shizuku.removeBinderReceivedListener(binderListener);
            Shizuku.removeRequestPermissionResultListener(permListener);
        } catch (Throwable ignored) {
        }
        super.onDestroy();
    }

    /* ------------------------------------------------------------------ */
    /* UI                                                                 */
    /* ------------------------------------------------------------------ */

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics()));
    }

    private Button mkButton(String text, int bg) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setTextColor(Color.WHITE);
        b.setBackgroundColor(bg);
        b.setPadding(dp(6), dp(10), dp(6), dp(10));
        b.setMinHeight(dp(46));
        return b;
    }

    private View buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(14), dp(18), dp(14), dp(10));
        root.setBackgroundColor(C_BG);

        TextView title = new TextView(this);
        title.setText("Avr Root Checks");
        title.setTextColor(Color.WHITE);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 23);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        String release = Build.VERSION.RELEASE == null ? "?" : Build.VERSION.RELEASE;
        sub.setText(Build.MANUFACTURER + " " + Build.MODEL + "  ·  Android " + release
                + "  ·  kernel " + System.getProperty("os.version"));
        sub.setTextColor(C_MUTED);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        sub.setPadding(0, dp(2), 0, dp(10));
        root.addView(sub);

        statusView = new TextView(this);
        statusView.setTextColor(C_TEXT);
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        statusView.setPadding(dp(10), dp(9), dp(10), dp(9));
        statusView.setBackgroundColor(C_CARD);
        statusView.setText("checking Shizuku…");
        root.addView(statusView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.setPadding(0, dp(10), 0, 0);
        btnShizuku = mkButton("1. Start Shizuku", C_BLUE);
        btnChecks = mkButton("2. Run checks", C_GREEN);
        btnShizuku.setOnClickListener(v -> onShizukuClick());
        btnChecks.setOnClickListener(v -> onChecksClick());
        row1.addView(btnShizuku, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams r1 = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        r1.leftMargin = dp(8);
        row1.addView(btnChecks, r1);
        root.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        row2.setPadding(0, dp(8), 0, 0);
        btnManager = mkButton("Open manager", C_GREY);
        btnLogs = mkButton("Share logs", C_GREY);
        btnManager.setOnClickListener(v -> openManager());
        btnLogs.setOnClickListener(v -> shareLogs());
        row2.addView(btnManager, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams rl = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        rl.leftMargin = dp(6);
        row2.addView(btnLogs, rl);
        root.addView(row2);

        scroll = new ScrollView(this);
        scroll.setBackgroundColor(C_LOG_BG);
        scroll.setPadding(dp(8), dp(8), dp(8), dp(8));
        logView = new TextView(this);
        logView.setTextColor(0xFFC9D1D9);
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextIsSelectable(true);
        scroll.addView(logView, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        logLp.topMargin = dp(10);
        root.addView(scroll, logLp);

        TextView footer = new TextView(this);
        footer.setText("Read-only prerequisite checks for the LaudaRoot Wacom chain. "
                + "No exploit is run by this build. If a check fails, share the log first; "
                + "reboot before any later exploit attempt.");
        footer.setTextColor(C_MUTED);
        footer.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        footer.setPadding(0, dp(8), 0, 0);
        root.addView(footer);

        return root;
    }

    private void renderLog() {
        String text;
        synchronized (logLock) {
            text = logBuf.toString();
        }
        if (logView != null) {
            logView.setText(text);
            if (scroll != null) scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    private void log(String line) {
        if (line == null) return;
        String entry = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date())
                + " " + line;
        synchronized (logLock) {
            logBuf.append(entry).append('\n');
            if (logBuf.length() > 120_000) logBuf.delete(0, logBuf.length() - 100_000);
        }
        appendLogFile(entry);
        ui.removeCallbacks(renderTask);
        ui.post(renderTask);
    }

    private void appendLogFile(String entry) {
        try {
            File dir = getExternalFilesDir(null);
            if (dir == null) dir = getFilesDir();
            File f = new File(dir, "avr-temp-root-log.txt");
            synchronized (logLock) {
                try (FileOutputStream out = new FileOutputStream(f, true)) {
                    out.write((entry + "\n").getBytes(StandardCharsets.UTF_8));
                }
            }
        } catch (Throwable ignored) {
        }
    }

    /* ------------------------------------------------------------------ */
    /* Shizuku                                                            */
    /* ------------------------------------------------------------------ */

    private boolean ping() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    private int selfPermission() {
        try {
            return Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            return -1;
        }
    }

    private int shizukuVersion() {
        try {
            return Shizuku.getVersion();
        } catch (Throwable t) {
            return 0;
        }
    }

    private void refresh() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            ui.post(this::refresh);
            return;
        }
        boolean binder = ping();
        int perm = binder ? selfPermission() : -1;
        int ver = binder ? shizukuVersion() : 0;
        boolean granted = binder && perm == 0;
        String mgr = managerPkg;

        StringBuilder sb = new StringBuilder();
        sb.append("Shizuku: ");
        if (!binder) {
            sb.append("not running — open Shizuku and start it (Wireless debugging)");
        } else if (!granted) {
            sb.append("api v").append(ver).append(" — permission not granted");
        } else {
            sb.append("api v").append(ver).append(" — connected (shell uid 2000)");
        }
        sb.append('\n').append("KernelSU manager: ")
                .append(detectingManager ? "detecting…"
                        : (mgr == null ? "not found" : mgr));
        sb.append('\n').append("Mode: read-only prerequisite checks (no exploit)");
        sb.append('\n').append("State: ");
        if (busy) sb.append("running checks — keep this app open");
        else sb.append("idle");
        statusView.setText(sb);
        statusView.setTextColor(busy ? C_TEXT : (mgr != null ? 0xFF7EE787 : C_TEXT));

        btnShizuku.setEnabled(!busy && !granted);
        btnShizuku.setText(granted ? "1. Shizuku connected ✓"
                : (binder ? "1. Grant Shizuku" : "1. Start Shizuku"));
        btnShizuku.setBackgroundColor(granted ? C_GREY : C_BLUE);

        btnChecks.setEnabled(granted && !busy);
        btnManager.setEnabled(mgr != null && !busy);
        btnLogs.setEnabled(true);

        if (granted && !managerChecked && !detectingManager) {
            detectingManager = true;
            new Thread(() -> {
                detectManagerOnce();
                detectingManager = false;
                refresh();
            }, "mgr-detect").start();
        }
    }

    private void onShizukuClick() {
        if (!ping()) {
            Intent i = null;
            try {
                i = getPackageManager().getLaunchIntentForPackage("moe.shizuku.privileged.api");
                if (i == null) i = getPackageManager().getLaunchIntentForPackage("me.yuki.fina");
            } catch (Throwable ignored) {
            }
            if (i != null) {
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    startActivity(i);
                    log("[*] opened Shizuku app — start it via Wireless debugging, then come back");
                } catch (Throwable t) {
                    log("[!] cannot open Shizuku app: " + t);
                }
            } else {
                log("[!] Shizuku app not found — install Shizuku / Shizuku Next / Fina first");
            }
            return;
        }
        if (selfPermission() == 0) {
            log("[*] Shizuku already granted");
            refresh();
            return;
        }
        try {
            Shizuku.requestPermission(REQ_SHIZUKU);
            log("[*] Shizuku permission dialog requested — tap Allow");
        } catch (Throwable t) {
            log("[!] requestPermission failed: " + t);
        }
    }

    /* ------------------------------------------------------------------ */
    /* Shell helpers (all run as uid 2000 through Shizuku)                */
    /* ------------------------------------------------------------------ */

    private Process spawn(String[] cmd, String[] env, String dir) throws Exception {
        Method m = Shizuku.class.getDeclaredMethod("newProcess",
                String[].class, String[].class, String.class);
        m.setAccessible(true);
        try {
            return (Process) m.invoke(null, cmd, env, dir);
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable c = e.getCause() == null ? e : e.getCause();
            if (c instanceof Exception) throw (Exception) c;
            throw new IOException(String.valueOf(c));
        }
    }

    private String readAll(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0)
            sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
        return sb.toString();
    }

    private String shell(String cmd) {
        try {
            Process p = spawn(new String[]{"/system/bin/sh", "-c", "(" + cmd + ") 2>&1"},
                    ENV, TMP);
            String out = readAll(p.getInputStream());
            try {
                p.waitFor();
            } catch (InterruptedException ignored) {
            }
            return out;
        } catch (Throwable t) {
            return "shell error: " + t;
        }
    }

    private synchronized String detectManagerOnce() {
        if (managerChecked) return managerPkg;
        detectingManager = true;
        try {
            managerPkg = detectManager();
            managerChecked = true;
            return managerPkg;
        } finally {
            detectingManager = false;
        }
    }

    private String detectManager() {
        try {
            String out = shell("pm list packages 2>/dev/null");
            List<String> pkgs = new ArrayList<>();
            for (String l : out.split("\n")) {
                l = l.trim();
                if (l.startsWith("package:")) pkgs.add(l.substring(8).trim());
            }
            for (String k : KNOWN_MANAGERS) if (pkgs.contains(k)) return k;
            String[] keys = {"kernelsu", "ksunext", "sukisu", "kowsu"};
            for (String p : pkgs) {
                String lp = p.toLowerCase(Locale.ROOT);
                for (String k : keys) if (lp.contains(k)) return p;
            }
        } catch (Throwable t) {
            log("[!] manager detect failed: " + t);
        }
        return null;
    }

    private long memAvailableKb() {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                new FileInputStream("/proc/meminfo"), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith("MemAvailable:")) {
                    String[] f = line.trim().split("\\s+");
                    if (f.length >= 2) return Long.parseLong(f[1]);
                }
            }
        } catch (Throwable ignored) {
        }
        return -1;
    }

    private void watchdog(String name, long ms, java.util.function.BooleanSupplier stillWaiting) {
        Thread t = new Thread(() -> {
            try {
                Thread.sleep(ms);
            } catch (InterruptedException e) {
                return;
            }
            if (stillWaiting.getAsBoolean()) {
                log("[!] " + name + " still running after " + (ms / 1000)
                        + "s — share the log if it never finishes");
                refresh();
            }
        }, "watchdog-" + name);
        t.setDaemon(true);
        t.start();
    }

    /* ------------------------------------------------------------------ */
    /* Check flow                                                         */
    /* ------------------------------------------------------------------ */

    private void onChecksClick() {
        if (busy) return;
        if (!ping()) {
            log("[!] Shizuku is not running — start it first (button 1)");
            refresh();
            return;
        }
        if (selfPermission() != 0) {
            log("[!] Grant Shizuku access first (button 1)");
            refresh();
            return;
        }
        busy = true;
        refresh();
        new Thread(this::runChecks, "prereq-checks").start();
    }

    private void runChecks() {
        try {
            log("========== Avr prereq checks " + VERSION + " ==========");
            log("device=" + Build.MANUFACTURER + " " + Build.MODEL
                    + " device=" + Build.DEVICE + " board=" + Build.BOARD
                    + " hardware=" + Build.HARDWARE);
            log("android=" + Build.VERSION.RELEASE + " sdk=" + Build.VERSION.SDK_INT
                    + " patch=" + Build.VERSION.SECURITY_PATCH);
            log("build_display=" + Build.DISPLAY);
            log("fingerprint=" + Build.FINGERPRINT);

            String kernel = System.getProperty("os.version");
            log("kernel=" + kernel);
            if (KERNEL.equals(kernel)) {
                log("PASS app_kernel_exact");
            } else {
                log("FAIL app_kernel_exact expected=" + KERNEL);
            }

            long page = Os.sysconf(OsConstants._SC_PAGESIZE);
            if (page == 4096) log("PASS app_page_size_4096");
            else log("FAIL app_page_size=" + page);

            long up = SystemClock.elapsedRealtime() / 1000L;
            log("uptime=" + up + "s");
            if (up >= 30) log("PASS app_uptime_ge_30s");
            else log("WARN app_uptime_lt_30s — wait at least 30s after boot/unlock");

            long avail = memAvailableKb();
            if (avail > 0) {
                log("memAvailable=" + (avail / 1024) + "MB");
                if (avail >= 1024L * 1024L) log("PASS app_mem_available_ge_1GB");
                else log("WARN app_mem_available_lt_1GB — close apps or reboot");
            } else {
                log("WARN app_mem_available_unreadable");
            }

            String mgr = detectManagerOnce();
            if (mgr != null) {
                log("PASS manager_package_detected " + mgr);
                logManagerChecks(mgr);
            } else {
                log("FAIL manager_package_detected none — stage 6 needs a KernelSU manager");
            }

            log("--- uid 2000 shell checks (Shizuku) ---");
            watchdog("prereq-checks", 60_000L, () -> busy);
            int rc = runShellScript(buildCheckScript());
            log("[checks] shell exit rc=" + rc);
            log("========== Avr prereq checks done — share this log ==========");
        } catch (Throwable t) {
            log("[-] check error: " + t);
        } finally {
            busy = false;
            refresh();
        }
    }

    private void logManagerChecks(String pkg) {
        if (pkg == null || !pkg.matches("[A-Za-z0-9._-]{1,100}")) {
            log("[!] manager package has unexpected characters: " + pkg);
            return;
        }
        String path = shell("pm path '" + pkg + "' 2>&1");
        log("[manager] pm path: " + path.trim().replace("\n", " | "));

        String dump = shell("dumpsys package '" + pkg + "' 2>/dev/null "
                + "| grep -E 'versionName=|codePath=|resourcePath=|primaryCpuAbi=|"
                + "legacyNativeLibraryDir=' | head -n 10");
        if (!dump.trim().isEmpty()) {
            log("[manager] " + dump.trim().replace("\n", " | "));
        }

        String lib = shell("apk=$(pm path '" + pkg + "' 2>/dev/null | head -n1 "
                + "| sed 's/^package://'); "
                + "if [ -n \"$apk\" ]; then d=$(dirname \"$apk\"); "
                + "echo \"manager_apk=$apk\"; "
                + "ls -l \"$d/lib/arm64/libksud.so\" \"$d/lib/arm64-v8a/libksud.so\" "
                + "2>&1; else echo 'pm path returned empty'; fi");
        if (lib.contains("libksud.so")) {
            log("[manager] libksud visible to uid 2000: "
                    + lib.trim().replace("\n", " | "));
        } else {
            log("[manager] libksud not visible to uid 2000 (root stage will rescan): "
                    + lib.trim().replace("\n", " | "));
        }
    }

    private int runShellScript(String script) throws Exception {
        Process p = spawn(new String[]{"/system/bin/sh", "-c", "(" + script + "\n) 2>&1"},
                ENV, TMP);
        BufferedReader br = new BufferedReader(new InputStreamReader(
                p.getInputStream(), StandardCharsets.UTF_8));
        String line;
        while ((line = br.readLine()) != null) log(line);
        int rc;
        try {
            rc = p.waitFor();
        } catch (InterruptedException e) {
            rc = -1;
        }
        return rc;
    }

    private String buildCheckScript() {
        return String.join("\n",
                "P=0; F=0",
                "ok() { P=$((P+1)); echo \"PASS $*\"; }",
                "bad() { F=$((F+1)); echo \"FAIL $*\"; }",
                "info() { echo \"INFO $*\"; }",
                "",
                "echo \"--- shell identity ---\"",
                "id",
                "if [ \"$(id -u)\" = \"2000\" ]; then ok shell_uid_2000; else bad shell_uid_not_2000; fi",
                "echo \"shell_selinux=$(cat /proc/self/attr/current 2>&1)\"",
                "",
                "echo \"--- kernel / device ---\"",
                "uname -a",
                "KREL=$(uname -r 2>/dev/null)",
                "echo \"kernel_release=$KREL\"",
                "if [ \"$KREL\" = \"" + KERNEL + "\" ]; then ok shell_kernel_exact; else bad shell_kernel_mismatch; fi",
                "if [ \"$(uname -m)\" = \"aarch64\" ]; then ok arch_aarch64; else bad arch_not_aarch64; fi",
                "echo \"uptime=$(cat /proc/uptime 2>&1)\"",
                "echo \"boot_id=$(cat /proc/sys/kernel/random/boot_id 2>&1)\"",
                "echo \"security_patch=$(getprop ro.build.version.security_patch 2>&1)\"",
                "echo \"device=$(getprop ro.product.device 2>&1) board=$(getprop ro.board.platform 2>&1)\"",
                "",
                "echo \"--- selinux ---\"",
                "getenforce 2>&1",
                "echo \"enforce=$(cat /sys/fs/selinux/enforce 2>&1)\"",
                "if [ -r /sys/fs/selinux/enforce ]; then ok selinux_enforce_readable; else bad selinux_enforce_unreadable; fi",
                "",
                "echo \"--- /dev/uhid ---\"",
                "ls -lZ /dev/uhid 2>&1",
                "grep -w uhid /proc/misc 2>&1 || true",
                "if ( exec 3<>/dev/uhid ) 2>&1; then ok uhid_open_rdwr; else bad uhid_open_rdwr; fi",
                "",
                "echo \"--- tracefs ---\"",
                "ls -ld /sys/kernel/tracing 2>&1",
                "grep ' /sys/kernel/tracing ' /proc/mounts 2>&1 || true",
                "if [ -d /sys/kernel/tracing ]; then ok tracefs_dir_exists; else bad tracefs_dir_missing; fi",
                "if [ -w /sys/kernel/tracing/tracing_on ]; then ok tracefs_tracing_on_writable; else bad tracefs_tracing_on_not_writable; fi",
                "if ( : > /sys/kernel/tracing/tracing_on ) 2>&1; then ok tracefs_tracing_on_open_w; else bad tracefs_tracing_on_open_w; fi",
                "echo \"tracing_on=$(cat /sys/kernel/tracing/tracing_on 2>&1)\"",
                "if [ -w /sys/kernel/tracing/trace_marker ]; then ok tracefs_trace_marker_writable; else bad tracefs_trace_marker_not_writable; fi",
                "if ( : > /sys/kernel/tracing/trace_marker ) 2>&1; then ok tracefs_trace_marker_open_w; else bad tracefs_trace_marker_open_w; fi",
                "echo \"per_cpu=$(ls /sys/kernel/tracing/per_cpu 2>&1 | tr '\\n' ' ')\"",
                "if [ -r /sys/kernel/tracing/per_cpu/cpu6/trace_pipe_raw ]; then ok trace_pipe_raw_cpu6_readable; else bad trace_pipe_raw_cpu6_unreadable; fi",
                "ls -l /sys/kernel/tracing/per_cpu/cpu6/trace_pipe_raw 2>&1",
                "",
                "echo \"--- filemap tracepoint ---\"",
                "EV=/sys/kernel/tracing/events/filemap/mm_filemap_add_to_page_cache",
                "ls -la \"$EV\" 2>&1",
                "if [ -r \"$EV/format\" ]; then ok filemap_format_readable; else bad filemap_format_unreadable; fi",
                "if [ -r \"$EV/id\" ]; then ID=$(cat \"$EV/id\" 2>/dev/null); info \"filemap_event_id=$ID\"; if [ \"$ID\" = \"285\" ]; then ok filemap_event_id_is_285; else bad filemap_event_id_expected_285; fi; else bad filemap_id_unreadable; fi",
                "if [ -r \"$EV/enable\" ]; then ok filemap_enable_exists_readable; else bad filemap_enable_missing; fi",
                "if [ -w \"$EV/enable\" ]; then ok filemap_enable_writable; else bad filemap_enable_not_writable; fi",
                "if ( : > \"$EV/enable\" ) 2>&1; then ok filemap_enable_open_w; else bad filemap_enable_open_w; fi",
                "echo \"filemap_enable=$(cat \"$EV/enable\" 2>&1)\"",
                "echo \"--- filemap format ---\"",
                "cat \"$EV/format\" 2>&1",
                "",
                "echo \"--- /proc/modules ---\"",
                "if [ -r /proc/modules ]; then ok proc_modules_readable; else bad proc_modules_unreadable; fi",
                "if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then info kernelsu_already_loaded=1; else info kernelsu_already_loaded=0; fi",
                "",
                "echo \"--- /data/local/tmp ---\"",
                "if [ -w /data/local/tmp ]; then ok tmp_dir_writable; else bad tmp_dir_not_writable; fi",
                "PROBE=/data/local/tmp/.avr_check_$$",
                "if ( : > \"$PROBE\" ) 2>/dev/null && rm -f \"$PROBE\"; then ok tmp_create_delete; else bad tmp_create_delete; fi",
                "for f in /data/local/tmp/.zkal /data/local/tmp/.zkpages /data/local/tmp/exp /data/local/tmp/ksu_stage.sh /data/local/tmp/timer /data/local/tmp/timer-avr.conf; do if [ -e \"$f\" ]; then ls -lZ \"$f\" 2>&1; fi; done",
                "",
                "echo \"--- running timer/exp/zk processes ---\"",
                "ps -A 2>/dev/null | grep -E 'timer|/exp|zkex' | grep -v grep || true",
                "",
                "echo \"SUMMARY pass=$P fail=$F\"");
    }

    private void openManager() {
        final String pkg = managerPkg;
        if (pkg == null) {
            log("[*] no KernelSU manager package to open");
            return;
        }
        runOnUiThread(() -> {
            try {
                Intent i = getPackageManager().getLaunchIntentForPackage(pkg);
                if (i != null) {
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(i);
                    log("[*] opened manager " + pkg);
                    return;
                }
            } catch (Throwable ignored) {
            }
            new Thread(() -> {
                shell("monkey -p " + pkg + " -c android.intent.category.LAUNCHER 1");
                log("[*] manager launch requested: " + pkg);
            }, "open-manager").start();
        });
    }

    private void shareLogs() {
        String text;
        synchronized (logLock) {
            text = logBuf.toString();
        }
        if (text.length() > 200_000) text = text.substring(text.length() - 200_000);
        try {
            /* Keep the attachment in our private cache dir and expose only
             * this one file through LogProvider; never file:// URIs. */
            File dir = new File(getCacheDir(), "logs");
            if (!dir.exists() && !dir.mkdirs()) throw new IOException("cannot create " + dir);
            File file = new File(dir, "avr-temp-root-log.txt");
            File tmp = new File(dir, "avr-temp-root-log.txt.tmp");
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(text.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
            if (!tmp.renameTo(file)) {
                if (!file.delete() || !tmp.renameTo(file)) {
                    throw new IOException("cannot publish log file");
                }
            }

            Uri uri = LogProvider.logUri();
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("text/plain");
            send.putExtra(Intent.EXTRA_SUBJECT, "Avr Root Checks log");
            send.putExtra(Intent.EXTRA_STREAM, uri);
            send.setClipData(ClipData.newUri(getContentResolver(),
                    "Avr Root Checks log", uri));
            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);

            Intent chooser = Intent.createChooser(send,
                    "Share Avr Root Checks log (.txt)");
            chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(chooser);
            log("[*] sharing log file avr-temp-root-log.txt (" + file.length() + " bytes)");
        } catch (Throwable t) {
            log("[!] share log file failed: " + t);
        }
    }
}
