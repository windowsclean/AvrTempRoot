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
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

/**
 * Avr Temp Root 3.0-wacom: Shizuku front end for the exact-device LaudaRoot
 * Wacom UHID UAF chain (onlymykazari/LaudaRoot-exploit) on the Motorola Edge
 * 70 Max kernel 6.12.58-android16-6-ga0924fec0959-ab16880834-4k.
 *
 * The app itself runs as an untrusted app. It stages the pinned static exp
 * binary and a dedicated KernelSU late-load script into /data/local/tmp,
 * runs uid-2000 preflight gates through Shizuku, records a persistent
 * one-attempt-per-boot guard, launches `exp 6 6 48 2` once, tails
 * /data/local/tmp/.zkal (where exp duplicates stdout/stderr), and never
 * destroys a parked exploit process.
 */
public class MainActivity extends Activity {

    private static final String TAG = "AvrWacomRoot";
    private static final String VERSION = "3.0-wacom";

    private static final String KERNEL =
            "6.12.58-android16-6-ga0924fec0959-ab16880834-4k";

    private static final String TMP = "/data/local/tmp";
    private static final String EXP = TMP + "/exp";
    private static final String STAGE = TMP + "/ksu_stage.sh";
    private static final String ZKAL = TMP + "/.zkal";
    private static final String ZKPAGES = TMP + "/.zkpages";
    private static final String GUARD = TMP + "/.avr_wacom_attempt";

    private static final String EXPECTED_EXP_SHA =
            "50e37f3d021ac79f85fdc896f5682b7e3528403f7059793b78de67721ea40104";
    private static final String EXPECTED_STAGE_SHA =
            "cd46c73353710da45a0a3887cc899d3398669b649603e1456da57d65020f9b34";

    private static final String MANAGER = "me.weishu.kernelsu";

    private static final String[] ENV = {
            "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            "HOME=/",
            "TMPDIR=/data/local/tmp",
            "ANDROID_DATA=/data",
            "ANDROID_ROOT=/system"
    };

    private static final int REQ_SHIZUKU = 4242;
    private static final long MAX_MONITOR_MS = 20L * 60L * 1000L;
    private static final long HEARTBEAT_MS = 15_000L;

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
    private static final int C_GOOD_TEXT = 0xFF7EE787;
    private static final int C_BAD_TEXT = 0xFFFF7B72;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final StringBuilder logBuf = new StringBuilder();
    private final Object logLock = new Object();

    private TextView statusView;
    private TextView logView;
    private ScrollView scroll;
    private Button btnShizuku;
    private Button btnRoot;
    private Button btnCheck;
    private Button btnManager;
    private Button btnLogs;

    /* Exploit / guard state. */
    private volatile boolean busy;
    private volatile boolean attempted;
    private volatile boolean ksuLoaded;
    private volatile boolean parked;
    private volatile Process expProc;

    /* Shizuku / manager / boot-guard state. */
    private volatile String managerPkg;
    private volatile boolean managerChecked;
    private volatile boolean detectingManager;
    private volatile boolean guardChecked;
    private volatile boolean guardReady;
    private volatile boolean guardBlocked;
    private volatile String guardNote = "not checked";

    /* Per-attempt .zkal markers. */
    private volatile boolean sawKbase;
    private volatile boolean sawArbRead;
    private volatile boolean sawArbWrite;
    private volatile boolean sawUid0;
    private volatile boolean sawPermissive;
    private volatile boolean sawScriptLoaded;
    private volatile boolean sawScriptMissing;
    private volatile boolean sawScriptStale;
    private volatile boolean sawKsuLoaded;
    private volatile boolean sawKsuNotLoaded;
    private volatile boolean sawStage6Done;
    private volatile boolean sawFatal;

    private final Runnable renderTask = this::renderLog;

    private final Shizuku.OnBinderReceivedListener binderListener = () -> {
        log("[*] Shizuku binder connected");
        managerChecked = false;
        guardChecked = false;
        refresh();
    };

    private final Shizuku.OnRequestPermissionResultListener permListener = (code, grantResult) -> {
        log("[*] Shizuku permission "
                + (grantResult == 0 ? "GRANTED" : "DENIED (code " + grantResult + ")"));
        if (grantResult == 0) {
            managerChecked = false;
            guardChecked = false;
        }
        refresh();
    };

    private static final class GuardState {
        final String bootId;
        final boolean ready;
        final boolean blocked;
        final String note;

        GuardState(String bootId, boolean ready, boolean blocked, String note) {
            this.bootId = bootId;
            this.ready = ready;
            this.blocked = blocked;
            this.note = note;
        }
    }

    private static final class ShellRun {
        final int rc;
        final int failLines;

        ShellRun(int rc, int failLines) {
            this.rc = rc;
            this.failLines = failLines;
        }
    }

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
        log("Avr Temp Root " + VERSION + " — LaudaRoot Wacom UHID chain — kernel "
                + System.getProperty("os.version"));
        log("[*] One attempt per boot. Keep this app open while the exploit runs (~40-120 s). "
                + "If it fails or parks: do NOT kill the exploit process; reboot avr before retrying.");
        refresh();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!busy && !ksuLoaded && !parked) {
            managerChecked = false;
            guardChecked = false;
            guardReady = false;
        }
        refresh();
    }

    @Override
    protected void onDestroy() {
        try {
            Shizuku.removeBinderReceivedListener(binderListener);
            Shizuku.removeRequestPermissionResultListener(permListener);
        } catch (Throwable ignored) {
        }
        /* Deliberately never call destroy() on expProc: a running or parked
         * exploit must stay alive; rebooting the phone is the cleanup path. */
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
        title.setText("Avr Temp Root — Wacom");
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
        btnRoot = mkButton("2. Root (one attempt)", C_GREEN);
        btnShizuku.setOnClickListener(v -> onShizukuClick());
        btnRoot.setOnClickListener(v -> onRootClick());
        row1.addView(btnShizuku, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams r1 = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        r1.leftMargin = dp(8);
        row1.addView(btnRoot, r1);
        root.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        row2.setPadding(0, dp(8), 0, 0);
        btnCheck = mkButton("Check root", C_GREY);
        btnManager = mkButton("Open manager", C_GREY);
        btnLogs = mkButton("Share logs", C_GREY);
        btnCheck.setOnClickListener(v -> onCheckClick());
        btnManager.setOnClickListener(v -> openManager());
        btnLogs.setOnClickListener(v -> shareLogs());
        row2.addView(btnCheck, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams rl2 = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        rl2.leftMargin = dp(6);
        row2.addView(btnManager, rl2);
        LinearLayout.LayoutParams rl3 = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        rl3.leftMargin = dp(6);
        row2.addView(btnLogs, rl3);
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
        footer.setText("LaudaRoot Wacom UHID chain. One controlled attempt per boot; "
                + "root is temporary until reboot. Never kill a running/parked exploit. "
                + "If the attempt fails or parks, reboot the phone before any retry.");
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
            if (logBuf.length() > 160_000) logBuf.delete(0, logBuf.length() - 130_000);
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
        boolean exactMgr = MANAGER.equals(mgr);

        StringBuilder sb = new StringBuilder();
        sb.append("Shizuku: ");
        if (!binder) {
            sb.append("not running — open Shizuku and start it (Wireless debugging)");
        } else if (!granted) {
            sb.append("api v").append(ver).append(" — permission not granted");
        } else {
            sb.append("api v").append(ver).append(" — connected (shell uid 2000)");
        }
        sb.append('\n').append("KernelSU manager: ");
        if (detectingManager) sb.append("detecting…");
        else if (mgr == null) sb.append("not found (need ").append(MANAGER).append(")");
        else if (exactMgr) sb.append(mgr).append(" ✓");
        else sb.append(mgr).append(" — unsupported (need ").append(MANAGER).append(")");
        sb.append('\n').append("Boot guard: ")
                .append(guardChecked ? guardNote : "checking after Shizuku connects…");
        sb.append('\n').append("Mode: LaudaRoot Wacom UHID UAF chain (exp 6 6 48 2)");
        sb.append('\n').append("State: ");
        if (ksuLoaded) sb.append("ROOTED — temporary KernelSU active until reboot");
        else if (parked) sb.append("STOPPED / DIRTY — reboot avr before any retry");
        else if (busy) sb.append("running — keep this app open, do NOT kill the exploit");
        else if (guardBlocked) sb.append("blocked by boot guard — reboot avr");
        else if (!guardReady) sb.append("waiting for boot guard check");
        else if (!exactMgr) sb.append("waiting for KernelSU manager ").append(MANAGER);
        else sb.append("idle — one attempt available this boot");
        statusView.setText(sb.toString());
        statusView.setTextColor(ksuLoaded ? C_GOOD_TEXT : ((parked || guardBlocked) ? C_BAD_TEXT : C_TEXT));

        btnShizuku.setEnabled(!busy && !granted);
        btnShizuku.setText(granted ? "1. Shizuku connected ✓"
                : (binder ? "1. Grant Shizuku" : "1. Start Shizuku"));
        btnShizuku.setBackgroundColor(granted ? C_GREY : C_BLUE);

        btnRoot.setEnabled(granted && !busy && exactMgr && guardReady && !guardBlocked
                && !attempted && !ksuLoaded && !parked);
        btnCheck.setEnabled(!busy && granted);
        btnManager.setEnabled(exactMgr && !busy);
        btnLogs.setEnabled(true);

        if (granted && !managerChecked && !detectingManager) {
            managerChecked = true;
            detectingManager = true;
            new Thread(() -> {
                String found = detectManager();
                managerPkg = found;
                GuardState gs = readBootGuard();
                guardChecked = true;
                guardReady = gs.ready;
                guardBlocked = gs.blocked;
                guardNote = gs.note;
                if (gs.blocked) parked = true;
                detectingManager = false;
                refresh();
            }, "mgr-guard-detect").start();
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

    private ShellRun runShellScriptLogged(String script) throws Exception {
        Process p = spawn(new String[]{"/system/bin/sh", "-c", "(" + script + "\n) 2>&1"},
                ENV, TMP);
        BufferedReader br = new BufferedReader(new InputStreamReader(
                p.getInputStream(), StandardCharsets.UTF_8));
        int failLines = 0;
        String line;
        while ((line = br.readLine()) != null) {
            log(line);
            if (line.startsWith("FAIL ")) failLines++;
        }
        int rc;
        try {
            rc = p.waitFor();
        } catch (InterruptedException e) {
            rc = -1;
        }
        return new ShellRun(rc, failLines);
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

    private static boolean isBootId(String s) {
        return s != null && s.matches(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    private GuardState readBootGuard() {
        String boot = shell("cat /proc/sys/kernel/random/boot_id 2>/dev/null")
                .trim().toLowerCase(Locale.ROOT);
        if (!isBootId(boot)) {
            return new GuardState(null, false, true,
                    "boot_id unreadable — cannot prove one attempt per boot");
        }
        String raw = shell("if [ ! -e '" + GUARD + "' ]; then echo __NO_GUARD__; "
                + "elif [ -r '" + GUARD + "' ]; then cat '" + GUARD + "'; "
                + "else echo __UNREADABLE__; fi").trim();
        if (raw.equals("__NO_GUARD__")) {
            return new GuardState(boot, true, false, "clear for boot " + boot.substring(0, 8));
        }
        if (raw.contains("__UNREADABLE__")) {
            return new GuardState(boot, false, true,
                    "marker unreadable — full manual reboot required");
        }
        String first = raw.split("\\r?\\n", -1)[0].trim().toLowerCase(Locale.ROOT);
        if (!isBootId(first)) {
            return new GuardState(boot, false, true,
                    "marker malformed — full manual reboot required");
        }
        if (first.equals(boot)) {
            return new GuardState(boot, true, true,
                    "attempt already recorded for this boot — full manual reboot required");
        }
        return new GuardState(boot, true, false,
                "stale marker from prior boot — this boot is clear");
    }

    private String suCheck() {
        /* KernelSU sucompat redirects exec of the traditional su paths even
         * when the file itself is hidden; try all of them, stopping at the
         * first uid=0 result. Each attempt is bounded so a prompt cannot
         * hang the monitor. */
        String cmd = "for s in su /system/bin/su /data/adb/ksu/bin/su; do "
                + "o=$(timeout 4 \"$s\" -c 'id; cat /proc/self/attr/current 2>/dev/null; getenforce' 2>&1); "
                + "case \"$o\" in *\"uid=0(root)\"*) echo \"$s: $o\"; exit 0;; esac; "
                + "[ -n \"$o\" ] && echo \"$s: $o\"; "
                + "done; exit 1";
        return shell(cmd);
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
                        + "s — do NOT kill the app; if it never finishes, reboot to clean up");
                refresh();
            }
        }, "watchdog-" + name);
        t.setDaemon(true);
        t.start();
    }

    /* ------------------------------------------------------------------ */
    /* Asset staging and hashing                                          */
    /* ------------------------------------------------------------------ */

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format(Locale.US, "%02x", x & 0xff));
        return sb.toString();
    }

    private void installAsset(String asset, String dest, int mode, String expectedSha)
            throws Exception {
        final String cmd = "{ cat > '" + dest + ".new' && chmod "
                + Integer.toOctalString(mode) + " '" + dest + ".new' && mv -f '"
                + dest + ".new' '" + dest + "'; } 2>&1";
        Process p = spawn(new String[]{"/system/bin/sh", "-c", cmd}, ENV, TMP);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        long total = 0;
        try (InputStream in = getAssets().open(asset); OutputStream out = p.getOutputStream()) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                md.update(buf, 0, n);
                total += n;
            }
            out.flush();
        }
        String msg = readAll(p.getInputStream());
        int rc = p.waitFor();
        if (rc != 0) {
            throw new IOException("install " + asset + " rc=" + rc + " " + msg.trim());
        }
        String localSha = toHex(md.digest());
        if (!expectedSha.equals(localSha)) {
            throw new IOException("asset " + asset + " local SHA-256 mismatch: got "
                    + localSha + " expected " + expectedSha);
        }
        String size = shell("stat -c %s '" + dest + "' 2>/dev/null").trim();
        if (!String.valueOf(total).equals(size)) {
            throw new IOException("install " + asset + " size mismatch: wrote " + total
                    + " stat=" + size);
        }
        String remoteSha = shell("sha256sum '" + dest + "' 2>/dev/null").trim();
        String[] parts = remoteSha.split("\\s+");
        if (parts.length < 1 || !expectedSha.equalsIgnoreCase(parts[0])) {
            throw new IOException("install " + asset + " remote SHA-256 mismatch: "
                    + remoteSha.trim());
        }
        log("[+] staged " + dest + " size=" + total + " mode=" + Integer.toOctalString(mode)
                + " sha256=" + expectedSha);
    }

    /* ------------------------------------------------------------------ */
    /* Root flow                                                          */
    /* ------------------------------------------------------------------ */

    private void onRootClick() {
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
        if (guardBlocked || !guardReady) {
            log("[!] boot guard is not clear — reboot avr before retrying");
            refresh();
            return;
        }
        if (!MANAGER.equals(managerPkg)) {
            log("[!] exact KernelSU manager " + MANAGER + " is required");
            refresh();
            return;
        }
        busy = true;
        refresh();
        new Thread(this::runWacomFlow, "wacom-root-flow").start();
    }

    private void abortStartup(String why) {
        log("[-] " + why);
        log("[*] no exploit was launched; this boot's attempt is still unused");
        attempted = false;
        busy = false;
        refresh();
    }

    private void runWacomFlow() {
        boolean guardWritten = false;
        try {
            log("========== Avr Temp Root " + VERSION + " — LaudaRoot Wacom flow ==========");
            log("device=" + Build.MANUFACTURER + " " + Build.MODEL
                    + " device=" + Build.DEVICE + " board=" + Build.BOARD
                    + " android=" + Build.VERSION.RELEASE + " sdk=" + Build.VERSION.SDK_INT
                    + " patch=" + Build.VERSION.SECURITY_PATCH);
            log("build_display=" + Build.DISPLAY);
            log("fingerprint=" + Build.FINGERPRINT);
            log("kernel=" + System.getProperty("os.version"));

            if (!KERNEL.equals(System.getProperty("os.version"))) {
                abortStartup("kernel mismatch: this build only supports " + KERNEL);
                return;
            }
            if (!"avr".equalsIgnoreCase(Build.DEVICE)) {
                abortStartup("device mismatch: device=" + Build.DEVICE + " expected avr");
                return;
            }
            long page = Os.sysconf(OsConstants._SC_PAGESIZE);
            if (page != 4096) {
                abortStartup("page size " + page + " != 4096");
                return;
            }
            long up = SystemClock.elapsedRealtime() / 1000L;
            if (up < 30) {
                abortStartup("only " + up + "s since boot — wait at least 30s after boot/unlock");
                return;
            }
            long avail = memAvailableKb();
            if (avail > 0 && avail < 1024L * 1024L) {
                abortStartup("MemAvailable " + (avail / 1024) + " MB < 1 GB — close apps or reboot");
                return;
            }
            log("uptime=" + up + "s pagesize=" + page
                    + (avail > 0 ? " memAvailable=" + (avail / 1024) + "MB" : ""));

            GuardState gs = readBootGuard();
            guardChecked = true;
            guardReady = gs.ready;
            guardBlocked = gs.blocked;
            guardNote = gs.note;
            log("boot_id=" + (gs.bootId == null ? "unreadable" : gs.bootId));
            log("boot_guard: " + gs.note);
            if (!gs.ready || gs.blocked) {
                parked = true;
                busy = false;
                log("[-] refusing to run: one-attempt-per-boot guard is not clear");
                refresh();
                return;
            }
            if (!MANAGER.equals(managerPkg)) {
                managerPkg = detectManager();
                managerChecked = true;
                if (!MANAGER.equals(managerPkg)) {
                    abortStartup("exact KernelSU manager " + MANAGER + " not installed (found "
                            + managerPkg + ")");
                    return;
                }
            }
            log("[*] KernelSU manager=" + managerPkg);

            String ps = shell("ps -A 2>/dev/null | grep -E 'zkex|/data/local/tmp/exp' "
                    + "| grep -v grep || true").trim();
            if (!ps.isEmpty()) {
                guardBlocked = true;
                parked = true;
                busy = false;
                guardNote = "exploit process already running from this boot — reboot required";
                log("[!] existing exploit process detected:\n" + ps);
                log("[-] refusing to start a second attempt; reboot avr");
                refresh();
                return;
            }

            log("--- uid 2000 preflight gates ---");
            watchdog("preflight", 60_000L, () -> busy);
            ShellRun pre = runShellScriptLogged(buildPreflightScript());
            log("[preflight] shell exit rc=" + pre.rc + " failLines=" + pre.failLines);
            if (pre.rc != 0 || pre.failLines != 0) {
                abortStartup("preflight gates failed — fix the FAIL lines above; no exploit launched");
                return;
            }
            log("[+] preflight gates passed");

            log("[*] staging pinned exp and ksu_stage.sh via Shizuku…");
            installAsset("exp", EXP, 0755, EXPECTED_EXP_SHA);
            installAsset("ksu_stage.sh", STAGE, 0755, EXPECTED_STAGE_SHA);
            log("[+] exploit assets staged and SHA-256 verified");

            String clean = shell("rm -f '" + ZKAL + "' '" + ZKPAGES + "' '" + GUARD + ".new' "
                    + "'" + EXP + ".new' '" + STAGE + ".new' 2>/dev/null; "
                    + "if [ -e '" + ZKAL + "' ] || [ -e '" + ZKPAGES + "' ]; then echo CLEAN_FAIL; "
                    + "else echo CLEAN_OK; fi").trim();
            if (!clean.equals("CLEAN_OK")) {
                abortStartup("could not clear stale .zkal/.zkpages: " + clean);
                return;
            }
            log("[*] cleared stale " + ZKAL + " and " + ZKPAGES);

            /* Record the persistent guard BEFORE launch. If anything goes wrong
             * from here on, the boot is marked used and a full reboot is needed. */
            String mark = "printf '%s\\n' '" + gs.bootId + "' > '" + GUARD + ".new' "
                    + "&& chmod 0644 '" + GUARD + ".new' && mv -f '" + GUARD + ".new' '"
                    + GUARD + "' && cat '" + GUARD + "'";
            String marked = shell(mark).trim();
            String first = marked.split("\\r?\\n", -1)[0].trim().toLowerCase(Locale.ROOT);
            if (!gs.bootId.equals(first)) {
                abortStartup("could not record boot guard (got '" + marked + "')");
                return;
            }
            guardWritten = true;
            attempted = true;
            guardChecked = true;
            guardReady = true;
            guardBlocked = true;
            guardNote = "attempt recorded for boot " + gs.bootId.substring(0, 8)
                    + " — full manual reboot required for another";
            log("[*] boot guard recorded for boot_id=" + gs.bootId
                    + " — this boot's single attempt is now consumed");

            log("[*] launching " + EXP + " 6 6 48 2 as uid 2000 (debug=2 -> " + ZKAL + ")");
            log("[*] keep this app open; NEVER kill the exploit process if it stalls or parks");
            Process p = spawn(new String[]{EXP, "6", "6", "48", "2"}, ENV, TMP);
            expProc = p;
            startStreamDrain(p.getInputStream(), "stdout");
            startStreamDrain(p.getErrorStream(), "stderr");
            monitorExp(p);
        } catch (Throwable t) {
            log("[-] wacom flow error: " + t);
            if (guardWritten || attempted || expProc != null) {
                parked = true;
                busy = false;
                log("[!] attempt state is dirty — do NOT kill the app/process; reboot avr before retry");
                refresh();
            } else {
                abortStartup("startup error: " + t);
            }
        }
    }

    private String buildPreflightScript() {
        return String.join("\n",
                "P=0; F=0",
                "ok() { P=$((P+1)); echo \"PASS $*\"; }",
                "bad() { F=$((F+1)); echo \"FAIL $*\"; }",
                "info() { echo \"INFO $*\"; }",
                "",
                "echo \"--- shell identity ---\"",
                "id",
                "if [ \"$(id -u)\" = 2000 ]; then ok shell_uid_2000; else bad shell_uid_not_2000; fi",
                "CTX=$(cat /proc/self/attr/current 2>/dev/null)",
                "echo \"shell_selinux=$CTX\"",
                "case \"$CTX\" in u:r:shell:s0*) ok shell_context;; *) bad shell_context_mismatch;; esac",
                "ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)",
                "echo \"enforce=$ENF\"",
                "if [ \"$ENF\" = 1 ]; then ok selinux_enforcing_before; else bad selinux_enforcing_before; fi",
                "",
                "echo \"--- kernel/device ---\"",
                "uname -a",
                "KREL=$(uname -r 2>/dev/null)",
                "echo \"kernel_release=$KREL\"",
                "if [ \"$KREL\" = \"" + KERNEL + "\" ]; then ok shell_kernel_exact; else bad shell_kernel_mismatch; fi",
                "if [ \"$(uname -m)\" = aarch64 ]; then ok arch_aarch64; else bad arch_not_aarch64; fi",
                "echo \"uptime=$(cat /proc/uptime 2>&1)\"",
                "echo \"boot_id=$(cat /proc/sys/kernel/random/boot_id 2>&1)\"",
                "",
                "echo \"--- /dev/uhid ---\"",
                "ls -lZ /dev/uhid 2>&1",
                "if ( exec 3<>/dev/uhid ) 2>/dev/null; then ok uhid_open_rdwr; else bad uhid_open_rdwr; fi",
                "",
                "echo \"--- tracefs ---\"",
                "TR=/sys/kernel/tracing",
                "if [ -d \"$TR\" ]; then ok tracefs_dir_exists; else bad tracefs_dir_missing; fi",
                "if [ -w \"$TR/tracing_on\" ] && ( : > \"$TR/tracing_on\" ) 2>/dev/null; then ok tracefs_tracing_on_open_w; else bad tracefs_tracing_on_open_w; fi",
                "if [ -w \"$TR/trace_marker\" ] && ( : > \"$TR/trace_marker\" ) 2>/dev/null; then ok tracefs_trace_marker_open_w; else bad tracefs_trace_marker_open_w; fi",
                "if [ -r \"$TR/per_cpu/cpu6/trace_pipe_raw\" ]; then ok trace_pipe_raw_cpu6_readable; else bad trace_pipe_raw_cpu6_unreadable; fi",
                "EV=$TR/events/filemap/mm_filemap_add_to_page_cache",
                "ID=$(cat \"$EV/id\" 2>/dev/null)",
                "echo \"filemap_event_id=${ID:-?}\"",
                "if [ \"$ID\" = 285 ]; then ok filemap_event_id_285; else bad filemap_event_id_expected_285; fi",
                "if [ -w \"$EV/enable\" ] && ( : > \"$EV/enable\" ) 2>/dev/null; then ok filemap_enable_open_w; else bad filemap_enable_open_w; fi",
                "",
                "echo \"--- /proc/modules ---\"",
                "if [ -r /proc/modules ]; then ok proc_modules_readable; else bad proc_modules_unreadable; fi",
                "if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then bad kernelsu_already_loaded; else ok kernelsu_not_loaded; fi",
                "",
                "echo \"--- manager libksud ---\"",
                "PKG_='" + MANAGER + "'",
                "APK=$(pm path \"$PKG_\" 2>/dev/null | head -n1 | cut -d: -f2)",
                "if [ -n \"$APK\" ] && [ -f \"$APK\" ]; then ok manager_apk_found; else bad manager_apk_missing; fi",
                "KSUD=''",
                "if [ -n \"$APK\" ]; then",
                "  D=$(dirname \"$APK\")",
                "  for C in \"$D/lib/arm64/libksud.so\" \"$D/lib/arm64-v8a/libksud.so\"; do",
                "    if [ -x \"$C\" ]; then KSUD=\"$C\"; break; fi",
                "  done",
                "fi",
                "if [ -n \"$KSUD\" ]; then",
                "  echo \"ksud=$KSUD size=$(stat -c %s \"$KSUD\" 2>/dev/null)\"",
                "  ok ksud_executable_found",
                "  if grep -aq 'late-load' \"$KSUD\" 2>/dev/null; then ok ksud_late_load_marker; else info ksud_marker_not_checked; fi",
                "else bad ksud_not_found_for_manager; fi",
                "",
                "echo \"--- /data/local/tmp ---\"",
                "if [ -d /data/local/tmp ] && [ -w /data/local/tmp ]; then ok tmp_dir_writable; else bad tmp_dir_not_writable; fi",
                "PROBE=/data/local/tmp/.avr_wacom_probe_$$",
                "if ( : > \"$PROBE\" ) 2>/dev/null && rm -f \"$PROBE\"; then ok tmp_create_delete; else bad tmp_create_delete; fi",
                "if ps -A 2>/dev/null | grep -E 'zkex|/data/local/tmp/exp' | grep -v grep | grep -q .; then bad running_exploit_process; else ok no_running_exploit_process; fi",
                "",
                "echo \"SUMMARY pass=$P fail=$F\"",
                "[ \"$F\" = 0 ]");
    }

    /* ------------------------------------------------------------------ */
    /* Process monitoring and .zkal parsing                               */
    /* ------------------------------------------------------------------ */

    private void startStreamDrain(InputStream in, String name) {
        Thread t = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(new InputStreamReader(
                    in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (!line.trim().isEmpty()) log("[exp-" + name + "] " + line);
                }
            } catch (Throwable ignored) {
            }
        }, "exp-" + name);
        t.setDaemon(true);
        t.start();
    }

    private boolean isProcessAlive(Process p) {
        if (p == null) return false;
        if (p instanceof ShizukuRemoteProcess) {
            return ((ShizukuRemoteProcess) p).alive();
        }
        try {
            p.exitValue();
            return false;
        } catch (IllegalThreadStateException e) {
            return true;
        } catch (Throwable t) {
            if (t.getCause() instanceof IllegalThreadStateException) return true;
            throw new RuntimeException("process state unavailable: " + t, t);
        }
    }

    private void monitorExp(Process p) {
        final StringBuilder pending = new StringBuilder();
        int offset = 0;
        long start = SystemClock.elapsedRealtime();
        long lastBeat = start;
        try {
            while (true) {
                offset = drainZkal(offset, pending);
                boolean alive = isProcessAlive(p);
                if (!alive) {
                    offset = drainZkal(offset, pending);
                    flushPending(pending);
                    int rc;
                    try {
                        rc = p.exitValue();
                    } catch (Throwable t) {
                        rc = -999;
                    }
                    log("[*] exp process exited rc=" + rc + " (.zkal bytes=" + offset + ")");
                    finishAttempt(rc);
                    return;
                }
                long now = SystemClock.elapsedRealtime();
                if (now - lastBeat >= HEARTBEAT_MS) {
                    log("[*] exp still running (" + ((now - start) / 1000)
                            + "s elapsed, .zkal " + offset
                            + " bytes) — keep app open, do NOT kill the exploit");
                    lastBeat = now;
                }
                if (now - start > MAX_MONITOR_MS) {
                    log("[!] exp still running after " + (MAX_MONITOR_MS / 60_000)
                            + " min — NOT killing it; reboot avr before any retry");
                    parked = true;
                    attempted = true;
                    busy = false;
                    refresh();
                    return;
                }
                Thread.sleep(500L);
            }
        } catch (InterruptedException e) {
            log("[!] monitor interrupted — NOT killing exp; reboot avr before any retry");
            parked = true;
            busy = false;
            refresh();
        } catch (Throwable t) {
            log("[!] lost monitoring of exp: " + t);
            log("[!] do NOT kill the app/process; reboot avr before any retry");
            parked = true;
            busy = false;
            refresh();
        }
    }

    private int drainZkal(int offset, StringBuilder pending) {
        final String marker = "__AVR_ZKSIZE__";
        String cmd = "f='" + ZKAL + "'; s=$(stat -c %s \"$f\" 2>/dev/null || echo 0); "
                + "if [ \"$s\" -gt " + offset + " ]; then tail -c +" + (offset + 1)
                + " \"$f\" | head -c $((s - " + offset + ")); fi; "
                + "printf '\\n" + marker + "%s\\n' \"$s\"";
        String out = shell(cmd);
        int m = out.lastIndexOf("\n" + marker);
        if (m < 0) return offset;
        String data = out.substring(0, m);
        String rest = out.substring(m + 1 + marker.length()).trim();
        int nl = rest.indexOf('\n');
        if (nl >= 0) rest = rest.substring(0, nl).trim();
        long size;
        try {
            size = Long.parseLong(rest);
        } catch (Exception e) {
            return offset;
        }
        if (size < offset) {
            log("[!] .zkal shrank (" + offset + " -> " + size + "); resetting read offset");
            pending.setLength(0);
            return 0;
        }
        if (size > offset && size <= Integer.MAX_VALUE) {
            feedZkalData(data, pending);
            return (int) size;
        }
        return offset;
    }

    private void feedZkalData(String data, StringBuilder pending) {
        if (data == null || data.isEmpty()) return;
        data = data.replace("\u0000", "");
        pending.append(data);
        int idx;
        while ((idx = pending.indexOf("\n")) >= 0) {
            String line = pending.substring(0, idx);
            pending.delete(0, idx + 1);
            handleExpLine(line);
        }
        if (pending.length() > 65536) {
            handleExpLine(pending.toString());
            pending.setLength(0);
        }
    }

    private void flushPending(StringBuilder pending) {
        if (pending.length() > 0) {
            handleExpLine(pending.toString());
            pending.setLength(0);
        }
    }

    private void handleExpLine(String raw) {
        String t = raw == null ? "" : raw.replace("\r", "").trim();
        if (t.isEmpty()) return;
        log(t);
        if (t.contains("[+] kbase=")) sawKbase = true;
        if (t.contains("[+] arbitrary read verified")) sawArbRead = true;
        if (t.contains("[+] arbitrary write verified")) sawArbWrite = true;
        if (t.contains("[+] uid 0 with full capabilities")) sawUid0 = true;
        if (t.contains("[+] SELinux permissive")) sawPermissive = true;
        if (t.contains("KSU_LOADED")) sawScriptLoaded = true;
        if (t.contains("KSU_MISSING")) sawScriptMissing = true;
        if (t.contains("KSU_STALE")) sawScriptStale = true;
        if (t.contains("[+] KernelSU is loaded")) sawKsuLoaded = true;
        if (t.contains("KernelSU is NOT in /proc/modules")) sawKsuNotLoaded = true;
        if (t.contains("stage 6 done, SELinux enforcing again")) sawStage6Done = true;
        if (t.contains("[-] FATAL:")) sawFatal = true;
    }

    private void finishAttempt(int rc) {
        boolean ok = rc == 0 && sawKbase && sawArbRead && sawArbWrite && sawUid0
                && sawPermissive && sawStage6Done && sawKsuLoaded && sawScriptLoaded
                && !sawScriptMissing && !sawScriptStale && !sawKsuNotLoaded && !sawFatal;
        log("[*] attempt summary: kbase=" + sawKbase + " arbRead=" + sawArbRead
                + " arbWrite=" + sawArbWrite + " uid0=" + sawUid0
                + " permissive=" + sawPermissive + " KSU_LOADED=" + sawScriptLoaded
                + " loaded=" + sawKsuLoaded + " stage6=" + sawStage6Done
                + " KSU_STALE=" + sawScriptStale + " KSU_MISSING=" + sawScriptMissing
                + " fatal=" + sawFatal + " rc=" + rc);

        if (ok) {
            log("[*] KernelSU module loaded; verifying root via su…");
            boolean rootOk = false;
            String se = "";
            for (int i = 0; i < 8 && !rootOk; i++) {
                se = suCheck();
                if (se.contains("uid=0(root)")) {
                    rootOk = true;
                    break;
                }
                try {
                    Thread.sleep(1000L);
                } catch (InterruptedException e) {
                    break;
                }
            }
            if (!se.trim().isEmpty()) {
                log("[root] " + se.trim().replace("\n", " | "));
            }
            if (rootOk) {
                ksuLoaded = true;
                parked = false;
                attempted = true;
                busy = false;
                log("[+] ROOT READY — temporary KernelSU active until reboot");
                log("[*] Do not reboot until you have finished using root; a reboot clears it and resets the boot guard.");
                refresh();
                openManager();
                return;
            }
            log("[-] KernelSU module reported loaded, but su did not report uid=0(root) — treating as failed/unsafe");
        }

        parked = true;
        busy = false;
        attempted = true;
        log("[-] LaudaRoot attempt did not finish with KernelSU root");
        log("[!] DO NOT run another attempt or kill parked state; reboot avr before any retry");
        refresh();
    }

    /* ------------------------------------------------------------------ */
    /* Secondary UI actions                                               */
    /* ------------------------------------------------------------------ */

    private void onCheckClick() {
        if (busy) return;
        new Thread(() -> {
            String out = suCheck();
            log("[check] " + out.trim().replace("\n", " | "));
            if (out.contains("uid=0(root)")) {
                ksuLoaded = true;
                parked = false;
                log("[+] root is active via su");
            } else {
                log("[-] not rooted right now (su did not report uid 0)");
            }
            refresh();
        }, "check-root").start();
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
            send.putExtra(Intent.EXTRA_SUBJECT, "Avr Wacom Root log");
            send.putExtra(Intent.EXTRA_STREAM, uri);
            send.setClipData(ClipData.newUri(getContentResolver(),
                    "Avr Wacom Root log", uri));
            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);

            Intent chooser = Intent.createChooser(send,
                    "Share Avr Wacom Root log (.txt)");
            chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(chooser);
            log("[*] sharing log file avr-temp-root-log.txt (" + file.length() + " bytes)");
        } catch (Throwable t) {
            log("[!] share log file failed: " + t);
        }
    }
}
