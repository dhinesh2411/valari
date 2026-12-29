package com.dhinesh2411.valari;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.util.Log;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Sends helper actions to Termux through the documented RUN_COMMAND intent.
 * The helper script is installed into $HOME/.valari/termux-helper.sh from
 * the APK asset on every invocation, so updated app builds never leave a
 * stale script behind.
 */
final class TermuxClient {
    private static final String TAG = "ValariTermux";
    private static final ExecutorService EXEC = Executors.newSingleThreadExecutor();
    private static volatile String cachedScript;

    private TermuxClient() {}

    interface Callback {
        void onResult(Result result);
    }

    static final class Result {
        boolean transportOk;
        boolean ok;
        int exitCode = -1;
        String stdout = "";
        String stderr = "";
        String detail = "";
        String failureKind = "";
        LocalBackendStatus status;
    }

    static boolean isInstalled(Context context) {
        try {
            context.getPackageManager().getPackageInfo(Termux.PACKAGE, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    static boolean hasPermission(Context context) {
        return context.checkSelfPermission(Termux.PERMISSION_RUN_COMMAND) == PackageManager.PERMISSION_GRANTED;
    }

    static String loadScript(Context context) throws Exception {
        String script = cachedScript;
        if (script != null) {
            return script;
        }
        try (InputStream in = context.getApplicationContext().getAssets().open("termux/valari-termux.sh")) {
            byte[] buf = new byte[8192];
            StringBuilder sb = new StringBuilder();
            int n;
            while ((n = in.read(buf)) > 0) {
                sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
            }
            script = sb.toString();
            cachedScript = script;
            return script;
        }
    }

    private static final String BOOTSTRAP =
            "S=\"$HOME/.valari/termux-helper.sh\"; mkdir -p \"$HOME/.valari\" || exit 90; " +
            "printf '%s' \"$1\" | base64 -d > \"$S.tmp\" && chmod 700 \"$S.tmp\" && mv \"$S.tmp\" \"$S\" || exit 91; " +
            "shift 2; exec bash \"$S\" \"$@\"";

    static void run(Context context, String action, long timeoutMs, Callback callback) {
        final Context app = context.getApplicationContext();
        final Handler main = new Handler(Looper.getMainLooper());
        EXEC.execute(() -> {
            final Result result = runBlocking(app, action, timeoutMs);
            main.post(() -> callback.onResult(result));
        });
    }

    private static Result failure(String kind, String detail) {
        Result r = new Result();
        r.failureKind = kind;
        r.detail = detail;
        return r;
    }

    private static Result runBlocking(Context app, String action, long timeoutMs) {
        if (!isInstalled(app)) {
            return failure("not_installed", "Termux (com.termux) is not installed");
        }
        if (!hasPermission(app)) {
            return failure("permission_denied", "Termux RUN_COMMAND permission is not granted");
        }
        String script;
        try {
            script = loadScript(app);
        } catch (Exception e) {
            return failure("script_error", "Could not load Termux helper script: " + e.getMessage());
        }
        String encoded = Base64.encodeToString(script.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
        String token = UUID.randomUUID().toString();
        CompletableFuture<TermuxResultReceiver.RawResult> future = new CompletableFuture<>();
        TermuxResultReceiver.register(token, future);

        Intent resultIntent = new Intent(app, TermuxResultReceiver.class);
        resultIntent.setAction(Termux.RESULT_ACTION);
        resultIntent.setData(Uri.parse(Termux.resultUri(token)));
        resultIntent.putExtra(Termux.RESULT_EXTRA_TOKEN, token);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_IMMUTABLE;
        PendingIntent pendingIntent = PendingIntent.getBroadcast(app, token.hashCode(), resultIntent, flags);

        Intent intent = new Intent(Termux.ACTION_RUN_COMMAND);
        intent.setComponent(new ComponentName(Termux.PACKAGE, Termux.RUN_COMMAND_SERVICE));
        intent.putExtra(Termux.EXTRA_COMMAND_PATH, Termux.BASH);
        intent.putExtra(Termux.EXTRA_ARGUMENTS, new String[]{
                "-c", BOOTSTRAP, "VALARI_ANDROID", encoded, "1", action
        });
        intent.putExtra(Termux.EXTRA_WORKDIR, Termux.HOME);
        intent.putExtra(Termux.EXTRA_BACKGROUND, true);
        intent.putExtra(Termux.EXTRA_RUNNER, Termux.RUNNER_APP_SHELL);
        intent.putExtra(Termux.EXTRA_COMMAND_LABEL, "Valari: " + action);
        intent.putExtra(Termux.EXTRA_COMMAND_DESCRIPTION, "Sent by Valari Android (com.dhinesh2411.valari)");
        intent.putExtra(Termux.EXTRA_PENDING_INTENT, pendingIntent);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.startForegroundService(intent);
            } else {
                app.startService(intent);
            }
        } catch (SecurityException e) {
            TermuxResultReceiver.forget(token);
            Log.w(TAG, "Termux refused RUN_COMMAND", e);
            return failure("permission_denied", "Termux refused RUN_COMMAND: " + e.getMessage());
        } catch (Exception e) {
            TermuxResultReceiver.forget(token);
            Log.w(TAG, "Could not start Termux RUN_COMMAND", e);
            return failure("service_error", "Could not reach Termux: " + e.getMessage());
        }

        TermuxResultReceiver.RawResult raw;
        try {
            raw = future.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            TermuxResultReceiver.forget(token);
            pendingIntent.cancel();
            return failure("timeout", "Termux did not finish within " + (timeoutMs / 1000) + "s");
        } catch (Exception e) {
            TermuxResultReceiver.forget(token);
            return failure("cancelled", "Termux result canceled: " + e.getMessage());
        }
        Result res = new Result();
        res.stdout = raw.stdout == null ? "" : raw.stdout;
        res.stderr = raw.stderr == null ? "" : raw.stderr;
        // Termux's ResultData.getErrCode() is Errno.ERRNO_SUCCESS (0) on success,
        // whereas a result bundle without the err key defaults to Activity.RESULT_OK (-1).
        // Treat both as success; any errMsg or other err code is a Termux-side error.
        boolean termuxError = (raw.errMsg != null && !raw.errMsg.isEmpty())
                || (raw.err != 0 && raw.err != Activity.RESULT_OK);
        if (termuxError) {
            String detail = raw.errMsg != null && !raw.errMsg.isEmpty()
                    ? raw.errMsg : "Termux result error " + raw.err;
            String lower = detail.toLowerCase(Locale.ROOT);
            if (lower.contains("allow-external-apps") || lower.contains("allow_external_apps")) {
                res.failureKind = "not_allowed";
                res.detail = "Termux blocked external apps. In Termux run the setup command (Copy setup command), then restart Termux.";
            } else {
                res.failureKind = "service_error";
                res.detail = "Termux could not run the command: " + detail;
            }
            return res;
        }
        if (raw.exitCode == null) {
            res.failureKind = "service_error";
            res.detail = raw.errMsg != null && !raw.errMsg.isEmpty() ? raw.errMsg : "Termux returned no exit code";
            return res;
        }
        res.transportOk = true;
        res.exitCode = raw.exitCode;
        res.ok = raw.exitCode == 0;
        res.status = LocalBackendStatus.parse(res.stdout);
        if (res.status != null && !res.status.detail.isEmpty()) {
            res.detail = res.status.detail;
        } else if (!res.ok) {
            res.detail = lastNonEmptyLine(res.stderr);
            if (res.detail.isEmpty()) {
                res.detail = "helper exited with code " + res.exitCode;
            }
        }
        return res;
    }

    private static String lastNonEmptyLine(String text) {
        if (text == null) {
            return "";
        }
        String[] lines = text.split("\n");
        for (int i = lines.length - 1; i >= 0; i--) {
            String t = lines[i].trim();
            if (!t.isEmpty()) {
                return t.length() > 300 ? t.substring(t.length() - 300) : t;
            }
        }
        return "";
    }
}
