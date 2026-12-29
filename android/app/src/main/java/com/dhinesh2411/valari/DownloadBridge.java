package com.dhinesh2411.valari;

import android.annotation.TargetApi;
import android.app.Activity;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.webkit.JavascriptInterface;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.util.Locale;

/**
 * Small, deliberately narrow JavaScript bridge used by the injected blob-download
 * helper. It can only save a bounded base64 payload to Downloads (or app-specific
 * external storage on Android 8/9) and show a toast.
 */
public final class DownloadBridge {
    private static final long MAX_BYTES = 25L * 1024 * 1024;
    private final Activity activity;

    public DownloadBridge(Activity activity) {
        this.activity = activity;
    }

    @JavascriptInterface
    public void saveBase64(String filename, String mime, String base64) {
        try {
            if (base64 == null || base64.isEmpty()) {
                throw new IllegalArgumentException("empty payload");
            }
            if ((long) base64.length() > (MAX_BYTES * 4) / 3 + 1024) {
                toast(activity.getString(R.string.download_too_large));
                return;
            }
            final byte[] bytes = Base64.decode(base64, Base64.DEFAULT);
            if (bytes.length > MAX_BYTES) {
                toast(activity.getString(R.string.download_too_large));
                return;
            }
            String safeName = sanitizeFilename(filename);
            String safeMime = sanitizeMime(mime);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                saveWithMediaStore(safeName, safeMime, bytes);
            } else {
                saveToAppDownloads(safeName, bytes);
            }
        } catch (Exception e) {
            final String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            toast(activity.getString(R.string.download_failed, message));
        }
    }

    @JavascriptInterface
    public void toast(String message) {
        if (message == null || message.isEmpty()) {
            return;
        }
        showToast(message.length() > 300 ? message.substring(0, 300) : message);
    }

    @TargetApi(Build.VERSION_CODES.Q)
    private void saveWithMediaStore(String filename, String mime, byte[] bytes) throws Exception {
        ContentResolver resolver = activity.getContentResolver();
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, filename);
        values.put(MediaStore.MediaColumns.MIME_TYPE, mime);
        values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Valari");
        values.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
        if (uri == null) {
            throw new IllegalStateException("could not create download entry");
        }
        try {
            try (OutputStream out = resolver.openOutputStream(uri)) {
                if (out == null) {
                    throw new IllegalStateException("could not open download stream");
                }
                out.write(bytes);
            }
            ContentValues done = new ContentValues();
            done.put(MediaStore.MediaColumns.IS_PENDING, 0);
            resolver.update(uri, done, null, null);
        } catch (Exception e) {
            try {
                resolver.delete(uri, null, null);
            } catch (Exception ignored) {
                // best effort cleanup
            }
            throw e;
        }
        toast(activity.getString(R.string.download_saved, filename));
    }

    private void saveToAppDownloads(String filename, byte[] bytes) throws Exception {
        File base = activity.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (base == null) {
            base = activity.getFilesDir();
        }
        File dir = new File(base, "Valari");
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("could not create downloads directory");
        }
        File outFile = new File(dir, filename);
        try (FileOutputStream out = new FileOutputStream(outFile)) {
            out.write(bytes);
        }
        toast(activity.getString(R.string.download_saved_path, outFile.getAbsolutePath()));
    }

    private void showToast(final String message) {
        if (activity.isFinishing()) {
            return;
        }
        activity.runOnUiThread(() -> {
            if (!activity.isFinishing()) {
                Toast.makeText(activity, message, Toast.LENGTH_LONG).show();
            }
        });
    }

    static String sanitizeFilename(String raw) {
        String name = raw == null ? "" : raw.trim();
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        if (name.isEmpty()) {
            return "valari-download";
        }
        StringBuilder sb = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
                sb.append('_');
            } else {
                sb.append(c);
            }
        }
        name = sb.toString().trim();
        while (name.startsWith(".")) {
            name = name.substring(1);
        }
        if (name.isEmpty() || name.matches("[._]+")) {
            return "valari-download";
        }
        if (name.length() > 180) {
            String ext = "";
            int dot = name.lastIndexOf('.');
            if (dot > 0 && name.length() - dot <= 16) {
                ext = name.substring(dot);
            }
            name = name.substring(0, 180 - ext.length()) + ext;
        }
        return name;
    }

    static String sanitizeMime(String raw) {
        String mime = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (mime.isEmpty() || mime.length() > 120 || !mime.contains("/") || mime.indexOf(' ') >= 0 || mime.indexOf(';') >= 0) {
            return "application/octet-stream";
        }
        return mime;
    }
}
