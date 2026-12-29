package com.dhinesh2411.valari;

import android.Manifest;
import android.annotation.TargetApi;
import android.content.ContentResolver;
import android.content.ContentUris;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Exports the bundled Termux backend binary and helper script to public
 * Downloads/Valari so Termux (after termux-setup-storage) can copy and run
 * them. Android 10+ uses MediaStore; Android 8/9 writes directly with the
 * legacy WRITE_EXTERNAL_STORAGE permission.
 */
final class LocalBackendExporter {
    private static final String DIR_NAME = "Valari";
    private static final String BIN_NAME = "valari-backend";
    private static final String HASH_NAME = "valari-backend.sha256";
    private static final String SCRIPT_NAME = "valari-termux.sh";

    private LocalBackendExporter() {}

    static final class Result {
        boolean ok;
        boolean needsLegacyPermission;
        String detail = "";
        String path = "";
    }

    static String abiAssetDir() {
        for (String abi : Build.SUPPORTED_ABIS) {
            if ("arm64-v8a".equals(abi)) {
                return "arm64-v8a";
            }
            if ("x86_64".equals(abi)) {
                return "x86_64";
            }
        }
        return null;
    }

    static Result export(Context context) {
        Result result = new Result();
        Context app = context.getApplicationContext();
        String abi = abiAssetDir();
        if (abi == null) {
            result.detail = "Local backend supports 64-bit ARM and x86_64 devices only.";
            return result;
        }
        String asset = "backend/" + abi + "/valari";
        try {
            String script = TermuxClient.loadScript(app);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                exportMediaStore(app, asset, script);
            } else {
                if (app.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                        != PackageManager.PERMISSION_GRANTED) {
                    result.needsLegacyPermission = true;
                    result.detail = "Storage permission is required to export the backend to Downloads";
                    return result;
                }
                exportLegacy(app, asset, script);
                result.path = new File(Environment.getExternalStoragePublicDirectory(
                        Environment.DIRECTORY_DOWNLOADS), DIR_NAME).getAbsolutePath();
            }
            result.ok = true;
            if (result.path.isEmpty()) {
                result.path = "/sdcard/Download/" + DIR_NAME;
            }
            return result;
        } catch (Exception e) {
            result.detail = "Could not export backend: "
                    + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            return result;
        }
    }

    @TargetApi(Build.VERSION_CODES.Q)
    private static void exportMediaStore(Context app, String asset, String script) throws Exception {
        String relPath = Environment.DIRECTORY_DOWNLOADS + "/" + DIR_NAME + "/";
        String sha;
        try (InputStream in = app.getAssets().open(asset)) {
            sha = writeMediaStore(app, BIN_NAME, "application/octet-stream", relPath, in, true);
        }
        byte[] hashBytes = (sha + "\n").getBytes(StandardCharsets.UTF_8);
        writeMediaStore(app, HASH_NAME, "text/plain", relPath, new ByteArrayInputStream(hashBytes), false);
        byte[] scriptBytes = script.getBytes(StandardCharsets.UTF_8);
        writeMediaStore(app, SCRIPT_NAME, "text/x-shellscript", relPath, new ByteArrayInputStream(scriptBytes), false);
    }

    @TargetApi(Build.VERSION_CODES.Q)
    private static String writeMediaStore(Context app, String name, String mime, String relPath,
                                          InputStream source, boolean returnHash) throws Exception {
        ContentResolver resolver = app.getContentResolver();
        Uri collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI;
        // Replace an earlier export with the same name if it is visible to this app.
        String selection = MediaStore.MediaColumns.DISPLAY_NAME + "=? AND "
                + MediaStore.MediaColumns.RELATIVE_PATH + "=?";
        try (Cursor cursor = resolver.query(collection,
                new String[]{MediaStore.MediaColumns._ID}, selection, new String[]{name, relPath}, null)) {
            if (cursor != null) {
                while (cursor.moveToNext()) {
                    long id = cursor.getLong(0);
                    try {
                        resolver.delete(ContentUris.withAppendedId(collection, id), null, null);
                    } catch (Exception ignored) {
                        // best effort; insert may still create a unique copy
                    }
                }
            }
        } catch (Exception ignored) {
            // query can fail for stale rows; proceed with insert
        }
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        values.put(MediaStore.MediaColumns.MIME_TYPE, mime);
        values.put(MediaStore.MediaColumns.RELATIVE_PATH, relPath);
        values.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri uri = resolver.insert(collection, values);
        if (uri == null) {
            throw new IllegalStateException("MediaStore insert failed for " + name);
        }
        MessageDigest digest = returnHash ? MessageDigest.getInstance("SHA-256") : null;
        try {
            try (OutputStream out = resolver.openOutputStream(uri)) {
                if (out == null) {
                    throw new IllegalStateException("MediaStore openOutputStream failed for " + name);
                }
                byte[] buf = new byte[64 * 1024];
                int n;
                long total = 0;
                while ((n = source.read(buf)) > 0) {
                    if (digest != null) {
                        digest.update(buf, 0, n);
                    }
                    out.write(buf, 0, n);
                    total += n;
                }
                if (total == 0) {
                    throw new IllegalStateException("asset " + name + " is empty");
                }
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
        // Verify MediaStore did not rename the file (which would break the Termux helper path).
        try (Cursor cursor = resolver.query(uri, new String[]{MediaStore.MediaColumns.DISPLAY_NAME},
                null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                String actual = cursor.getString(0);
                if (actual != null && !actual.equals(name)) {
                    throw new IllegalStateException("MediaStore saved " + name + " as " + actual);
                }
            }
        } catch (Exception ignored) {
            // If projection fails the write itself already succeeded.
        }
        if (digest == null) {
            return "";
        }
        byte[] d = digest.digest();
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) {
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static void exportLegacy(Context app, String asset, String script) throws Exception {
        File dir = new File(Environment.getExternalStoragePublicDirectory(
                Environment.DIRECTORY_DOWNLOADS), DIR_NAME);
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("could not create " + dir.getAbsolutePath());
        }
        File bin = new File(dir, BIN_NAME);
        String sha;
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = app.getAssets().open(asset);
             FileOutputStream out = new FileOutputStream(bin)) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                digest.update(buf, 0, n);
                out.write(buf, 0, n);
            }
        }
        byte[] d = digest.digest();
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) {
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        }
        sha = sb.toString();
        try (FileOutputStream out = new FileOutputStream(new File(dir, HASH_NAME))) {
            out.write((sha + "\n").getBytes(StandardCharsets.UTF_8));
        }
        try (FileOutputStream out = new FileOutputStream(new File(dir, SCRIPT_NAME))) {
            out.write(script.getBytes(StandardCharsets.UTF_8));
        }
    }
}
