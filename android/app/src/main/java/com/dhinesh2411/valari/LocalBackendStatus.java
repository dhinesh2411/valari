package com.dhinesh2411.valari;

import android.content.Context;

import org.json.JSONObject;

/** Parsed HP_JSON line from deploy/termux/valari-termux.sh. */
final class LocalBackendStatus {
    String status = "error";
    String url = "";
    String adminUser = "admin";
    String adminPassword = "";
    String db = "unknown";
    String pid = "";
    String version = "";
    boolean opencode = false;
    String detail = "";
    String binary = "";
    int helper = 0;

    static LocalBackendStatus parse(String stdout) {
        if (stdout == null) {
            return null;
        }
        String line = null;
        for (String raw : stdout.split("\n")) {
            String trimmed = raw.trim();
            if (trimmed.startsWith("HP_JSON:")) {
                line = trimmed;
            }
        }
        if (line == null) {
            return null;
        }
        try {
            JSONObject o = new JSONObject(line.substring("HP_JSON:".length()));
            LocalBackendStatus s = new LocalBackendStatus();
            s.status = o.optString("status", "error");
            s.url = o.optString("url", "");
            s.adminUser = o.optString("adminUser", "admin");
            s.adminPassword = o.optString("adminPassword", "");
            s.db = o.optString("db", "unknown");
            s.pid = o.optString("pid", "");
            s.version = o.optString("version", "");
            s.opencode = o.optBoolean("opencode", false);
            s.detail = o.optString("detail", "");
            s.binary = o.optString("binary", "");
            s.helper = o.optInt("helper", 0);
            return s;
        } catch (Exception e) {
            return null;
        }
    }

    boolean isRunning() {
        return "running".equals(status);
    }

    String summary(Context context) {
        StringBuilder b = new StringBuilder();
        b.append(context.getString(R.string.local_status_label)).append(": ").append(status).append('\n');
        if (!url.isEmpty()) {
            b.append(context.getString(R.string.local_url_label)).append(": ").append(url).append('\n');
        }
        if (!adminPassword.isEmpty()) {
            b.append(context.getString(R.string.local_login_label)).append(": ")
                    .append(adminUser).append(" / ").append(adminPassword).append('\n');
        }
        if (db != null && !db.isEmpty() && !"unknown".equals(db)) {
            b.append(context.getString(R.string.local_db_label)).append(": ").append(db).append('\n');
        }
        b.append(context.getString(R.string.local_opencode_label)).append(": ")
                .append(opencode ? context.getString(R.string.local_opencode_found)
                        : context.getString(R.string.local_opencode_missing)).append('\n');
        if (!version.isEmpty()) {
            b.append(context.getString(R.string.local_version_label)).append(": ").append(version).append('\n');
        }
        if (!detail.isEmpty()) {
            b.append(context.getString(R.string.local_detail_label)).append(": ").append(detail).append('\n');
        }
        return b.toString().trim();
    }
}
