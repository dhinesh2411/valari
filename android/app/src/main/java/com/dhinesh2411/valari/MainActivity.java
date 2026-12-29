package com.dhinesh2411.valari;

import android.annotation.SuppressLint;
import android.app.ActionBar;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Bundle;
import android.util.Log;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.webkit.ConsoleMessage;
import android.webkit.CookieManager;
import android.webkit.PermissionRequest;
import android.webkit.SslErrorHandler;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebStorage;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Single-activity WebView client for a self-hosted Valari server.
 *
 * The Go server remains the source of truth for authentication, RBAC, scope,
 * approvals and evidence. This activity only provides a hardened Android shell
 * around the embedded console, with URL allowlisting to the configured origin,
 * file-upload support and a narrow blob-download bridge.
 */
public class MainActivity extends Activity {
    private static final String TAG = "Valari";
    private static final String PREFS = "valari";
    private static final String KEY_SERVER = "server_url";
    private static final String KEY_SELF_SIGNED = "allow_self_signed";
    private static final int REQ_FILE_CHOOSER = 1001;
    private static final int REQ_TERMUX_PERM = 1002;
    private static final int REQ_LEGACY_STORAGE_PERM = 1003;
    private static final String TERMUX_SETUP_COMMAND =
            "mkdir -p ~/.termux && (grep -q '^allow-external-apps *= *true' ~/.termux/termux.properties 2>/dev/null "
                    + "|| printf '\\nallow-external-apps=true\\n' >> ~/.termux/termux.properties); "
                    + "termux-reload-settings; termux-setup-storage";

    private SharedPreferences prefs;
    private WebView webView;
    private ProgressBar progress;
    private ScrollView errorScroll;
    private TextView errorTitle;
    private TextView errorDetail;
    private Button errorRetry;
    private Button errorSettings;
    private String serverUrl = "";
    private boolean allowSelfSigned = false;
    private Button errorLocal;
    private AlertDialog localDialog;
    private TextView localStatusView;
    private Button localOpenTermuxButton;
    private Button localCopySetupButton;
    private Button localGrantButton;
    private Button localRefreshButton;
    private Button localStartButton;
    private Button localStopButton;
    private Button localCopyPasswordButton;
    private Button localUseButton;
    private LocalBackendStatus lastLocalStatus;
    private boolean localBusy = false;
    private ValueCallback<Uri[]> filePathCallback;
    private boolean showingError = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        serverUrl = prefs.getString(KEY_SERVER, "");
        allowSelfSigned = prefs.getBoolean(KEY_SELF_SIGNED, false);

        setContentView(R.layout.activity_main);
        webView = findViewById(R.id.webview);
        progress = findViewById(R.id.progress);
        errorScroll = findViewById(R.id.error_scroll);
        errorTitle = findViewById(R.id.error_title);
        errorDetail = findViewById(R.id.error_detail);
        errorRetry = findViewById(R.id.error_retry);
        errorSettings = findViewById(R.id.error_settings);
        errorLocal = findViewById(R.id.error_local);

        ActionBar bar = getActionBar();
        if (bar != null) {
            bar.setTitle(R.string.app_name);
        }

        errorRetry.setOnClickListener(v -> {
            if (serverUrl.isEmpty()) {
                showServerDialog();
            } else {
                loadServer();
            }
        });
        errorSettings.setOnClickListener(v -> showServerDialog());
        errorLocal.setOnClickListener(v -> showLocalBackendDialog());

        configureWebView();

        if (serverUrl.isEmpty()) {
            showNoServer();
            showServerDialog();
        } else {
            loadServer();
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private void configureWebView() {
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(false);
        // Keep content access enabled so the Android file chooser can hand a
        // content:// document to a file input; scheme allowlisting still blocks
        // arbitrary file/content navigation from the page.
        s.setAllowContentAccess(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setMediaPlaybackRequiresUserGesture(true);
        s.setSaveFormData(false);
        s.setSupportMultipleWindows(false);
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        s.setUserAgentString(s.getUserAgentString() + " ValariAndroid/" + BuildConfig.VERSION_NAME);

        CookieManager cookies = CookieManager.getInstance();
        cookies.setAcceptCookie(true);
        cookies.setAcceptThirdPartyCookies(webView, false);

        webView.setBackgroundColor(getColor(R.color.bg));
        webView.addJavascriptInterface(new DownloadBridge(this), "ValariAndroid");
        webView.setWebViewClient(new ValariClient());
        webView.setWebChromeClient(new ValariChrome());
        webView.setDownloadListener((url, userAgent, contentDisposition, mimetype, contentLength) -> {
            // The embedded console downloads authenticated reports through fetch()
            // + blob URLs; those are handled by the injected bridge below.
            Log.d(TAG, "native download request ignored: " + url);
            Toast.makeText(this, R.string.download_unhandled, Toast.LENGTH_SHORT).show();
        });
    }

    private void loadServer() {
        if (serverUrl.isEmpty()) {
            showNoServer();
            showServerDialog();
            return;
        }
        try {
            serverUrl = ServerConfig.normalizeUrl(serverUrl);
        } catch (IllegalArgumentException e) {
            showNoServer();
            showServerDialog();
            return;
        }
        showingError = false;
        errorScroll.setVisibility(View.GONE);
        webView.setVisibility(View.VISIBLE);
        progress.setVisibility(View.VISIBLE);
        updateSubtitle();
        webView.loadUrl(serverUrl + "/");
    }

    private void updateSubtitle() {
        ActionBar bar = getActionBar();
        if (bar != null) {
            bar.setSubtitle(ServerConfig.hostLabel(serverUrl));
        }
    }

    private void showNoServer() {
        showingError = true;
        progress.setVisibility(View.GONE);
        errorTitle.setText(R.string.error_no_server_title);
        errorDetail.setText(R.string.welcome_detail);
        errorRetry.setText(R.string.connect);
        errorScroll.setVisibility(View.VISIBLE);
        errorScroll.scrollTo(0, 0);
        updateSubtitle();
    }

    private void showError(String title, String detail) {
        showingError = true;
        progress.setVisibility(View.GONE);
        errorTitle.setText(title);
        errorDetail.setText(detail);
        errorRetry.setText(R.string.retry);
        errorScroll.setVisibility(View.VISIBLE);
        errorScroll.scrollTo(0, 0);
    }

    private void showServerDialog() {
        View view = getLayoutInflater().inflate(R.layout.dialog_server, null);
        EditText input = view.findViewById(R.id.server_url_input);
        CheckBox allow = view.findViewById(R.id.allow_self_signed);
        input.setText(serverUrl);
        allow.setChecked(allowSelfSigned);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.server_dialog_title)
                .setView(view)
                .setPositiveButton(R.string.connect, null)
                .setNegativeButton(R.string.cancel, null)
                .setNeutralButton(R.string.menu_clear_data, null)
                .create();
        dialog.setOnShowListener(d -> {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                String normalized;
                try {
                    normalized = ServerConfig.normalizeUrl(input.getText().toString());
                } catch (IllegalArgumentException e) {
                    input.setError(e.getMessage());
                    input.requestFocus();
                    return;
                }
                boolean newAllow = allow.isChecked();
                prefs.edit()
                        .putString(KEY_SERVER, normalized)
                        .putBoolean(KEY_SELF_SIGNED, newAllow)
                        .apply();
                serverUrl = normalized;
                allowSelfSigned = newAllow;
                dialog.dismiss();
                loadServer();
            });
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
                if (serverUrl.isEmpty()) {
                    Toast.makeText(this, R.string.error_no_server_title, Toast.LENGTH_SHORT).show();
                    return;
                }
                confirmClearSiteData(() -> {
                    dialog.dismiss();
                    loadServer();
                });
            });
        });
        dialog.show();
        input.requestFocus();
    }

    private void confirmClearSiteData(Runnable onDone) {
        new AlertDialog.Builder(this)
                .setTitle(R.string.clear_data_title)
                .setMessage(R.string.clear_data_message)
                .setPositiveButton(R.string.clear_data_confirm, (d, w) -> {
                    clearSiteData();
                    if (onDone != null) {
                        onDone.run();
                    }
                })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private void clearSiteData() {
        try {
            WebStorage.getInstance().deleteAllData();
        } catch (Exception e) {
            Log.w(TAG, "deleteAllData", e);
        }
        CookieManager cookies = CookieManager.getInstance();
        cookies.removeAllCookies(null);
        cookies.flush();
        webView.clearCache(true);
        webView.clearHistory();
        webView.clearFormData();
        webView.evaluateJavascript("try{localStorage.clear();sessionStorage.clear();}catch(e){}", null);
        Toast.makeText(this, R.string.clear_data_confirm, Toast.LENGTH_SHORT).show();
    }

    private void openExternal(Uri uri) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, uri));
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, R.string.open_browser_unavailable, Toast.LENGTH_SHORT).show();
        }
    }

    private void showAbout() {
        String server = serverUrl.isEmpty() ? "(not configured)" : serverUrl;
        new AlertDialog.Builder(this)
                .setTitle(R.string.about_title)
                .setMessage(getString(R.string.about_message, BuildConfig.VERSION_NAME, server))
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.main, menu);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        int id = item.getItemId();
        if (id == R.id.action_reload) {
            if (serverUrl.isEmpty()) {
                showServerDialog();
            } else {
                loadServer();
            }
            return true;
        }
        if (id == R.id.action_server) {
            showServerDialog();
            return true;
        }
        if (id == R.id.action_local_backend) {
            showLocalBackendDialog();
            return true;
        }
        if (id == R.id.action_browser) {
            if (serverUrl.isEmpty()) {
                showServerDialog();
            } else {
                openExternal(Uri.parse(serverUrl));
            }
            return true;
        }
        if (id == R.id.action_clear) {
            confirmClearSiteData(() -> {
                if (serverUrl.isEmpty()) {
                    showNoServer();
                } else {
                    loadServer();
                }
            });
            return true;
        }
        if (id == R.id.action_about) {
            showAbout();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void showLocalBackendDialog() {
        if (localDialog != null && localDialog.isShowing()) {
            refreshLocalBackend(true);
            return;
        }
        View view = getLayoutInflater().inflate(R.layout.dialog_local_backend, null);
        localStatusView = view.findViewById(R.id.local_status);
        localOpenTermuxButton = view.findViewById(R.id.local_open_termux);
        localCopySetupButton = view.findViewById(R.id.local_copy_setup);
        localGrantButton = view.findViewById(R.id.local_grant);
        localRefreshButton = view.findViewById(R.id.local_refresh);
        localStartButton = view.findViewById(R.id.local_start);
        localStopButton = view.findViewById(R.id.local_stop);
        localCopyPasswordButton = view.findViewById(R.id.local_copy_password);
        localUseButton = view.findViewById(R.id.local_use);
        lastLocalStatus = null;
        localBusy = false;

        localOpenTermuxButton.setOnClickListener(v -> openTermux());
        localCopySetupButton.setOnClickListener(v -> copySetupCommand());
        localGrantButton.setOnClickListener(v -> requestTermuxPermission());
        localRefreshButton.setOnClickListener(v -> refreshLocalBackend(true));
        localStartButton.setOnClickListener(v -> startLocalBackend());
        localStopButton.setOnClickListener(v -> stopLocalBackend());
        localCopyPasswordButton.setOnClickListener(v -> copyLocalPassword());
        localUseButton.setOnClickListener(v -> useLocalServer());

        localDialog = new AlertDialog.Builder(this)
                .setTitle(R.string.local_backend_title)
                .setView(view)
                .setNegativeButton(R.string.close, null)
                .create();
        localDialog.setOnShowListener(d -> refreshLocalBackend(false));
        localDialog.setOnDismissListener(d -> {
            localDialog = null;
            localStatusView = null;
            localOpenTermuxButton = null;
            localCopySetupButton = null;
            localGrantButton = null;
            localRefreshButton = null;
            localStartButton = null;
            localStopButton = null;
            localCopyPasswordButton = null;
            localUseButton = null;
            lastLocalStatus = null;
            localBusy = false;
        });
        localDialog.show();
    }

    private void openTermux() {
        Intent launch = getPackageManager().getLaunchIntentForPackage(Termux.PACKAGE);
        if (launch != null) {
            try {
                startActivity(launch);
                return;
            } catch (ActivityNotFoundException ignored) {
                // fall through to the download page
            }
        }
        Toast.makeText(this, R.string.local_backend_open_termux_missing, Toast.LENGTH_SHORT).show();
        openExternal(Uri.parse("https://f-droid.org/en/packages/com.termux/"));
    }

    private void copyToClipboard(String label, String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(label, text));
        }
    }

    private void copySetupCommand() {
        copyToClipboard("Valari Termux setup", TERMUX_SETUP_COMMAND);
        Toast.makeText(this, R.string.local_backend_setup_copied, Toast.LENGTH_LONG).show();
    }

    private void requestTermuxPermission() {
        if (TermuxClient.hasPermission(this)) {
            Toast.makeText(this, R.string.local_backend_permission_granted, Toast.LENGTH_SHORT).show();
            refreshLocalBackend(true);
            return;
        }
        requestPermissions(new String[]{Termux.PERMISSION_RUN_COMMAND}, REQ_TERMUX_PERM);
    }

    private void renderLocalStatus(LocalBackendStatus status, String note) {
        if (localStatusView == null) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        if (note != null && !note.isEmpty()) {
            sb.append(note);
        }
        if (status != null) {
            if (sb.length() > 0) {
                sb.append("\n\n");
            }
            sb.append(status.summary(this));
            lastLocalStatus = status;
        } else if (sb.length() == 0) {
            sb.append(getString(R.string.local_backend_helper_error));
        }
        localStatusView.setText(sb.toString());
        if (localUseButton != null) {
            localUseButton.setEnabled(!localBusy && lastLocalStatus != null && lastLocalStatus.isRunning());
        }
        if (localCopyPasswordButton != null) {
            localCopyPasswordButton.setEnabled(!localBusy && lastLocalStatus != null
                    && !lastLocalStatus.adminPassword.isEmpty());
        }
    }

    private void setLocalBusy(boolean busy) {
        localBusy = busy;
        if (localStartButton != null) localStartButton.setEnabled(!busy);
        if (localStopButton != null) localStopButton.setEnabled(!busy);
        if (localRefreshButton != null) localRefreshButton.setEnabled(!busy);
        if (localCopySetupButton != null) localCopySetupButton.setEnabled(!busy);
        if (localGrantButton != null) localGrantButton.setEnabled(!busy);
        if (localOpenTermuxButton != null) localOpenTermuxButton.setEnabled(!busy);
        if (localUseButton != null) {
            localUseButton.setEnabled(!busy && lastLocalStatus != null && lastLocalStatus.isRunning());
        }
        if (localCopyPasswordButton != null) {
            localCopyPasswordButton.setEnabled(!busy && lastLocalStatus != null
                    && !lastLocalStatus.adminPassword.isEmpty());
        }
    }

    private void refreshLocalBackend(boolean showChecking) {
        if (localDialog == null || !localDialog.isShowing()) {
            return;
        }
        if (!TermuxClient.isInstalled(this)) {
            renderLocalStatus(null, getString(R.string.local_backend_no_termux));
            return;
        }
        if (!TermuxClient.hasPermission(this)) {
            renderLocalStatus(null, getString(R.string.local_backend_no_permission));
            return;
        }
        if (showChecking && localStatusView != null) {
            localStatusView.setText(R.string.local_backend_status_checking);
        }
        TermuxClient.run(this, "status", 20_000L, result -> {
            if (localDialog == null || !localDialog.isShowing()) {
                return;
            }
            if (!result.transportOk) {
                renderLocalStatus(null, result.detail);
                return;
            }
            if (result.status == null) {
                renderLocalStatus(null, result.detail.isEmpty()
                        ? getString(R.string.local_backend_helper_error) : result.detail);
                return;
            }
            renderLocalStatus(result.status, null);
        });
    }

    private void startLocalBackend() {
        if (localDialog == null || !localDialog.isShowing() || localBusy) {
            return;
        }
        if (!TermuxClient.isInstalled(this)) {
            renderLocalStatus(null, getString(R.string.local_backend_no_termux));
            return;
        }
        if (!TermuxClient.hasPermission(this)) {
            renderLocalStatus(null, getString(R.string.local_backend_no_permission));
            return;
        }
        setLocalBusy(true);
        if (localStatusView != null) {
            localStatusView.setText(R.string.local_backend_preparing);
        }
        final Context appContext = getApplicationContext();
        new Thread(() -> {
            LocalBackendExporter.Result exp = LocalBackendExporter.export(appContext);
            runOnUiThread(() -> {
                if (localDialog == null || !localDialog.isShowing()) {
                    setLocalBusy(false);
                    return;
                }
                if (!exp.ok) {
                    setLocalBusy(false);
                    if (exp.needsLegacyPermission) {
                        renderLocalStatus(null, getString(R.string.local_backend_storage_needed));
                        requestPermissions(new String[]{android.Manifest.permission.WRITE_EXTERNAL_STORAGE},
                                REQ_LEGACY_STORAGE_PERM);
                    } else {
                        renderLocalStatus(null, exp.detail);
                    }
                    return;
                }
                if (localStatusView != null) {
                    localStatusView.setText(R.string.local_backend_starting);
                }
                TermuxClient.run(MainActivity.this, "start", 300_000L, result -> {
                    if (localDialog == null || !localDialog.isShowing()) {
                        setLocalBusy(false);
                        return;
                    }
                    setLocalBusy(false);
                    if (!result.transportOk) {
                        renderLocalStatus(null, result.detail);
                        return;
                    }
                    if (result.status == null) {
                        renderLocalStatus(null, result.detail.isEmpty()
                                ? getString(R.string.local_backend_helper_error) : result.detail);
                        return;
                    }
                    String note = null;
                    if (result.exitCode == 0 && result.status.isRunning()) {
                        note = getString(R.string.local_backend_exported);
                    }
                    renderLocalStatus(result.status, note);
                });
            });
        }, "valari-backend-export").start();
    }

    private void stopLocalBackend() {
        if (localDialog == null || !localDialog.isShowing() || localBusy) {
            return;
        }
        if (!TermuxClient.isInstalled(this)) {
            renderLocalStatus(null, getString(R.string.local_backend_no_termux));
            return;
        }
        if (!TermuxClient.hasPermission(this)) {
            renderLocalStatus(null, getString(R.string.local_backend_no_permission));
            return;
        }
        setLocalBusy(true);
        if (localStatusView != null) {
            localStatusView.setText(R.string.local_backend_stopping);
        }
        TermuxClient.run(this, "stop", 60_000L, result -> {
            if (localDialog == null || !localDialog.isShowing()) {
                setLocalBusy(false);
                return;
            }
            setLocalBusy(false);
            if (!result.transportOk) {
                renderLocalStatus(null, result.detail);
                return;
            }
            if (result.status == null) {
                renderLocalStatus(null, result.detail.isEmpty()
                        ? getString(R.string.local_backend_helper_error) : result.detail);
                return;
            }
            renderLocalStatus(result.status, null);
        });
    }

    private void copyLocalPassword() {
        if (lastLocalStatus == null || lastLocalStatus.adminPassword.isEmpty()) {
            Toast.makeText(this, R.string.local_backend_no_password, Toast.LENGTH_SHORT).show();
            return;
        }
        copyToClipboard("Valari admin password", lastLocalStatus.adminPassword);
        Toast.makeText(this, R.string.local_backend_password_copied, Toast.LENGTH_SHORT).show();
    }

    private void useLocalServer() {
        if (lastLocalStatus == null || !lastLocalStatus.isRunning() || lastLocalStatus.url.isEmpty()) {
            return;
        }
        String normalized;
        try {
            normalized = ServerConfig.normalizeUrl(lastLocalStatus.url);
        } catch (IllegalArgumentException e) {
            renderLocalStatus(lastLocalStatus, e.getMessage());
            return;
        }
        prefs.edit().putString(KEY_SERVER, normalized).apply();
        serverUrl = normalized;
        if (localDialog != null) {
            localDialog.dismiss();
        }
        loadServer();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_TERMUX_PERM) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                Toast.makeText(this, R.string.local_backend_permission_granted, Toast.LENGTH_SHORT).show();
                refreshLocalBackend(true);
            } else {
                Toast.makeText(this, R.string.local_backend_permission_denied, Toast.LENGTH_LONG).show();
                if (localDialog != null && localDialog.isShowing()) {
                    renderLocalStatus(null, getString(R.string.local_backend_no_permission));
                }
            }
            return;
        }
        if (requestCode == REQ_LEGACY_STORAGE_PERM) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startLocalBackend();
            } else {
                Toast.makeText(this, R.string.local_backend_storage_needed, Toast.LENGTH_LONG).show();
            }
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (webView != null && !showingError && webView.canGoBack()) {
            webView.goBack();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onPause() {
        if (webView != null) {
            webView.onPause();
        }
        CookieManager.getInstance().flush();
        super.onPause();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (webView != null) {
            webView.onResume();
        }
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.loadUrl("about:blank");
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_FILE_CHOOSER) {
            return;
        }
        if (filePathCallback == null) {
            return;
        }
        Uri[] results = null;
        if (resultCode == RESULT_OK && data != null) {
            ClipData clip = data.getClipData();
            if (clip != null && clip.getItemCount() > 0) {
                List<Uri> uris = new ArrayList<>();
                for (int i = 0; i < clip.getItemCount(); i++) {
                    Uri uri = clip.getItemAt(i).getUri();
                    if (uri != null) {
                        uris.add(uri);
                    }
                }
                if (!uris.isEmpty()) {
                    results = uris.toArray(new Uri[0]);
                }
            } else if (data.getData() != null) {
                results = new Uri[]{data.getData()};
            }
        }
        filePathCallback.onReceiveValue(results);
        filePathCallback = null;
    }

    private final class ValariClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return handleNavigation(request.getUrl(), request.isForMainFrame());
        }

        @Override
        @SuppressWarnings("deprecation")
        public boolean shouldOverrideUrlLoading(WebView view, String url) {
            return handleNavigation(Uri.parse(url), true);
        }

        private boolean handleNavigation(Uri uri, boolean mainFrame) {
            if (uri == null) {
                return true;
            }
            String scheme = uri.getScheme();
            if (scheme == null) {
                return true;
            }
            String lower = scheme.toLowerCase(Locale.ROOT);
            if (lower.equals("http") || lower.equals("https")) {
                if (ServerConfig.isSameOrigin(serverUrl, uri.toString())) {
                    return false;
                }
                if (mainFrame) {
                    openExternal(uri);
                }
                return true;
            }
            if (lower.equals("about") || lower.equals("blob") || lower.equals("data")) {
                return false;
            }
            if (mainFrame && (lower.equals("mailto") || lower.equals("tel"))) {
                openExternal(uri);
                return true;
            }
            // Block file:, content:, intent:, javascript: and any other scheme.
            return true;
        }

        @Override
        public void onPageStarted(WebView view, String url, android.graphics.Bitmap favicon) {
            super.onPageStarted(view, url, favicon);
            if (showingError) {
                showingError = false;
                errorScroll.setVisibility(View.GONE);
            }
            progress.setVisibility(View.VISIBLE);
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            super.onPageFinished(view, url);
            progress.setVisibility(View.GONE);
            CookieManager.getInstance().flush();
            injectDownloadBridge(view);
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
            super.onReceivedError(view, request, error);
            if (request == null || !request.isForMainFrame()) {
                return;
            }
            String description = error != null && error.getDescription() != null
                    ? String.valueOf(error.getDescription())
                    : "Network error";
            showError(getString(R.string.error_title),
                    description + "\n\n" + ServerConfig.hostLabel(serverUrl)
                            + "\n\nCheck that the Valari server is running and reachable from this device.");
        }

        @Override
        public void onReceivedHttpError(WebView view, WebResourceRequest request, WebResourceResponse errorResponse) {
            super.onReceivedHttpError(view, request, errorResponse);
            if (request == null || !request.isForMainFrame() || errorResponse == null) {
                return;
            }
            if (errorResponse.getStatusCode() >= 400) {
                showError(getString(R.string.error_title),
                        getString(R.string.error_http_detail, errorResponse.getStatusCode()));
            }
        }

        @Override
        @SuppressLint("WebViewClientOnReceivedSslError")
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            if (allowSelfSigned) {
                Log.w(TAG, "proceeding with unverified TLS certificate (user opt-in)");
                handler.proceed();
                return;
            }
            handler.cancel();
            showError(getString(R.string.error_tls_title), getString(R.string.error_tls_detail));
        }
    }

    private final class ValariChrome extends WebChromeClient {
        @Override
        public void onProgressChanged(WebView view, int newProgress) {
            super.onProgressChanged(view, newProgress);
            if (newProgress >= 100) {
                progress.setVisibility(View.GONE);
            } else {
                progress.setVisibility(View.VISIBLE);
                progress.setProgress(newProgress);
            }
        }

        @Override
        public boolean onShowFileChooser(WebView webView, ValueCallback<Uri[]> callback, FileChooserParams params) {
            if (filePathCallback != null) {
                filePathCallback.onReceiveValue(null);
            }
            filePathCallback = callback;
            Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            String type = "*/*";
            if (params != null) {
                String[] accepts = params.getAcceptTypes();
                if (accepts != null && accepts.length > 0 && accepts[0] != null) {
                    String candidate = accepts[0].trim();
                    if (candidate.contains("/")) {
                        type = candidate;
                    }
                }
                if (params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) {
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                }
            }
            intent.setType(type);
            try {
                startActivityForResult(Intent.createChooser(intent, getString(R.string.choose_file)), REQ_FILE_CHOOSER);
                return true;
            } catch (ActivityNotFoundException e) {
                filePathCallback = null;
                callback.onReceiveValue(null);
                return false;
            }
        }

        @Override
        public boolean onConsoleMessage(ConsoleMessage consoleMessage) {
            if (consoleMessage != null) {
                Log.d(TAG, "console: " + consoleMessage.message() + " @"
                        + consoleMessage.sourceId() + ":" + consoleMessage.lineNumber());
            }
            return true;
        }

        @Override
        public void onPermissionRequest(PermissionRequest request) {
            if (request != null) {
                request.deny();
            }
        }
    }

    /**
     * Intercepts authenticated blob downloads from the Valari console
     * (downloadFile() creates an <a download> for a blob URL) and hands the
     * bytes to the native save bridge. Runs only in the configured origin's
     * page; all other downloads are ignored.
     */
    private void injectDownloadBridge(WebView view) {
        if (serverUrl.isEmpty() || !ServerConfig.isSameOrigin(serverUrl, view.getUrl())) {
            return;
        }
        view.evaluateJavascript(BRIDGE_JS, null);
    }

    private static final String BRIDGE_JS = "(function(){"
            + "if(window.__valariAndroidBridge){return;}"
            + "window.__valariAndroidBridge=true;"
            + "function save(url,name){"
            + "fetch(url).then(function(r){return r.blob();}).then(function(blob){"
            + "var fr=new FileReader();"
            + "fr.onloadend=function(){"
            + "var s=String(fr.result||'');var i=s.indexOf(',');"
            + "if(window.ValariAndroid&&window.ValariAndroid.saveBase64){"
            + "window.ValariAndroid.saveBase64(name||'valari-download',blob.type||'application/octet-stream',i>=0?s.substring(i+1):'');"
            + "}else if(window.ValariAndroid&&window.ValariAndroid.toast){window.ValariAndroid.toast('Download bridge unavailable');}"
            + "};fr.readAsDataURL(blob);"
            + "}).catch(function(e){if(window.ValariAndroid&&window.ValariAndroid.toast){window.ValariAndroid.toast('Download failed: '+e);}});"
            + "}"
            + "document.addEventListener('click',function(ev){"
            + "var el=ev.target;while(el&&el!==document&&!(el.tagName==='A')){el=el.parentElement;}"
            + "if(!el||el.tagName!=='A'){return;}"
            + "var href=el.getAttribute('href')||'';"
            + "if(el.hasAttribute('download')&&href.indexOf('blob:')===0){"
            + "ev.preventDefault();ev.stopPropagation();"
            + "save(href,el.getAttribute('download')||'valari-download');"
            + "}"
            + "},true);"
            + "})();";
}
