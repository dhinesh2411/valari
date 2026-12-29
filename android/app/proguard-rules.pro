# Keep the JavaScript bridge callable from the WebView after shrinking.
-keepclassmembers class com.dhinesh2411.valari.DownloadBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class com.dhinesh2411.valari.MainActivity$DownloadBridge {
    @android.webkit.JavascriptInterface <methods>;
}
