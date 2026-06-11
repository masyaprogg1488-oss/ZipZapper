# Keep WebView JS interface methods (must not be obfuscated)
-keepclassmembers class com.zipzapper.app.MainActivity$JsBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class com.zipzapper.app.MainActivity$NativeBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
