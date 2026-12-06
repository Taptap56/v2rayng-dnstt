# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# v6 (from v4): keep the TProxyService JNI bridge.
# libhev-socks5-tunnel.so calls TProxyIsRunning() and
# TProxyGetStats() via JNI, and no Kotlin code calls them — R8
# removed both in v3 (dex: 2x -> 0x) and the daemon crashed on
# connect with NoSuchMethodError (TProxyService.<clinit> /
# CoreVpnService.runTun2socks). Keep the whole class so all
# four native methods survive R8.
-keep class com.v2ray.ang.service.TProxyService { *; }