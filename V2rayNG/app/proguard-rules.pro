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

# v7-fix1: keep the Gson model classes.
# R8 full mode (default since AGP 8.0) removes the no-args
# constructor of a class that is only ever instantiated through
# reflection and marks the class abstract. Gson then refuses to
# deserialize it: "Abstract classes can't be instantiated!
# Adjust the R8 configuration..." (v7 phone report 2026-12-06:
# config build failed on import and on start with
# "Class name: ek4"). All Gson-deserialized model classes live
# under com.v2ray.ang.dto (V2rayConfig + nested beans,
# ProfileItem, RulesetItem, SubscriptionItem, ...), so keep the
# whole package with members and constructors. Signature is
# needed for Gson generic type resolution (List<...>/Map<...>).
# See https://github.com/google/gson/blob/main/Troubleshooting.md#r8-abstract-class
-keepattributes Signature
-keepattributes *Annotation*
-keep class com.v2ray.ang.dto.** { *; }