# Keep Kotlin JNI bridge classes and methods invoked by name from Rust
# (`crates/pyxis-ffi/src/android_jni.rs`) so R8/ProGuard release minification
# never strips or renames them.
-keep class dev.pyxis.app.PyxisBridge { *; }
-keep class dev.pyxis.app.PyxisAndroidHost { *; }
