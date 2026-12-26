package dev.pyxis.app

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.enableEdgeToEdge
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * Pyxis Android host activity.
 *
 * Security hardening:
 * - Extends [FlutterFragmentActivity] as required by `androidx.biometric.BiometricPrompt`.
 * - Sets [WindowManager.LayoutParams.FLAG_SECURE] before `super.onCreate` so Android
 *   blanks screenshots, screen recordings, non-secure casts, and the recent-apps preview.
 * - Captures share-sheet intents (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`) into
 *   memory-only [SharedInbox] on cold start and `onNewIntent` (`singleTask`).
 * - Registers [PyxisAndroidHost] directly with Rust (`libpyxis_ffi.so`) via JNI so
 *   biometric keystore secrets and SAF file descriptors never pass through Dart.
 */
class MainActivity : FlutterFragmentActivity() {
  private lateinit var pyxisPlugin: PyxisPlugin
  private lateinit var quickUnlockPlugin: QuickUnlockPlugin
  private var platformChannel: MethodChannel? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    window.setFlags(
      WindowManager.LayoutParams.FLAG_SECURE,
      WindowManager.LayoutParams.FLAG_SECURE,
    )
    // Register ActivityResultLaunchers before STARTED (AndroidX requirement).
    pyxisPlugin = PyxisPlugin(this)
    quickUnlockPlugin = QuickUnlockPlugin(this)

    super.onCreate(savedInstanceState)

    // Not again after a rotation or a restore (the same share).
    if (savedInstanceState == null) {
      SharedInbox.accept(intent, packageName)
    }

    PyxisBridge.registerHost(PyxisAndroidHost(this, pyxisPlugin, quickUnlockPlugin))
  }

  override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
    super.configureFlutterEngine(flutterEngine)
    val channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "dev.pyxis.app/platform")
    channel.setMethodCallHandler { call, result ->
      when (call.method) {
        "getAppFilesDir" -> result.success(filesDir.absolutePath)
        "keepScreenOn" -> {
          // Not the window's flag: the video player sets and clears that one.
          window.decorView.keepScreenOn = call.arguments == true
          result.success(null)
        }
        else -> result.notImplemented()
      }
    }
    platformChannel = channel
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    val before = SharedInbox.count()
    SharedInbox.accept(intent, packageName)
    if (SharedInbox.count() > before) {
      platformChannel?.invokeMethod("onShareReceived", null)
    }
  }
}
