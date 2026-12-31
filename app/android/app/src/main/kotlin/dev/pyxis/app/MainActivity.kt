package dev.pyxis.app

import android.app.UiModeManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.enableEdgeToEdge
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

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
 *   biometric keystore secrets, remote transport credentials, and SAF file descriptors
 *   never pass through Dart.
 * - Watches removable USB media eject broadcasts via [UsbStoragePlugin] so Android TV
 *   immediately locks an active USB vault when a drive is pulled.
 */
class MainActivity : FlutterFragmentActivity() {
  private lateinit var pyxisPlugin: PyxisPlugin
  private lateinit var quickUnlockPlugin: QuickUnlockPlugin
  private lateinit var remoteCredsPlugin: RemoteCredsPlugin
  private lateinit var videoThumbPlugin: VideoThumbPlugin
  private lateinit var usbStoragePlugin: UsbStoragePlugin
  private val usbExecutor = Executors.newSingleThreadExecutor()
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
    remoteCredsPlugin = RemoteCredsPlugin(this)
    videoThumbPlugin = VideoThumbPlugin()
    usbStoragePlugin = UsbStoragePlugin(this)

    super.onCreate(savedInstanceState)

    // Not again after a rotation or a restore (the same share).
    if (savedInstanceState == null) {
      SharedInbox.accept(intent, packageName)
    }

    PyxisBridge.registerHost(
      PyxisAndroidHost(this, pyxisPlugin, quickUnlockPlugin, remoteCredsPlugin, videoThumbPlugin),
    )
    usbStoragePlugin.registerEjectReceiver { path ->
      runOnUiThread { platformChannel?.invokeMethod("onUsbEjected", path) }
    }
  }

  override fun onDestroy() {
    usbStoragePlugin.unregisterEjectReceiver()
    usbExecutor.shutdownNow()
    super.onDestroy()
  }

  private fun isAndroidTvDevice(): Boolean {
    val uiMode = getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
    val isTvMode = uiMode?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
    val hasLeanback = packageManager.hasSystemFeature(PackageManager.FEATURE_LEANBACK)
    return isTvMode || hasLeanback
  }

  override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
    super.configureFlutterEngine(flutterEngine)
    val channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "dev.pyxis.app/platform")
    channel.setMethodCallHandler { call, result ->
      when (call.method) {
        "getAppFilesDir" -> result.success(filesDir.absolutePath)
        "isAndroidTv" -> result.success(isAndroidTvDevice())
        "keepScreenOn" -> {
          // Not the window's flag: the video player sets and clears that one.
          window.decorView.keepScreenOn = call.arguments == true
          result.success(null)
        }
        "askForUsbAccess" -> result.success(pyxisPlugin.askForFiles())
        "listUsbVaults" -> usbExecutor.execute {
          val vaults = try {
            usbStoragePlugin.listUsbVaults()
          } catch (_: Exception) {
            emptyList()
          }
          runOnUiThread { result.success(vaults) }
        }
        "listUsbKeyfiles" -> usbExecutor.execute {
          val keyfiles = try {
            usbStoragePlugin.listUsbKeyfiles()
          } catch (_: Exception) {
            emptyList()
          }
          runOnUiThread { result.success(keyfiles) }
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
