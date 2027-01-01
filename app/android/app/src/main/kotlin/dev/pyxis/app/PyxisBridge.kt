package dev.pyxis.app

import android.content.ContentResolver
import android.net.Uri
import androidx.annotation.Keep
import androidx.fragment.app.FragmentActivity
import org.json.JSONObject

/**
 * Loads `libpyxis_ffi.so` and registers [PyxisAndroidHost] with Rust's JNI bridge
 * (`crates/pyxis-ffi/src/android_jni.rs`).
 */
@Keep
object PyxisBridge {
  @Volatile
  private var loaded = false

  @Synchronized
  fun registerHost(host: PyxisAndroidHost) {
    if (!loaded) {
      System.loadLibrary("pyxis_ffi")
      loaded = true
    }
    nativeRegisterHost(host)
  }

  @JvmStatic
  private external fun nativeRegisterHost(host: PyxisAndroidHost)

  @JvmStatic
  external fun nativeReadVideoThumb(
    handle: Long,
    offset: Long,
    buf: ByteArray,
    dstOffset: Int,
    len: Int,
  ): Int

  @JvmStatic
  external fun nativeIsVideoThumbCancelled(handle: Long): Boolean
}

/**
 * Direct JNI host invoked by Rust worker threads (`crates/pyxis-ffi/src/android_jni.rs`).
 *
 * Security boundary:
 * - Quick-unlock secrets stay strictly between Rust and Android Keystore via [callQuick];
 *   they never cross into the Dart VM.
 * - Remote transport credentials stay strictly between Rust and Android Keystore via
 *   [callRemoteCreds]; they never cross into the Dart VM.
 * - SAF `content://` files detach a raw Unix FD via [openContentFd]; file plaintext
 *   never passes through Kotlin or Dart byte arrays.
 * - Video thumbnail extraction via [extractVideoThumb] streams decrypted ranges
 *   strictly in RAM via [VideoThumbPlugin] and never writes plaintext to disk.
 */
@Keep
class PyxisAndroidHost(
  private val activity: FragmentActivity,
  private val pyxisPlugin: PyxisPlugin,
  private val quickUnlockPlugin: QuickUnlockPlugin,
  private val remoteCredsPlugin: RemoteCredsPlugin,
  private val videoThumbPlugin: VideoThumbPlugin,
) {
  @Keep
  @Suppress("unused") // Called from Rust JNI
  fun callPlugin(command: String, argsJson: String): String {
    val args = try {
      JSONObject(argsJson)
    } catch (_: Exception) {
      JSONObject()
    }
    return try {
      pyxisPlugin.dispatch(command, args).toString()
    } catch (_: Exception) {
      JSONObject().put("error", "failed").toString()
    }
  }

  @Keep
  @Suppress("unused") // Called from Rust JNI
  fun callQuick(command: String, argsJson: String): String {
    val args = try {
      JSONObject(argsJson)
    } catch (_: Exception) {
      JSONObject()
    }
    return try {
      quickUnlockPlugin.dispatch(command, args).toString()
    } catch (_: Exception) {
      JSONObject().put("error", "unavailable").toString()
    }
  }

  @Keep
  @Suppress("unused") // Called from Rust JNI
  fun callRemoteCreds(command: String, argsJson: String): String {
    val args = try {
      JSONObject(argsJson)
    } catch (_: Exception) {
      JSONObject()
    }
    return try {
      remoteCredsPlugin.dispatch(command, args).toString()
    } catch (_: Exception) {
      JSONObject().put("error", "unavailable").toString()
    }
  }

  @Keep
  @Suppress("unused") // Called from Rust JNI
  fun openContentFd(uriText: String, mode: String): Int {
    if (mode != "r" && mode != "wt") return -1
    return try {
      val uri = Uri.parse(uriText)
      if (uri.scheme != ContentResolver.SCHEME_CONTENT) return -1
      val pfd = activity.contentResolver.openFileDescriptor(uri, mode) ?: return -1
      pfd.detachFd()
    } catch (_: Exception) {
      -1
    }
  }

  @Keep
  @Suppress("unused") // Called from Rust JNI
  fun extractVideoThumb(streamHandle: Long, size: Long): ByteArray? = try {
    videoThumbPlugin.extractVideoThumb(streamHandle, size)
  } catch (_: Throwable) {
    null
  }
}
