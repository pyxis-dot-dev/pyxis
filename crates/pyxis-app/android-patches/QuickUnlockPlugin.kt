package dev.pyxis.app

// Quick unlock with biometrics: the Android Keystore + BiometricPrompt part
// (a minimal Tauri mobile plugin in the app module). Copied into gen/android
// by apply-android-patches.sh; registered from Rust (src/quick/android.rs).
//
// It ENFORCES the biometric check through the Keystore and decides nothing
// else: every rule about WHEN quick unlock may be used is in Rust
// (src/quick/policy.rs), checked before Rust ever calls quickOpen. A plain
// "the finger matched" result is never used: the key only works inside a
// CryptoObject-bound prompt, so a match is what lets the hardware decrypt.
//
//   quickDevice     can this phone do it now (Android 9+, BIOMETRIC_STRONG
//                   enrolled, a screen lock), plus Settings.Global.BOOT_COUNT
//   quickCreateKey  a new AES-256-GCM key: StrongBox if possible, else TEE;
//                   per-use BIOMETRIC_STRONG auth (no device-credential
//                   fallback), invalidated by new enrollments, unlocked
//                   device required; never exportable. Answers where it
//                   lives; a software-only key is deleted and refused.
//   quickSeal       prompt, then encrypt the 32-byte secret (with AAD)
//   quickOpen       prompt (cancelled after maxFailures non-matching tries),
//                   then decrypt; answers the failure count every time
//   quickDelete     delete one key
//   quickPurge      delete every pyxis-quick-* key not in `keep`
//   quickMac        HMAC-SHA256 under a separate non-exportable key (no
//                   user check needed): authenticates Rust's state file
//
// Errors are short codes (never exception text: it can name keys or paths).
// Byte arrays holding a secret are wiped after use.

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.Arrays
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class QuickArgs {
  var alias: String = ""
  var aad: String = ""
  var iv: String = ""
  var sealed: String = ""
  var secret: String = ""
  var maxFailures: Int = 0
  var keep: Array<String> = arrayOf()
  var data: String = ""
}

@TauriPlugin
class QuickUnlockPlugin(private val activity: Activity) : Plugin(activity) {
  private companion object {
    const val STORE = "AndroidKeyStore"
    const val PREFIX = "pyxis-quick-"
    const val STATE_KEY = "pyxis-quick-state"
    val ALIAS = Regex("^pyxis-quick-[0-9a-f]{32}$")
  }

  private fun keyStore(): KeyStore = KeyStore.getInstance(STORE).apply { load(null) }

  private fun reply(error: String = ""): JSObject {
    val out = JSObject()
    out.put("error", error)
    return out
  }

  private fun hex(bytes: ByteArray): String {
    val digits = "0123456789abcdef"
    val out = StringBuilder(bytes.size * 2)
    for (b in bytes) {
      val v = b.toInt() and 0xff
      out.append(digits[v ushr 4]).append(digits[v and 0x0f])
    }
    return out.toString()
  }

  private fun unhex(text: String): ByteArray? {
    if (text.length % 2 != 0) return null
    val out = ByteArray(text.length / 2)
    for (i in out.indices) {
      val hi = Character.digit(text[2 * i], 16)
      val lo = Character.digit(text[2 * i + 1], 16)
      if (hi < 0 || lo < 0) return null
      out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
  }

  private fun deviceStatus(): String {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return "too-old"
    val keyguard = activity.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    if (!keyguard.isDeviceSecure) return "no-screen-lock"
    return when (BiometricManager.from(activity).canAuthenticate(BIOMETRIC_STRONG)) {
      BiometricManager.BIOMETRIC_SUCCESS -> "ok"
      BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "no-hardware"
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "none-enrolled"
      BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> "hw-unavailable"
      BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> "security-update"
      else -> "unavailable"
    }
  }

  @Command
  fun quickDevice(invoke: Invoke) {
    val out = reply()
    out.put("status", try { deviceStatus() } catch (ex: Exception) { "unavailable" })
    val boots = try {
      Settings.Global.getInt(activity.contentResolver, Settings.Global.BOOT_COUNT, -1)
    } catch (ex: Exception) {
      -1
    }
    out.put("bootCount", boots)
    invoke.resolve(out)
  }

  private fun spec(alias: String, strongBox: Boolean): KeyGenParameterSpec {
    val b = KeyGenParameterSpec.Builder(
      alias,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setKeySize(256)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setRandomizedEncryptionRequired(true)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(true)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      // 0 = every use needs its own authentication; strong biometrics ONLY
      // (no PIN/pattern fallback).
      b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    } else {
      // Android 9/10: -1 = per use, and per-use keys accept biometrics only.
      @Suppress("DEPRECATION")
      b.setUserAuthenticationValidityDurationSeconds(-1)
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      b.setUnlockedDeviceRequired(true)
      if (strongBox) b.setIsStrongBoxBacked(true)
    }
    return b.build()
  }

  /** "strongbox", "tee" or "software" (or "unknown"). */
  private fun levelOf(key: SecretKey): String {
    val factory = SecretKeyFactory.getInstance(key.algorithm, STORE)
    val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
    if (!info.isUserAuthenticationRequired || !info.isInvalidatedByBiometricEnrollment) {
      return "software" // not what was asked for: refuse
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      return when (info.securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
        else -> "software"
      }
    }
    @Suppress("DEPRECATION")
    return if (info.isInsideSecureHardware) "tee" else "software"
  }

  @Command
  fun quickCreateKey(invoke: Invoke) {
    val out = reply()
    try {
      val args = invoke.parseArgs(QuickArgs::class.java)
      if (!ALIAS.matches(args.alias)) throw IllegalArgumentException()
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
        invoke.resolve(reply("too-old"))
        return
      }
      keyStore().deleteEntry(args.alias)
      val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
      val hasStrongBox =
        activity.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
      val key = try {
        generator.init(spec(args.alias, hasStrongBox))
        generator.generateKey()
      } catch (ex: StrongBoxUnavailableException) {
        generator.init(spec(args.alias, false))
        generator.generateKey()
      }
      val level = levelOf(key)
      if (level != "strongbox" && level != "tee") {
        keyStore().deleteEntry(args.alias)
        out.put("error", "insecure")
      }
      out.put("level", level)
    } catch (ex: Exception) {
      out.put("error", "unavailable")
    }
    invoke.resolve(out)
  }

  private fun loadKey(alias: String): SecretKey? =
    keyStore().getKey(alias, null) as? SecretKey

  /**
   * Shows BiometricPrompt bound to [cipher]. [done] gets the authenticated
   * cipher, or null with an error code. Resolves exactly once.
   */
  private fun prompt(
    invoke: Invoke,
    cipher: Cipher,
    title: String,
    subtitle: String,
    maxFailures: Int,
    done: (Cipher?, String, Int) -> Unit,
  ) {
    val host = activity as? FragmentActivity
    if (host == null) {
      done(null, "unavailable", 0)
      return
    }
    host.runOnUiThread {
      var finished = false
      var failures = 0
      var stoppedForFailures = false
      lateinit var biometric: BiometricPrompt
      val callback = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          if (finished) return
          finished = true
          val c = result.cryptoObject?.cipher
          if (c == null) done(null, "failed", failures) else done(c, "", failures)
        }

        override fun onAuthenticationFailed() {
          failures += 1
          if (maxFailures in 1..failures && !finished) {
            stoppedForFailures = true
            biometric.cancelAuthentication()
          }
        }

        override fun onAuthenticationError(code: Int, message: CharSequence) {
          if (finished) return
          finished = true
          val error = when (code) {
            BiometricPrompt.ERROR_LOCKOUT, BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "lockout"
            BiometricPrompt.ERROR_NEGATIVE_BUTTON, BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_TIMEOUT -> if (stoppedForFailures) "failed" else "cancelled"
            BiometricPrompt.ERROR_CANCELED -> if (stoppedForFailures) "failed" else "cancelled"
            else -> "unavailable"
          }
          done(null, error, failures)
        }
      }
      biometric = BiometricPrompt(host, ContextCompat.getMainExecutor(activity), callback)
      val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setNegativeButtonText("Use password")
        .setAllowedAuthenticators(BIOMETRIC_STRONG)
        .setConfirmationRequired(false)
        .build()
      try {
        biometric.authenticate(info, BiometricPrompt.CryptoObject(cipher))
      } catch (ex: Exception) {
        if (!finished) {
          finished = true
          done(null, "unavailable", 0)
        }
      }
    }
  }

  private fun initError(ex: Exception): String = when (ex) {
    is KeyPermanentlyInvalidatedException -> "invalidated"
    is UnrecoverableKeyException -> "invalidated"
    is IllegalArgumentException -> "unavailable"
    else -> "unavailable"
  }

  @Command
  fun quickSeal(invoke: Invoke) {
    val args = try { invoke.parseArgs(QuickArgs::class.java) } catch (ex: Exception) { null }
    val secret = args?.let { unhex(it.secret) }
    val aad = args?.let { unhex(it.aad) }
    if (args == null || !ALIAS.matches(args.alias) || secret == null || secret.size != 32 || aad == null) {
      secret?.let { Arrays.fill(it, 0) }
      invoke.resolve(reply("unavailable"))
      return
    }
    val cipher = try {
      val key = loadKey(args.alias) ?: throw UnrecoverableKeyException()
      Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
    } catch (ex: Exception) {
      Arrays.fill(secret, 0)
      invoke.resolve(reply(initError(ex)))
      return
    }
    prompt(invoke, cipher, "Turn on quick unlock", "Confirm with your fingerprint", 0) { c, error, failures ->
      val out = reply(error)
      out.put("failures", failures)
      if (c != null) {
        try {
          c.updateAAD(aad)
          val sealed = c.doFinal(secret)
          out.put("iv", hex(c.iv))
          out.put("sealed", hex(sealed))
        } catch (ex: Exception) {
          out.put("error", "failed")
        }
      }
      Arrays.fill(secret, 0)
      invoke.resolve(out)
    }
  }

  @Command
  fun quickOpen(invoke: Invoke) {
    val args = try { invoke.parseArgs(QuickArgs::class.java) } catch (ex: Exception) { null }
    val iv = args?.let { unhex(it.iv) }
    val sealed = args?.let { unhex(it.sealed) }
    val aad = args?.let { unhex(it.aad) }
    if (args == null || !ALIAS.matches(args.alias) || iv == null || iv.size != 12 ||
      sealed == null || sealed.size != 48 || aad == null || args.maxFailures < 1
    ) {
      invoke.resolve(reply("unavailable"))
      return
    }
    val cipher = try {
      val key = loadKey(args.alias) ?: throw UnrecoverableKeyException()
      Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
      }
    } catch (ex: Exception) {
      invoke.resolve(reply(initError(ex)))
      return
    }
    prompt(invoke, cipher, "Unlock Pyxis", "Quick unlock with your fingerprint", args.maxFailures) { c, error, failures ->
      val out = reply(error)
      out.put("failures", failures)
      if (c != null) {
        try {
          c.updateAAD(aad)
          val secret = c.doFinal(sealed)
          out.put("secret", hex(secret))
          Arrays.fill(secret, 0)
        } catch (ex: AEADBadTagException) {
          out.put("error", "damaged")
        } catch (ex: Exception) {
          out.put("error", "failed")
        }
      }
      invoke.resolve(out)
    }
  }

  @Command
  fun quickDelete(invoke: Invoke) {
    try {
      val alias = invoke.parseArgs(QuickArgs::class.java).alias
      if (ALIAS.matches(alias)) keyStore().deleteEntry(alias)
    } catch (ex: Exception) {
      // Nothing to delete, or the Keystore is unavailable: same answer.
    }
    invoke.resolve(reply())
  }

  @Command
  fun quickPurge(invoke: Invoke) {
    try {
      val keep = invoke.parseArgs(QuickArgs::class.java).keep.toSet()
      val store = keyStore()
      for (alias in store.aliases().toList()) {
        if (ALIAS.matches(alias) && alias !in keep) store.deleteEntry(alias)
      }
    } catch (ex: Exception) {
      // Best effort.
    }
    invoke.resolve(reply())
  }

  private fun stateKey(): SecretKey {
    (keyStore().getKey(STATE_KEY, null) as? SecretKey)?.let { return it }
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, STORE)
    generator.init(
      KeyGenParameterSpec.Builder(STATE_KEY, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
        .build(),
    )
    return generator.generateKey()
  }

  @Command
  fun quickMac(invoke: Invoke) {
    val out = reply()
    try {
      val data = unhex(invoke.parseArgs(QuickArgs::class.java).data) ?: throw IllegalArgumentException()
      val mac = Mac.getInstance("HmacSHA256")
      mac.init(stateKey())
      out.put("mac", hex(mac.doFinal(data)))
    } catch (ex: Exception) {
      out.put("error", "unavailable")
    }
    invoke.resolve(out)
  }
}
