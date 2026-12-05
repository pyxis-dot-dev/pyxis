package dev.pyxis.app

// Quick unlock with biometrics: the Android Keystore + BiometricPrompt part.
//
// It ENFORCES the biometric check through the Keystore and decides nothing
// else: every rule about WHEN quick unlock may be used is in Rust
// (`pyxis-service/src/quick/policy.rs`), checked before Rust ever calls quickOpen.
// A plain "the finger matched" result is never used: the key only works inside a
// CryptoObject-bound prompt, so a match is what lets the hardware decrypt.
//
// Errors are short codes (never exception text: it can name keys or paths).
// Byte arrays holding a secret are wiped after use.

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
import org.json.JSONObject
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.Arrays
import java.util.concurrent.CompletableFuture
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

class QuickUnlockPlugin(private val activity: FragmentActivity) {
  private companion object {
    const val STORE = "AndroidKeyStore"
    const val STATE_KEY = "pyxis-quick-state"
    val ALIAS = Regex("^pyxis-quick-[0-9a-f]{32}$")
  }

  fun dispatch(command: String, args: JSONObject): JSONObject = when (command) {
    "quickDevice" -> quickDevice()
    "quickCreateKey" -> quickCreateKey(args)
    "quickSeal" -> quickSeal(args)
    "quickOpen" -> quickOpen(args)
    "quickDelete" -> quickDelete(args)
    "quickPurge" -> quickPurge(args)
    "quickMac" -> quickMac(args)
    else -> reply("unavailable")
  }

  private fun keyStore(): KeyStore = KeyStore.getInstance(STORE).apply { load(null) }

  private fun reply(error: String = ""): JSONObject = JSONObject().put("error", error)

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

  private fun quickDevice(): JSONObject {
    val out = reply()
    out.put("status", try { deviceStatus() } catch (_: Exception) { "unavailable" })
    val boots = try {
      Settings.Global.getInt(activity.contentResolver, Settings.Global.BOOT_COUNT, -1)
    } catch (_: Exception) {
      -1
    }
    out.put("bootCount", boots)
    return out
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

  /** "strongbox", "tee" or "software". */
  private fun levelOf(key: SecretKey): String {
    val factory = SecretKeyFactory.getInstance(key.algorithm, STORE)
    val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
    if (!info.isUserAuthenticationRequired || !info.isInvalidatedByBiometricEnrollment) {
      return "software"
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

  private fun quickCreateKey(args: JSONObject): JSONObject {
    val out = reply()
    try {
      val alias = args.optString("alias", "")
      if (!ALIAS.matches(alias)) throw IllegalArgumentException()
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
        return reply("too-old")
      }
      keyStore().deleteEntry(alias)
      val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
      val hasStrongBox =
        activity.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
      val key = try {
        generator.init(spec(alias, hasStrongBox))
        generator.generateKey()
      } catch (_: StrongBoxUnavailableException) {
        generator.init(spec(alias, false))
        generator.generateKey()
      }
      val level = levelOf(key)
      if (level != "strongbox" && level != "tee") {
        keyStore().deleteEntry(alias)
        out.put("error", "insecure")
      }
      out.put("level", level)
    } catch (_: Exception) {
      out.put("error", "unavailable")
    }
    return out
  }

  private fun loadKey(alias: String): SecretKey? =
    keyStore().getKey(alias, null) as? SecretKey

  private fun prompt(
    cipher: Cipher,
    title: String,
    subtitle: String,
    maxFailures: Int,
    done: (Cipher?, String, Int) -> Unit,
  ) {
    activity.runOnUiThread {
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
      biometric = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
      val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setNegativeButtonText("Use password")
        .setAllowedAuthenticators(BIOMETRIC_STRONG)
        .setConfirmationRequired(false)
        .build()
      try {
        biometric.authenticate(info, BiometricPrompt.CryptoObject(cipher))
      } catch (_: Exception) {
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

  private fun quickSeal(args: JSONObject): JSONObject {
    val alias = args.optString("alias", "")
    val secret = unhex(args.optString("secret", ""))
    val aad = unhex(args.optString("aad", ""))
    if (!ALIAS.matches(alias) || secret == null || secret.size != 32 || aad == null) {
      secret?.let { Arrays.fill(it, 0) }
      return reply("unavailable")
    }
    val cipher = try {
      val key = loadKey(alias) ?: throw UnrecoverableKeyException()
      Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
    } catch (ex: Exception) {
      Arrays.fill(secret, 0)
      return reply(initError(ex))
    }
    val future = CompletableFuture<JSONObject>()
    prompt(cipher, "Turn on quick unlock", "Confirm with your fingerprint", 0) { c, error, failures ->
      val out = reply(error)
      out.put("failures", failures)
      if (c != null) {
        try {
          c.updateAAD(aad)
          val sealed = c.doFinal(secret)
          out.put("iv", hex(c.iv))
          out.put("sealed", hex(sealed))
        } catch (_: Exception) {
          out.put("error", "failed")
        }
      }
      Arrays.fill(secret, 0)
      future.complete(out)
    }
    return try {
      future.get()
    } catch (_: Exception) {
      Arrays.fill(secret, 0)
      reply("cancelled")
    }
  }

  private fun quickOpen(args: JSONObject): JSONObject {
    val alias = args.optString("alias", "")
    val iv = unhex(args.optString("iv", ""))
    val sealed = unhex(args.optString("sealed", ""))
    val aad = unhex(args.optString("aad", ""))
    val maxFailures = args.optInt("maxFailures", 0)
    if (!ALIAS.matches(alias) || iv == null || iv.size != 12 ||
      sealed == null || sealed.size != 48 || aad == null || maxFailures < 1
    ) {
      return reply("unavailable")
    }
    val cipher = try {
      val key = loadKey(alias) ?: throw UnrecoverableKeyException()
      Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
      }
    } catch (ex: Exception) {
      return reply(initError(ex))
    }
    val future = CompletableFuture<JSONObject>()
    prompt(cipher, "Unlock Pyxis", "Quick unlock with your fingerprint", maxFailures) { c, error, failures ->
      val out = reply(error)
      out.put("failures", failures)
      if (c != null) {
        try {
          c.updateAAD(aad)
          val secret = c.doFinal(sealed)
          out.put("secret", hex(secret))
          Arrays.fill(secret, 0)
        } catch (_: AEADBadTagException) {
          out.put("error", "damaged")
        } catch (_: Exception) {
          out.put("error", "failed")
        }
      }
      future.complete(out)
    }
    return try {
      future.get()
    } catch (_: Exception) {
      reply("cancelled")
    }
  }

  private fun quickDelete(args: JSONObject): JSONObject {
    try {
      val alias = args.optString("alias", "")
      if (ALIAS.matches(alias)) keyStore().deleteEntry(alias)
    } catch (_: Exception) {
      // Nothing to delete, or the Keystore is unavailable: same answer.
    }
    return reply()
  }

  private fun quickPurge(args: JSONObject): JSONObject {
    try {
      val keepArr = args.optJSONArray("keep")
      val keep = HashSet<String>()
      if (keepArr != null) {
        for (i in 0 until keepArr.length()) keep.add(keepArr.optString(i, ""))
      }
      val store = keyStore()
      for (alias in store.aliases().toList()) {
        if (ALIAS.matches(alias) && alias !in keep) store.deleteEntry(alias)
      }
    } catch (_: Exception) {
      // Best effort.
    }
    return reply()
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

  private fun quickMac(args: JSONObject): JSONObject {
    val out = reply()
    try {
      val data = unhex(args.optString("data", "")) ?: throw IllegalArgumentException()
      val mac = Mac.getInstance("HmacSHA256")
      mac.init(stateKey())
      out.put("mac", hex(mac.doFinal(data)))
    } catch (_: Exception) {
      out.put("error", "unavailable")
    }
    return out
  }
}
