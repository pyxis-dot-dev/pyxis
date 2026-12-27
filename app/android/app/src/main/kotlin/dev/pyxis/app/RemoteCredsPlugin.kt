package dev.pyxis.app

// Hardware-backed Android Keystore wrapper for saved remote transport credentials
// (SFTP password/key, WebDAV password/token, S3 secret key) on Android TV.
//
// Security discipline (mirroring QuickUnlockPlugin.kt):
// - Called strictly over JNI from Rust (`PyxisAndroidHost.callRemoteCreds`);
//   credentials never cross into the Dart VM.
// - Vault passphrases are NEVER stored here: only ciphertext-transport credentials
//   for profiles configured with SavedKeystore mode.
// - Prefers StrongBox and falls back to TEE; refuses software-only Keystore keys
//   ("insecure") so credentials are never wrapped by an exportable/software key.
// - Errors are short codes (never exception text).
// - Secret ByteArrays are wiped with `Arrays.fill(..., 0)` in `finally`.

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import androidx.fragment.app.FragmentActivity
import org.json.JSONObject
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.Arrays
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

class RemoteCredsPlugin(private val activity: FragmentActivity) {
  private companion object {
    const val STORE = "AndroidKeyStore"
    const val MAX_SECRET_BYTES = 64 * 1024
    const val MAX_AAD_BYTES = 4096
    const val GCM_IV_BYTES = 12
    const val GCM_TAG_BYTES = 16
    val ALIAS = Regex("^pyxis-remote-cred-[0-9a-f]{32}$")
  }

  fun dispatch(command: String, args: JSONObject): JSONObject = when (command) {
    "remoteCredSeal" -> remoteCredSeal(args)
    "remoteCredOpen" -> remoteCredOpen(args)
    "remoteCredDelete" -> remoteCredDelete(args)
    "remoteCredPurge" -> remoteCredPurge(args)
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

  private fun unhex(text: String, maxBytes: Int): ByteArray? {
    if (text.length % 2 != 0) return null
    val len = text.length / 2
    if (len > maxBytes) return null
    val out = ByteArray(len)
    for (i in out.indices) {
      val hi = Character.digit(text[2 * i], 16)
      val lo = Character.digit(text[2 * i + 1], 16)
      if (hi < 0 || lo < 0) {
        Arrays.fill(out, 0)
        return null
      }
      out[i] = ((hi shl 4) or lo).toByte()
    }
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
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      // Android TV devices typically have no lock-screen Keyguard, so Keystore2
      // lacks a user ECDH super-encryption key and rejects unlocked-device-only
      // keys with SYSTEM_ERROR ("User ECDH key missing"). Gate the flag on an
      // active secure lock screen while still requiring hardware TEE/StrongBox.
      val km = activity.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
      if (km?.isDeviceSecure == true) {
        b.setUnlockedDeviceRequired(true)
      }
      if (strongBox) b.setIsStrongBoxBacked(true)
    }
    return b.build()
  }

  /** "strongbox", "tee", or "software". */
  private fun levelOf(key: SecretKey): String {
    val factory = SecretKeyFactory.getInstance(key.algorithm, STORE)
    val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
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

  private fun loadKey(alias: String): SecretKey? =
    keyStore().getKey(alias, null) as? SecretKey

  @RequiresApi(Build.VERSION_CODES.P)
  private fun tryGenerateStrongBox(generator: KeyGenerator, alias: String): SecretKey? = try {
    generator.init(spec(alias, strongBox = true))
    generator.generateKey()
  } catch (_: StrongBoxUnavailableException) {
    null
  }

  private fun getOrCreateKey(alias: String): Pair<SecretKey, String>? {
    val existing = try {
      loadKey(alias)
    } catch (_: Exception) {
      null
    }
    if (existing != null) {
      val existingLevel = try {
        levelOf(existing)
      } catch (_: Exception) {
        "software"
      }
      if (existingLevel == "strongbox" || existingLevel == "tee") {
        return Pair(existing, existingLevel)
      }
      try {
        keyStore().deleteEntry(alias)
      } catch (_: Exception) {
        // Best effort before regeneration.
      }
    }

    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
    val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
      activity.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    val key = (if (hasStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      tryGenerateStrongBox(generator, alias)
    } else {
      null
    }) ?: run {
      generator.init(spec(alias, strongBox = false))
      generator.generateKey()
    }
    val level = levelOf(key)
    if (level != "strongbox" && level != "tee") {
      try {
        keyStore().deleteEntry(alias)
      } catch (_: Exception) {
        // Best effort cleanup of software-only key.
      }
      return null
    }
    return Pair(key, level)
  }

  private fun initError(ex: Exception): String = when (ex) {
    is KeyPermanentlyInvalidatedException -> "invalidated"
    is UnrecoverableKeyException -> "invalidated"
    else -> "unavailable"
  }

  private fun remoteCredSeal(args: JSONObject): JSONObject {
    val alias = args.optString("alias", "")
    val secret = unhex(args.optString("secret", ""), MAX_SECRET_BYTES)
    val aad = unhex(args.optString("aad", ""), MAX_AAD_BYTES)
    try {
      if (!ALIAS.matches(alias) || secret == null || secret.isEmpty() || aad == null) {
        return reply("unavailable")
      }
      val keyAndLevel = try {
        getOrCreateKey(alias)
      } catch (ex: Exception) {
        return reply(initError(ex))
      } ?: return reply("insecure").put("level", "software")

      val (key, level) = keyAndLevel
      val cipher = try {
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
      } catch (ex: Exception) {
        return reply(initError(ex))
      }
      return try {
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        val sealed = cipher.doFinal(secret)
        reply()
          .put("iv", hex(cipher.iv))
          .put("sealed", hex(sealed))
          .put("level", level)
      } catch (_: Exception) {
        reply("failed")
      }
    } finally {
      if (secret != null) {
        Arrays.fill(secret, 0)
      }
    }
  }

  private fun remoteCredOpen(args: JSONObject): JSONObject {
    val alias = args.optString("alias", "")
    val iv = unhex(args.optString("iv", ""), GCM_IV_BYTES)
    val sealed = unhex(args.optString("sealed", ""), MAX_SECRET_BYTES + GCM_TAG_BYTES)
    val aad = unhex(args.optString("aad", ""), MAX_AAD_BYTES)
    if (!ALIAS.matches(alias) || iv == null || iv.size != GCM_IV_BYTES ||
      sealed == null || sealed.size <= GCM_TAG_BYTES || aad == null
    ) {
      return reply("unavailable")
    }
    val cipher = try {
      val key = loadKey(alias) ?: throw UnrecoverableKeyException()
      val level = levelOf(key)
      if (level != "strongbox" && level != "tee") {
        return reply("insecure")
      }
      Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
      }
    } catch (ex: Exception) {
      return reply(initError(ex))
    }
    var secret: ByteArray? = null
    return try {
      if (aad.isNotEmpty()) cipher.updateAAD(aad)
      secret = cipher.doFinal(sealed)
      reply().put("secret", hex(secret))
    } catch (_: AEADBadTagException) {
      reply("damaged")
    } catch (ex: KeyPermanentlyInvalidatedException) {
      reply(initError(ex))
    } catch (ex: UnrecoverableKeyException) {
      reply(initError(ex))
    } catch (_: Exception) {
      reply("failed")
    } finally {
      if (secret != null) {
        Arrays.fill(secret, 0)
      }
    }
  }

  private fun remoteCredDelete(args: JSONObject): JSONObject {
    try {
      val alias = args.optString("alias", "")
      if (ALIAS.matches(alias)) keyStore().deleteEntry(alias)
    } catch (_: Exception) {
      // Nothing to delete, or the Keystore is unavailable.
    }
    return reply()
  }

  private fun remoteCredPurge(args: JSONObject): JSONObject {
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
}
