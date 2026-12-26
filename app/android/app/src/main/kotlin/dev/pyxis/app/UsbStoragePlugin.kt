package dev.pyxis.app

// Removable USB storage discovery and media-eject watcher for Android TV.
//
// Read-only metadata inspection only:
// - Discovers mounted removable volumes via StorageManager.getStorageVolumes().
// - Scans up to depth 2 while rejecting symlinks and path escapes.
// - Never reads vault secrets, keyfile contents, or writes anything to USB media.
// - Listens for ACTION_MEDIA_EJECT / ACTION_MEDIA_UNMOUNTED / ACTION_MEDIA_BAD_REMOVAL
//   so MainActivity can immediately lock the vault if the USB drive is pulled.

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Environment
import android.os.storage.StorageManager
import android.os.storage.StorageVolume
import androidx.core.content.ContextCompat
import java.io.File
import java.nio.file.Files

class UsbStoragePlugin(private val context: Context) {
  private companion object {
    const val MAX_SCAN_DEPTH = 2
    const val MAX_HEADER_BYTES = 16L * 1024L
    const val MAX_KEYFILE_BYTES = 64L * 1024L * 1024L
    const val MAX_VAULTS = 100
    const val MAX_KEYFILES = 200
    const val MAX_ENTRIES_PER_DIR = 512
    val SKIP_DIRS = setOf("Android", "LOST.DIR", "System Volume Information", "\$RECYCLE.BIN")
    val VAULT_INTERNAL_FILES = setOf("vault.pxh", "vault.pxc", ".pyxis.lock", "quick.gvq", "cred.pxrc")
  }

  private data class MountedVolume(
    val label: String,
    val root: File,
  )

  private val receiverLock = Any()
  private var ejectReceiver: BroadcastReceiver? = null

  /**
   * Lists directories containing a valid-sized `vault.pxh` across mounted
   * removable USB volumes (up to depth 2, symlink-free).
   */
  fun listUsbVaults(): List<Map<String, Any>> {
    val out = ArrayList<Map<String, Any>>()
    for (vol in mountedRemovableVolumes()) {
      if (out.size >= MAX_VAULTS) break
      scanVaults(vol, vol.root, 0, out)
    }
    return out
  }

  /**
   * Lists candidate keyfiles (regular files <= 64 MiB, excluding vault internals)
   * across mounted removable USB volumes (up to depth 2, symlink-free, capped at 200).
   */
  fun listUsbKeyfiles(): List<Map<String, Any>> {
    val out = ArrayList<Map<String, Any>>()
    for (vol in mountedRemovableVolumes()) {
      if (out.size >= MAX_KEYFILES) break
      scanKeyfiles(vol, vol.root, 0, out)
    }
    return out
  }

  fun registerEjectReceiver(onEjected: (String?) -> Unit) {
    synchronized(receiverLock) {
      if (ejectReceiver != null) return
      val receiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
          val action = intent?.action ?: return
          if (action == Intent.ACTION_MEDIA_EJECT ||
            action == Intent.ACTION_MEDIA_UNMOUNTED ||
            action == Intent.ACTION_MEDIA_BAD_REMOVAL
          ) {
            onEjected(intent.data?.path)
          }
        }
      }
      val filter = IntentFilter().apply {
        addAction(Intent.ACTION_MEDIA_EJECT)
        addAction(Intent.ACTION_MEDIA_UNMOUNTED)
        addAction(Intent.ACTION_MEDIA_BAD_REMOVAL)
        addDataScheme("file")
      }
      ContextCompat.registerReceiver(
        context,
        receiver,
        filter,
        ContextCompat.RECEIVER_NOT_EXPORTED,
      )
      ejectReceiver = receiver
    }
  }

  fun unregisterEjectReceiver() {
    val receiver = synchronized(receiverLock) {
      val r = ejectReceiver
      ejectReceiver = null
      r
    } ?: return
    try {
      context.unregisterReceiver(receiver)
    } catch (_: IllegalArgumentException) {
      // Already unregistered.
    }
  }

  private fun mountedRemovableVolumes(): List<MountedVolume> {
    val sm = context.getSystemService(Context.STORAGE_SERVICE) as? StorageManager ?: return emptyList()
    val volumes = try {
      sm.storageVolumes
    } catch (_: Exception) {
      return emptyList()
    }
    val out = ArrayList<MountedVolume>()
    val seenRoots = HashSet<String>()
    for (vol in volumes) {
      if (!vol.isRemovable || vol.isPrimary) continue
      if (vol.state != Environment.MEDIA_MOUNTED) continue
      val rawRoot = volumeDirectory(vol) ?: continue
      val canonicalRoot = try {
        if (isSymlink(rawRoot)) continue
        rawRoot.canonicalFile
      } catch (_: Exception) {
        continue
      }
      if (!canonicalRoot.isDirectory || !canonicalRoot.canRead()) continue
      if (!seenRoots.add(canonicalRoot.path)) continue
      val label = try {
        vol.getDescription(context)?.takeIf { it.isNotBlank() } ?: canonicalRoot.name
      } catch (_: Exception) {
        canonicalRoot.name
      }
      out.add(MountedVolume(label = label, root = canonicalRoot))
    }
    return out
  }

  private fun volumeDirectory(volume: StorageVolume): File? {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      return volume.directory
    }
    val uuid = volume.uuid
    if (!uuid.isNullOrEmpty() && !uuid.contains('/') && !uuid.contains("..")) {
      val candidate = File("/storage", uuid)
      if (candidate.isDirectory) return candidate
    }
    return null
  }

  private fun isSymlink(file: File): Boolean {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      try {
        if (Files.isSymbolicLink(file.toPath())) return true
      } catch (_: Exception) {
        return true
      }
    }
    return false
  }

  private fun safeChild(parentCanonical: File, rootCanonical: File, child: File): File? {
    if (isSymlink(child)) return null
    val childCanonical = try {
      child.canonicalFile
    } catch (_: Exception) {
      return null
    }
    val expected = File(parentCanonical, child.name).path
    if (childCanonical.path != expected) return null
    if (!isWithinRoot(childCanonical, rootCanonical)) return null
    return childCanonical
  }

  private fun isWithinRoot(path: File, root: File): Boolean {
    val rootPath = root.path
    val p = path.path
    if (p == rootPath) return true
    val prefix = if (rootPath.endsWith(File.separator)) rootPath else rootPath + File.separator
    return p.startsWith(prefix)
  }

  private fun isValidVaultHeader(dir: File, rootCanonical: File): Boolean {
    val header = safeChild(dir, rootCanonical, File(dir, "vault.pxh")) ?: return false
    return try {
      header.isFile && header.length() in 1L..MAX_HEADER_BYTES
    } catch (_: Exception) {
      false
    }
  }

  private fun hasPackLayout(dir: File, rootCanonical: File): Boolean {
    val packs = safeChild(dir, rootCanonical, File(dir, "packs")) ?: return false
    val roots = safeChild(dir, rootCanonical, File(dir, "roots")) ?: return false
    return packs.isDirectory && roots.isDirectory
  }

  private fun scanVaults(
    vol: MountedVolume,
    dir: File,
    depth: Int,
    out: MutableList<Map<String, Any>>,
  ) {
    if (out.size >= MAX_VAULTS) return
    if (isValidVaultHeader(dir, vol.root)) {
      val vaultName = if (dir.path == vol.root.path) vol.label else dir.name
      out.add(
        mapOf(
          "volumeLabel" to vol.label,
          "volumeRoot" to vol.root.path,
          "vaultName" to vaultName,
          "vaultPath" to dir.path,
          "isPackLayout" to hasPackLayout(dir, vol.root),
        ),
      )
      // Do not descend into a vault's internal packs/ or roots/ folders.
      return
    }
    if (depth >= MAX_SCAN_DEPTH) return
    val children = try {
      dir.listFiles()
    } catch (_: Exception) {
      null
    } ?: return
    var visited = 0
    for (rawChild in children) {
      if (out.size >= MAX_VAULTS || visited >= MAX_ENTRIES_PER_DIR) break
      visited++
      if (rawChild.name in SKIP_DIRS) continue
      val child = safeChild(dir, vol.root, rawChild) ?: continue
      if (child.isDirectory && child.canRead()) {
        scanVaults(vol, child, depth + 1, out)
      }
    }
  }

  private fun isVaultInternalFile(name: String): Boolean {
    if (name in VAULT_INTERNAL_FILES) return true
    return name.endsWith(".pxp") || name.endsWith(".pxr")
  }

  private fun scanKeyfiles(
    vol: MountedVolume,
    dir: File,
    depth: Int,
    out: MutableList<Map<String, Any>>,
  ) {
    if (out.size >= MAX_KEYFILES) return
    val isVaultDir = isValidVaultHeader(dir, vol.root)
    val children = try {
      dir.listFiles()
    } catch (_: Exception) {
      null
    } ?: return
    var visited = 0
    for (rawChild in children) {
      if (out.size >= MAX_KEYFILES || visited >= MAX_ENTRIES_PER_DIR) break
      visited++
      val name = rawChild.name
      val child = safeChild(dir, vol.root, rawChild) ?: continue
      if (child.isFile) {
        if (isVaultInternalFile(name)) continue
        val size = try {
          child.length()
        } catch (_: Exception) {
          continue
        }
        if (size in 1L..MAX_KEYFILE_BYTES) {
          out.add(
            mapOf(
              "volumeLabel" to vol.label,
              "fileName" to name,
              "filePath" to child.path,
              "sizeBytes" to size,
            ),
          )
        }
      } else if (child.isDirectory && child.canRead() && depth < MAX_SCAN_DEPTH) {
        if (name in SKIP_DIRS) continue
        if (isVaultDir && (name == "packs" || name == "roots")) continue
        scanKeyfiles(vol, child, depth + 1, out)
      }
    }
  }
}
