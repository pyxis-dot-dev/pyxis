package dev.pyxis.app

// Pyxis's own Android part (a minimal Tauri mobile plugin inside the app
// module). Copied into gen/android by apply-android-patches.sh; registered
// from Rust (src/mobile.rs `plugin`, `register_android_plugin`).
//
// It only does what Rust can't do itself, and decides nothing: every rule
// (limits, names, which files, when to delete) is in Rust.
//
//   pickTree       Android's folder picker (ACTION_OPEN_DOCUMENT_TREE). Read
//                  access only, and NOT persisted: the grant ends with the
//                  app (takePersistableUriPermission is never called).
//   pickFiles      "Add files…" (ACTION_OPEN_DOCUMENT, several files). Asks
//                  for read AND write access, so "Delete originals after
//                  import" can delete the picked documents. Not persisted.
//   listChildren   one folder of that tree (DocumentsContract).
//   takeShared     the files shared to Pyxis (share sheet) since the last
//                  call, from SharedInbox below. Memory only.
//   deleteDocuments the plain delete of the checked originals ("Delete
//                  originals after import (plain delete)"), all at once:
//                  DocumentsContract.deleteDocument where the picker gave
//                  write access; gallery items through ONE system "Allow
//                  Pyxis to delete?" prompt (MediaStore.createDeleteRequest,
//                  Android 11+); else ContentResolver.delete. NOT a secure
//                  erase.
//   storageAccess  sideload build: may Pyxis use folders outside the app
//                  ("All files access"; Android 10 and older: the storage
//                  permission)? Is it in the manifest? Where is the phone's
//                  own storage? Vaults then live there as plain files.
//   requestAllFiles opens the system screen to allow it (Android 11+), or
//                  asks for the storage permission (Android 10 and older).
//   pickSaveFile   "Save to device" for one file: the "Save as" picker
//                  (ACTION_CREATE_DOCUMENT) with the name and type Rust
//                  suggests. Answers the new, empty document's address.
//   pickSaveFolder "Save to device" for several files: the folder picker,
//                  with write access. Not persisted.
//   createDocument one new document or sub-folder in that folder, or in a
//                  sub-folder made before (the folder's app picks a free
//                  name if it is taken).
//   discardDocument deletes a document Pyxis just created (a partial or
//                  unused copy, or a new folder a cancel left empty).
//   Rust opens the document for writing itself (fs plugin, mode "wt") and
//   decrypts straight into it: no plaintext passes through here.
//
// No content:// address is ever logged here (they can show other file
// names): errors are answered as short codes, never with reject(ex).

import android.Manifest
import android.app.Activity
import android.content.ContentResolver
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import android.provider.DocumentsContract
import android.provider.MediaStore
import androidx.activity.result.ActivityResult
import androidx.activity.result.IntentSenderRequest
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.FileNotFoundException

/**
 * Files shared to Pyxis (ACTION_SEND / ACTION_SEND_MULTIPLE), waiting for
 * Rust to take them. Memory only: never saved, so killing the app forgets
 * them. Rust checks every address again (src/share.rs).
 */
object SharedInbox {
  private const val MAX = 500
  private val uris = ArrayList<String>()

  /** Called by MainActivity for the starting intent and onNewIntent. */
  @Synchronized
  fun accept(intent: Intent?, ownPackage: String) {
    if (intent == null) return
    val action = intent.action
    if (action != Intent.ACTION_SEND && action != Intent.ACTION_SEND_MULTIPLE) return
    val found = ArrayList<Uri>()
    if (action == Intent.ACTION_SEND) {
      streamExtra(intent)?.let { found.add(it) }
    } else {
      streamListExtra(intent)?.let { found.addAll(it) }
    }
    // Apps that put the files in ClipData (that is where the read grant is).
    intent.clipData?.let { clip ->
      for (i in 0 until clip.itemCount) clip.getItemAt(i).uri?.let { found.add(it) }
    }
    for (uri in found) {
      if (uris.size >= MAX) break
      if (uri.scheme != ContentResolver.SCHEME_CONTENT) continue
      val authority = uri.authority ?: continue
      if (authority.substringAfterLast('@').startsWith(ownPackage)) continue
      val text = uri.toString()
      if (!uris.contains(text)) uris.add(text)
    }
  }

  @Synchronized
  fun take(): List<String> {
    val out = ArrayList(uris)
    uris.clear()
    return out
  }

  @Suppress("DEPRECATION")
  private fun streamExtra(intent: Intent): Uri? =
    if (Build.VERSION.SDK_INT >= 33) {
      intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
    } else {
      intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
    }

  @Suppress("DEPRECATION")
  private fun streamListExtra(intent: Intent): List<Uri>? =
    if (Build.VERSION.SDK_INT >= 33) {
      intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
    } else {
      intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
    }
}

@InvokeArg
class ListArgs {
  lateinit var tree: String
  lateinit var id: String
}

@InvokeArg
class SaveArgs {
  lateinit var name: String
  lateinit var mime: String
}

@InvokeArg
class CreateArgs {
  lateinit var tree: String
  // A sub-folder made by createDocument before; null = the picked folder.
  var parent: String? = null
  lateinit var name: String
  lateinit var mime: String
}

@InvokeArg
class UriArgs {
  lateinit var uri: String
}

@InvokeArg
class DeleteArgs {
  lateinit var uris: Array<String>
}

/** A batch delete waiting for the user's answer to the system prompt. */
private class PendingDelete(val reasons: Array<String>, val media: List<Int>)

private const val STORAGE_REQUEST = 4711

@TauriPlugin
class PyxisPlugin(private val activity: Activity) : Plugin(activity) {
  private val resolver: ContentResolver get() = activity.contentResolver
  // One gallery delete request at a time. Commands and activity results
  // may run on different threads, so every access holds deleteLock.
  private val deleteLock = Any()
  private var pendingDelete: PendingDelete? = null

  @Command
  fun pickTree(invoke: Invoke) {
    try {
      val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
      // Read only; no persistable or write permission is asked for.
      intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
      startActivityForResult(invoke, intent, "treePicked")
    } catch (ex: Exception) {
      // No folder picker on this device (very rare): like backing out.
      invoke.resolve(JSObject())
    }
  }

  @ActivityCallback
  fun treePicked(invoke: Invoke, result: ActivityResult) {
    val out = JSObject()
    val tree = result.data?.data
    if (result.resultCode == Activity.RESULT_OK && tree != null &&
      tree.scheme == ContentResolver.SCHEME_CONTENT
    ) {
      try {
        val rootId = DocumentsContract.getTreeDocumentId(tree)
        out.put("uri", tree.toString())
        out.put("rootId", rootId)
        out.put("name", displayName(DocumentsContract.buildDocumentUriUsingTree(tree, rootId)))
      } catch (ex: Exception) {
        // Not a tree address: answered as "nothing picked".
      }
    }
    invoke.resolve(out)
  }

  @Command
  fun pickSaveFolder(invoke: Invoke) {
    try {
      val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
      intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
      startActivityForResult(invoke, intent, "treePicked")
    } catch (ex: Exception) {
      invoke.resolve(JSObject())
    }
  }

  @Command
  fun pickSaveFile(invoke: Invoke) {
    try {
      val args = invoke.parseArgs(SaveArgs::class.java)
      val intent = Intent(Intent.ACTION_CREATE_DOCUMENT)
      intent.addCategory(Intent.CATEGORY_OPENABLE)
      intent.type = args.mime
      intent.putExtra(Intent.EXTRA_TITLE, args.name)
      intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
      startActivityForResult(invoke, intent, "savePicked")
    } catch (ex: Exception) {
      val out = JSObject()
      out.put("error", "no-picker")
      invoke.resolve(out)
    }
  }

  @ActivityCallback
  fun savePicked(invoke: Invoke, result: ActivityResult) {
    val out = JSObject()
    val doc = result.data?.data
    // Backed out: no address (Rust treats that as "nothing to do").
    if (result.resultCode == Activity.RESULT_OK && doc != null &&
      doc.scheme == ContentResolver.SCHEME_CONTENT
    ) {
      out.put("uri", doc.toString())
      out.put("name", displayName(doc) ?: "")
    }
    invoke.resolve(out)
  }

  @Command
  fun createDocument(invoke: Invoke) {
    val out = JSObject()
    try {
      val args = invoke.parseArgs(CreateArgs::class.java)
      val tree = Uri.parse(args.tree)
      if (tree.scheme != ContentResolver.SCHEME_CONTENT) throw IllegalArgumentException()
      val inside = args.parent?.let { Uri.parse(it) }
      // Only a folder inside the picked tree (its addresses start with it).
      if (inside != null && (inside.scheme != ContentResolver.SCHEME_CONTENT ||
          inside.authority != tree.authority ||
          !inside.toString().startsWith(tree.toString() + "/"))
      ) throw IllegalArgumentException()
      val parent = inside
        ?: DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
      val doc = DocumentsContract.createDocument(resolver, parent, args.mime, args.name)
        ?: throw FileNotFoundException()
      out.put("uri", doc.toString())
      out.put("name", displayName(doc) ?: args.name)
      out.put("error", "")
    } catch (ex: SecurityException) {
      out.put("error", "not-allowed")
    } catch (ex: Exception) {
      out.put("error", "failed")
    }
    invoke.resolve(out)
  }

  @Command
  fun discardDocument(invoke: Invoke) {
    val out = JSObject()
    val deleted = try {
      val uri = Uri.parse(invoke.parseArgs(UriArgs::class.java).uri)
      uri.scheme == ContentResolver.SCHEME_CONTENT && DocumentsContract.deleteDocument(resolver, uri)
    } catch (ex: Exception) {
      false
    }
    out.put("deleted", deleted)
    invoke.resolve(out)
  }

  @Command
  fun storageAccess(invoke: Invoke) {
    val out = JSObject()
    out.put("granted", hasAllFiles())
    out.put("declared", declares(allFilesPermission()))
    out.put("primary", Environment.getExternalStorageDirectory().absolutePath)
    invoke.resolve(out)
  }

  @Command
  fun requestAllFiles(invoke: Invoke) {
    try {
      if (Build.VERSION.SDK_INT >= 30) {
        val own = Intent(
          Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
          Uri.parse("package:" + activity.packageName)
        )
        try {
          activity.startActivity(own)
        } catch (ex: Exception) {
          activity.startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
        }
      } else {
        activity.requestPermissions(
          arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE),
          STORAGE_REQUEST
        )
      }
    } catch (ex: Exception) {
      // No such screen on this device: Rust still says what to allow.
    }
    invoke.resolve(JSObject())
  }

  private fun allFilesPermission(): String =
    if (Build.VERSION.SDK_INT >= 30) Manifest.permission.MANAGE_EXTERNAL_STORAGE
    else Manifest.permission.WRITE_EXTERNAL_STORAGE

  private fun hasAllFiles(): Boolean =
    if (Build.VERSION.SDK_INT >= 30) {
      Environment.isExternalStorageManager()
    } else {
      activity.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
        PackageManager.PERMISSION_GRANTED
    }

  @Suppress("DEPRECATION")
  private fun declares(permission: String): Boolean = try {
    activity.packageManager
      .getPackageInfo(activity.packageName, PackageManager.GET_PERMISSIONS)
      .requestedPermissions?.contains(permission) == true
  } catch (ex: Exception) {
    false
  }

  @Command
  fun pickFiles(invoke: Invoke) {
    try {
      val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
      intent.addCategory(Intent.CATEGORY_OPENABLE)
      intent.type = "*/*"
      intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
      // Write access lets "Delete originals" delete what was picked.
      intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
      startActivityForResult(invoke, intent, "filesPicked")
    } catch (ex: Exception) {
      invoke.resolve(urisAnswer(emptyList()))
    }
  }

  @ActivityCallback
  fun filesPicked(invoke: Invoke, result: ActivityResult) {
    val found = ArrayList<String>()
    val data = result.data
    if (result.resultCode == Activity.RESULT_OK && data != null) {
      val clip = data.clipData
      if (clip != null) {
        for (i in 0 until clip.itemCount) clip.getItemAt(i).uri?.let { found.add(it.toString()) }
      } else {
        data.data?.let { found.add(it.toString()) }
      }
    }
    invoke.resolve(urisAnswer(found.filter { it.startsWith("content://") }))
  }

  private fun urisAnswer(uris: List<String>): JSObject {
    val out = JSObject()
    out.put("uris", JSArray.from(uris.toTypedArray()))
    return out
  }

  private fun displayName(uri: Uri): String? = try {
    resolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)
      ?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
  } catch (ex: Exception) {
    null
  }

  @Command
  fun listChildren(invoke: Invoke) {
    val out = JSObject()
    val children = JSArray()
    try {
      val args = invoke.parseArgs(ListArgs::class.java)
      val tree = Uri.parse(args.tree)
      if (tree.scheme != ContentResolver.SCHEME_CONTENT) throw IllegalArgumentException()
      val listUri = DocumentsContract.buildChildDocumentsUriUsingTree(tree, args.id)
      val columns = arrayOf(
        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_MIME_TYPE,
        DocumentsContract.Document.COLUMN_SIZE,
        DocumentsContract.Document.COLUMN_FLAGS,
      )
      resolver.query(listUri, columns, null, null, null)?.use { c ->
        while (c.moveToNext()) {
          val id = c.getString(0) ?: continue
          val child = JSObject()
          child.put("id", id)
          child.put("uri", DocumentsContract.buildDocumentUriUsingTree(tree, id).toString())
          child.put("name", c.getString(1) ?: "")
          child.put("mime", c.getString(2) ?: "")
          child.put("size", if (c.isNull(3)) 0L else c.getLong(3).coerceAtLeast(0L))
          child.put("flags", if (c.isNull(4)) 0 else c.getInt(4))
          children.put(child)
        }
      }
      out.put("error", "")
    } catch (ex: SecurityException) {
      out.put("error", "not-allowed")
    } catch (ex: Exception) {
      out.put("error", "failed")
    }
    out.put("children", children)
    invoke.resolve(out)
  }

  @Command
  fun takeShared(invoke: Invoke) {
    val out = JSObject()
    out.put("uris", JSArray.from(SharedInbox.take().toTypedArray()))
    invoke.resolve(out)
  }

  /**
   * Deletes the originals in `uris` and answers one reason per address, in
   * the same order: "" = deleted, else a short code. Rust has already
   * checked each one against what went into the vault.
   */
  @Command
  fun deleteDocuments(invoke: Invoke) {
    val uris = try {
      invoke.parseArgs(DeleteArgs::class.java).uris
    } catch (ex: Exception) {
      emptyArray()
    }
    val reasons = Array(uris.size) { "failed" }
    val media = ArrayList<Uri>()
    val mediaIndex = ArrayList<Int>()
    for ((i, text) in uris.withIndex()) {
      try {
        val uri = Uri.parse(text)
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) throw IllegalArgumentException()
        // 1. A document the picker gave write access to.
        if (DocumentsContract.isDocumentUri(activity, uri)) {
          try {
            if (DocumentsContract.deleteDocument(resolver, uri)) {
              reasons[i] = ""
              continue
            }
          } catch (ex: FileNotFoundException) {
            reasons[i] = "not-found"
            continue
          } catch (ex: Exception) {
            // Read-only grant or provider: try the gallery route below.
          }
        }
        // 2. A gallery item: only the user may allow it, in a system prompt.
        val item = mediaUri(uri)
        if (item != null && Build.VERSION.SDK_INT >= 30) {
          media.add(item)
          mediaIndex.add(i)
          continue
        }
        // 3. Anything else (or Android 10 and older): ask the provider.
        try {
          reasons[i] = if (resolver.delete(item ?: uri, null, null) > 0) "" else "not-deleted"
        } catch (ex: SecurityException) {
          reasons[i] = if (item != null) "old-android" else "not-allowed"
        }
      } catch (ex: FileNotFoundException) {
        reasons[i] = "not-found"
      } catch (ex: SecurityException) {
        reasons[i] = "not-allowed"
      } catch (ex: UnsupportedOperationException) {
        reasons[i] = "not-supported"
      } catch (ex: IllegalArgumentException) {
        reasons[i] = "not-supported"
      } catch (ex: Exception) {
        reasons[i] = "failed"
      }
    }
    if (media.isEmpty() || Build.VERSION.SDK_INT < 30) {
      invoke.resolve(reasonsAnswer(reasons))
      return
    }
    val busy = synchronized(deleteLock) {
      if (pendingDelete != null) {
        true
      } else {
        pendingDelete = PendingDelete(reasons, mediaIndex)
        false
      }
    }
    if (busy) {
      // Another request is still waiting for the user: never mix the two.
      invoke.resolve(reasonsAnswer(reasons))
      return
    }
    try {
      val sender = MediaStore.createDeleteRequest(resolver, media).intentSender
      startIntentSenderForResult(invoke, IntentSenderRequest.Builder(sender).build(), "mediaDeleted")
    } catch (ex: Exception) {
      synchronized(deleteLock) { pendingDelete = null }
      for (i in mediaIndex) reasons[i] = "not-supported"
      invoke.resolve(reasonsAnswer(reasons))
    }
  }

  @ActivityCallback
  fun mediaDeleted(invoke: Invoke, result: ActivityResult) {
    val pending = synchronized(deleteLock) {
      val p = pendingDelete
      pendingDelete = null
      p
    }
    if (pending == null) {
      invoke.resolve(reasonsAnswer(emptyArray()))
      return
    }
    val allowed = result.resultCode == Activity.RESULT_OK
    for (i in pending.media) pending.reasons[i] = if (allowed) "" else "declined"
    invoke.resolve(reasonsAnswer(pending.reasons))
  }

  /**
   * The MediaStore address of a gallery item, or null: a MediaStore address
   * as is (not the photo picker's), or the media document a file picker
   * returned (Android 10+ can map it).
   */
  private fun mediaUri(uri: Uri): Uri? {
    if (uri.authority == MediaStore.AUTHORITY) {
      return if (uri.pathSegments.firstOrNull() == "picker") null else uri
    }
    if (Build.VERSION.SDK_INT < 29 || !DocumentsContract.isDocumentUri(activity, uri)) return null
    return try {
      MediaStore.getMediaUri(activity, uri)
    } catch (ex: Exception) {
      null
    }
  }

  private fun reasonsAnswer(reasons: Array<String>): JSObject {
    val out = JSObject()
    out.put("reasons", JSArray.from(reasons))
    return out
  }
}
