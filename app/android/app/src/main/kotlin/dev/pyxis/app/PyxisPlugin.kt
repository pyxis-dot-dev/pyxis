package dev.pyxis.app

// Pyxis's Android platform adapter (SAF folder/file pickers, folder listings,
// Share-sheet inbox, plain delete, storage access, and Save-to-device).
//
// It only does what Rust can't do itself, and decides nothing: every rule
// (limits, names, which files, when to delete) is in Rust (`pyxis-service`).
//
// No content:// address is ever logged here (they can show other file names):
// errors are answered as short codes, never raw exception strings.

import android.Manifest
import android.app.Activity
import android.content.ContentResolver
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Process
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.Settings
import androidx.activity.result.ActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.fragment.app.FragmentActivity
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileNotFoundException
import java.util.concurrent.CompletableFuture

/**
 * Files shared to Pyxis (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`), waiting for
 * Rust to take them. Memory only: never saved, so killing the app forgets
 * them. Rust checks every address again (`pyxis-service/src/share.rs`).
 */
object SharedInbox {
  private const val MAX = 500
  private val uris = ArrayList<String>()

  @Synchronized
  fun count(): Int = uris.size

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

private class PendingDelete(
  val reasons: Array<String>,
  val media: List<Int>,
  val future: CompletableFuture<JSONObject>,
)

private const val STORAGE_REQUEST = 4711

// How long another app may take to get a list of files, and how often it is
// asked for it.
private const val LOADING_MS = 25_000L
private const val LOADING_PAUSE_MS = 500L

class PyxisPlugin(private val activity: FragmentActivity) {
  private val resolver: ContentResolver get() = activity.contentResolver
  private val activityLock = Any()
  private var pendingActivity: CompletableFuture<ActivityResult>? = null

  private val deleteLock = Any()
  private var pendingDelete: PendingDelete? = null

  private val activityLauncher: ActivityResultLauncher<Intent> =
    activity.registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
      val future = synchronized(activityLock) {
        val f = pendingActivity
        pendingActivity = null
        f
      }
      future?.complete(result)
    }

  private val intentSenderLauncher: ActivityResultLauncher<IntentSenderRequest> =
    activity.registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { result ->
      val pending = synchronized(deleteLock) {
        val p = pendingDelete
        pendingDelete = null
        p
      } ?: return@registerForActivityResult
      val allowed = result.resultCode == Activity.RESULT_OK
      for (i in pending.media) pending.reasons[i] = if (allowed) "" else "declined"
      pending.future.complete(reasonsAnswer(pending.reasons))
    }

  fun dispatch(command: String, args: JSONObject): JSONObject = when (command) {
    "pickTree" -> pickTree()
    "pickRemoteTree" -> pickRemoteTree(args)
    "pickNewVaultTree" -> pickNewVaultTree()
    "keepTree" -> keepTree(args)
    "releaseTree" -> releaseTree(args)
    "canChangeTree" -> canChangeTree(args)
    "pickSaveFolder" -> pickSaveFolder()
    "pickSaveFile" -> pickSaveFile(args)
    "createDocument" -> createDocument(args)
    "discardDocument" -> discardDocument(args)
    "storageAccess" -> storageAccess()
    "requestAllFiles" -> requestAllFiles()
    "pickFiles" -> pickFiles()
    "listChildren" -> listChildren(args)
    "takeShared" -> takeShared()
    "deleteDocuments" -> deleteDocuments(args)
    else -> JSONObject().put("error", "unknown")
  }

  private fun launchForResult(intent: Intent): ActivityResult? {
    val future = CompletableFuture<ActivityResult>()
    val accepted = synchronized(activityLock) {
      if (pendingActivity != null) {
        false
      } else {
        pendingActivity = future
        true
      }
    }
    if (!accepted) return null
    activity.runOnUiThread {
      try {
        activityLauncher.launch(intent)
      } catch (_: Exception) {
        synchronized(activityLock) {
          if (pendingActivity === future) pendingActivity = null
        }
        future.complete(ActivityResult(Activity.RESULT_CANCELED, null))
      }
    }
    return try {
      future.get()
    } catch (_: Exception) {
      synchronized(activityLock) {
        if (pendingActivity === future) pendingActivity = null
      }
      null
    }
  }

  private fun treeResult(result: ActivityResult?): JSONObject {
    val out = JSONObject()
    val tree = result?.data?.data
    if (result?.resultCode == Activity.RESULT_OK && tree != null &&
      tree.scheme == ContentResolver.SCHEME_CONTENT
    ) {
      try {
        val rootId = DocumentsContract.getTreeDocumentId(tree)
        out.put("uri", tree.toString())
        out.put("rootId", rootId)
        out.put("name", displayName(DocumentsContract.buildDocumentUriUsingTree(tree, rootId)))
      } catch (_: Exception) {
        // Not a tree address: answered as "nothing picked".
      }
    }
    return out
  }

  private fun pickTree(): JSONObject {
    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
    // Read only; no persistable or write permission is asked for.
    intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    return treeResult(launchForResult(intent))
  }

  // The folder of a vault in another app. The permission to read it, and to
  // change it, is kept until releaseTree, so the vault can be opened again
  // later.
  private fun pickRemoteTree(args: JSONObject): JSONObject {
    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
    intent.addFlags(
      Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
    )
    if (args.optBoolean("write", false)) intent.addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    val result = launchForResult(intent)
    val out = treeResult(result)
    if (out.has("uri")) result?.data?.data?.let { persist(it) }
    return out
  }

  private fun persist(tree: Uri) {
    // The other app may only allow reading.
    val both = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
    for (flags in intArrayOf(both, Intent.FLAG_GRANT_READ_URI_PERMISSION)) {
      try {
        resolver.takePersistableUriPermission(tree, flags)
        return
      } catch (_: SecurityException) {
        // With neither, it can be used until Pyxis is closed. After that,
        // listChildren says "not-allowed", and the user has to choose the
        // folder again.
      }
    }
  }

  // Whether files in the tree can be changed, and not only read.
  private fun canChangeTree(args: JSONObject): JSONObject {
    val allowed = try {
      val tree = Uri.parse(args.getString("tree"))
      val root =
        DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
      activity.checkUriPermission(
        root,
        Process.myPid(),
        Process.myUid(),
        Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
      ) == PackageManager.PERMISSION_GRANTED
    } catch (_: Exception) {
      false
    }
    return JSONObject().put("allowed", allowed)
  }

  // The folder for a new vault, on the phone or in another app. The permission
  // ends with the app, unless keepTree keeps it.
  private fun pickNewVaultTree(): JSONObject {
    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
    intent.addFlags(
      Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
        Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
    )
    return treeResult(launchForResult(intent))
  }

  private fun keepTree(args: JSONObject): JSONObject {
    persist(Uri.parse(args.getString("tree")))
    return JSONObject()
  }

  private fun releaseTree(args: JSONObject): JSONObject {
    val out = JSONObject()
    try {
      val tree = Uri.parse(args.getString("tree"))
      resolver.releasePersistableUriPermission(
        tree,
        Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
      )
    } catch (_: SecurityException) {
      // It was not kept, or the user took it back.
    }
    return out
  }

  private fun pickSaveFolder(): JSONObject {
    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
    intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    return treeResult(launchForResult(intent))
  }

  private fun pickSaveFile(args: JSONObject): JSONObject {
    val name = args.optString("name", "")
    val mime = args.optString("mime", "application/octet-stream")
    val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
      addCategory(Intent.CATEGORY_OPENABLE)
      type = mime
      putExtra(Intent.EXTRA_TITLE, name)
      addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    }
    val result = launchForResult(intent)
    val out = JSONObject()
    if (result == null) {
      out.put("error", "no-picker")
      return out
    }
    val doc = result.data?.data
    if (result.resultCode == Activity.RESULT_OK && doc != null &&
      doc.scheme == ContentResolver.SCHEME_CONTENT
    ) {
      out.put("uri", doc.toString())
      out.put("name", displayName(doc) ?: "")
    }
    return out
  }

  private fun createDocument(args: JSONObject): JSONObject {
    val out = JSONObject()
    try {
      val tree = Uri.parse(args.getString("tree"))
      if (tree.scheme != ContentResolver.SCHEME_CONTENT) throw IllegalArgumentException()
      val parentArg = if (args.isNull("parent")) null else args.optString("parent", "").ifEmpty { null }
      val inside = parentArg?.let { Uri.parse(it) }
      if (inside != null && (inside.scheme != ContentResolver.SCHEME_CONTENT ||
          inside.authority != tree.authority ||
          !inside.toString().startsWith(tree.toString() + "/"))
      ) throw IllegalArgumentException()
      val parent = inside
        ?: DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
      val doc = DocumentsContract.createDocument(
        resolver,
        parent,
        args.getString("mime"),
        args.getString("name"),
      ) ?: throw FileNotFoundException()
      out.put("uri", doc.toString())
      out.put("name", displayName(doc) ?: args.getString("name"))
      out.put("error", "")
    } catch (_: SecurityException) {
      out.put("error", "not-allowed")
    } catch (_: Exception) {
      out.put("error", "failed")
    }
    return out
  }

  private fun discardDocument(args: JSONObject): JSONObject {
    val out = JSONObject()
    val deleted = try {
      val uri = Uri.parse(args.getString("uri"))
      uri.scheme == ContentResolver.SCHEME_CONTENT && DocumentsContract.deleteDocument(resolver, uri)
    } catch (_: Exception) {
      false
    }
    out.put("deleted", deleted)
    return out
  }

  private fun storageAccess(): JSONObject {
    val out = JSONObject()
    out.put("granted", hasAllFiles())
    out.put("declared", declares(allFilesPermission()))
    out.put("primary", Environment.getExternalStorageDirectory().absolutePath)
    return out
  }

  /** True if USB drives can be read. Otherwise Android now asks the viewer for that. */
  fun askForFiles(): Boolean {
    // A build without this permission can't get it: see what there is without.
    if (hasAllFiles() || !declares(allFilesPermission())) return true
    requestAllFiles()
    return false
  }

  private fun requestAllFiles(): JSONObject {
    activity.runOnUiThread {
      try {
        if (Build.VERSION.SDK_INT >= 30) {
          val own = Intent(
            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
            Uri.parse("package:" + activity.packageName),
          )
          try {
            activity.startActivity(own)
          } catch (_: Exception) {
            activity.startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
          }
        } else {
          activity.requestPermissions(
            arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE),
            STORAGE_REQUEST,
          )
        }
      } catch (_: Exception) {
        // No such screen on this device: Rust still says what to allow.
      }
    }
    return JSONObject()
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
  } catch (_: Exception) {
    false
  }

  private fun pickFiles(): JSONObject {
    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
      addCategory(Intent.CATEGORY_OPENABLE)
      type = "*/*"
      putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
      // Write access lets "Delete originals" delete what was picked.
      addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    }
    val result = launchForResult(intent)
    val found = ArrayList<String>()
    val data = result?.data
    if (result?.resultCode == Activity.RESULT_OK && data != null) {
      val clip = data.clipData
      if (clip != null) {
        for (i in 0 until clip.itemCount) clip.getItemAt(i).uri?.let { found.add(it.toString()) }
      } else {
        data.data?.let { found.add(it.toString()) }
      }
    }
    return urisAnswer(found.filter { it.startsWith("content://") })
  }

  private fun urisAnswer(uris: List<String>): JSONObject {
    val arr = JSONArray()
    for (u in uris) arr.put(u)
    return JSONObject().put("uris", arr)
  }

  private fun displayName(uri: Uri): String? = try {
    resolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)
      ?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
  } catch (_: Exception) {
    null
  }

  // What is in a folder. An app that gets it from a server may first answer
  // with an empty list and "loading", and says with an error in the extras that
  // it could not get it. An empty list without those is an empty folder.
  private fun listChildren(args: JSONObject): JSONObject {
    val out = JSONObject()
    var children = JSONArray()
    try {
      val tree = Uri.parse(args.getString("tree"))
      if (tree.scheme != ContentResolver.SCHEME_CONTENT) throw IllegalArgumentException()
      val listUri = DocumentsContract.buildChildDocumentsUriUsingTree(tree, args.getString("id"))
      val columns = arrayOf(
        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_MIME_TYPE,
        DocumentsContract.Document.COLUMN_SIZE,
        DocumentsContract.Document.COLUMN_FLAGS,
        DocumentsContract.Document.COLUMN_LAST_MODIFIED,
      )
      val giveUpAt = SystemClock.elapsedRealtime() + LOADING_MS
      while (true) {
        val cursor = resolver.query(listUri, columns, null, null, null)
          ?: throw IllegalStateException()
        val isLoading = cursor.use { c ->
          // Some apps give other columns than the ones asked for.
          val at = columns.map { c.getColumnIndex(it) }
          fun text(n: Int): String? = if (at[n] < 0) null else c.getString(at[n])
          fun number(n: Int): Long = if (at[n] < 0 || c.isNull(at[n])) 0L else c.getLong(at[n])
          children = JSONArray()
          while (c.moveToNext()) {
            val id = text(0) ?: continue
            val child = JSONObject()
            child.put("id", id)
            child.put("uri", DocumentsContract.buildDocumentUriUsingTree(tree, id).toString())
            child.put("name", text(1) ?: "")
            child.put("mime", text(2) ?: "")
            child.put("size", number(3).coerceAtLeast(0L))
            child.put("flags", number(4))
            child.put("modified", number(5))
            children.put(child)
          }
          val extras: Bundle? = c.extras
          if (extras?.getCharSequence(DocumentsContract.EXTRA_ERROR) != null) {
            throw IllegalStateException()
          }
          extras?.getBoolean(DocumentsContract.EXTRA_LOADING, false) ?: false
        }
        if (!isLoading) break
        if (SystemClock.elapsedRealtime() >= giveUpAt) throw IllegalStateException()
        Thread.sleep(LOADING_PAUSE_MS)
      }
      out.put("error", "")
    } catch (_: SecurityException) {
      out.put("error", "not-allowed")
    } catch (_: Exception) {
      out.put("error", "failed")
    }
    out.put("children", children)
    return out
  }

  private fun takeShared(): JSONObject = urisAnswer(SharedInbox.take())

  private fun deleteDocuments(args: JSONObject): JSONObject {
    val urisArr = args.optJSONArray("uris") ?: JSONArray()
    val uris = Array(urisArr.length()) { idx -> urisArr.optString(idx, "") }
    val reasons = Array(uris.size) { "failed" }
    val media = ArrayList<Uri>()
    val mediaIndex = ArrayList<Int>()
    for ((i, text) in uris.withIndex()) {
      try {
        val uri = Uri.parse(text)
        if (uri.scheme != ContentResolver.SCHEME_CONTENT) throw IllegalArgumentException()
        if (DocumentsContract.isDocumentUri(activity, uri)) {
          try {
            if (DocumentsContract.deleteDocument(resolver, uri)) {
              reasons[i] = ""
              continue
            }
          } catch (_: FileNotFoundException) {
            reasons[i] = "not-found"
            continue
          } catch (_: Exception) {
            // Read-only grant or provider: try the gallery route below.
          }
        }
        val item = mediaUri(uri)
        if (item != null && Build.VERSION.SDK_INT >= 30) {
          media.add(item)
          mediaIndex.add(i)
          continue
        }
        try {
          reasons[i] = if (resolver.delete(item ?: uri, null, null) > 0) "" else "not-deleted"
        } catch (_: SecurityException) {
          reasons[i] = if (item != null) "old-android" else "not-allowed"
        }
      } catch (_: FileNotFoundException) {
        reasons[i] = "not-found"
      } catch (_: SecurityException) {
        reasons[i] = "not-allowed"
      } catch (_: UnsupportedOperationException) {
        reasons[i] = "not-supported"
      } catch (_: IllegalArgumentException) {
        reasons[i] = "not-supported"
      } catch (_: Exception) {
        reasons[i] = "failed"
      }
    }
    if (media.isEmpty() || Build.VERSION.SDK_INT < 30) {
      return reasonsAnswer(reasons)
    }
    val future = CompletableFuture<JSONObject>()
    val busy = synchronized(deleteLock) {
      if (pendingDelete != null) {
        true
      } else {
        pendingDelete = PendingDelete(reasons, mediaIndex, future)
        false
      }
    }
    if (busy) {
      return reasonsAnswer(reasons)
    }
    activity.runOnUiThread {
      try {
        val sender = MediaStore.createDeleteRequest(resolver, media).intentSender
        intentSenderLauncher.launch(IntentSenderRequest.Builder(sender).build())
      } catch (_: Exception) {
        synchronized(deleteLock) { pendingDelete = null }
        for (i in mediaIndex) reasons[i] = "not-supported"
        future.complete(reasonsAnswer(reasons))
      }
    }
    return try {
      future.get()
    } catch (_: Exception) {
      synchronized(deleteLock) { pendingDelete = null }
      reasonsAnswer(reasons)
    }
  }

  private fun mediaUri(uri: Uri): Uri? {
    if (uri.authority == MediaStore.AUTHORITY) {
      return if (uri.pathSegments.firstOrNull() == "picker") null else uri
    }
    if (Build.VERSION.SDK_INT < 29 || !DocumentsContract.isDocumentUri(activity, uri)) return null
    return try {
      MediaStore.getMediaUri(activity, uri)
    } catch (_: Exception) {
      null
    }
  }

  private fun reasonsAnswer(reasons: Array<String>): JSONObject {
    val arr = JSONArray()
    for (r in reasons) arr.put(r)
    return JSONObject().put("reasons", arr)
  }
}
