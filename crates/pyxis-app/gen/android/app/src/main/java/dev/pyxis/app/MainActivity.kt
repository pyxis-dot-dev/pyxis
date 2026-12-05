package dev.pyxis.app

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge

// Pyxis: the generated MainActivity (cargo tauri android init) plus
// FLAG_SECURE and the share sheet. Copied over gen/android by
// apply-android-patches.sh.
//
// FLAG_SECURE: Android blanks this window in screenshots, screen
// recordings, casting to non-secure displays, and the recent-apps
// thumbnail, so decrypted photos don't end up in those places.
//
// Share sheet ("Share → Pyxis", intent filters in the manifest): the shared
// content:// addresses go into SharedInbox (PyxisPlugin.kt), in memory only,
// both when Pyxis starts from a share (cold start: the starting intent) and
// when it is already running (warm start: onNewIntent; launchMode is
// singleTask). Rust takes them from there (src/share.rs). Only the
// temporary read grant that comes with the share is used; Pyxis asks for no
// storage permission.
//
// Long press: the page selects an item on a long press itself (its own
// timer, then a short vibration) and cancels the "contextmenu" it gets.
// The WebView's own long-click handling (context menu, selection, drag,
// haptic) is switched off on the View, so a long press costs nothing
// there. Trade-off: no long-press paste menu in text fields (the
// keyboard's clipboard still works).
class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    window.setFlags(
      WindowManager.LayoutParams.FLAG_SECURE,
      WindowManager.LayoutParams.FLAG_SECURE,
    )
    super.onCreate(savedInstanceState)
    // Not again after a rotation or a restore (the same share).
    if (savedInstanceState == null) SharedInbox.accept(intent, packageName)
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    webView.isLongClickable = false
    webView.isHapticFeedbackEnabled = false
    webView.setOnLongClickListener { true }
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    SharedInbox.accept(intent, packageName)
  }
}
