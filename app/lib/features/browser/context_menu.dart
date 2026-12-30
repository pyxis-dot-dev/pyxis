import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/archive_dialogs.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/browser_dialogs.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Returns true if [fileName] is a JPEG, PNG, or WebP image supported by
/// Pyxis's pure-Rust EXIF/GPS/XMP metadata scrubber.
bool canStripExifMetadata(String fileName) {
  final last = fileName.split('/').last.toLowerCase();
  final dot = last.lastIndexOf('.');
  if (dot <= 0 || dot == last.length - 1) return false;
  final ext = last.substring(dot + 1);
  return ext == 'jpg' ||
      ext == 'jpeg' ||
      ext == 'jfif' ||
      ext == 'png' ||
      ext == 'webp';
}

/// Short uppercase badge for an audio file extension (e.g. `MP3`, `FLAC`, `OPUS`).
String audioFileBadge(String fileName) {
  final last = fileName.split('/').last;
  final dot = last.lastIndexOf('.');
  if (dot <= 0 || dot == last.length - 1) return 'AUDIO';
  final ext = last.substring(dot + 1).toUpperCase();
  return ext.length <= 5 ? ext : ext.substring(0, 5);
}

RelativeRect _menuPositionAt(BuildContext context, Offset globalPosition) {
  final overlay = Overlay.of(context).context.findRenderObject() as RenderBox;
  return RelativeRect.fromRect(
    Rect.fromLTWH(globalPosition.dx, globalPosition.dy, 0, 0),
    Offset.zero & overlay.size,
  );
}

PopupMenuItem<String> _menuItem(
  PyxisPalette p, {
  required String value,
  required String icon,
  required String label,
  Color? color,
}) {
  return PopupMenuItem<String>(
    value: value,
    height: 38,
    child: Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        PyxisIcon(icon, size: 16, color: color ?? p.muted),
        const SizedBox(width: 10),
        Flexible(
          child: Text(
            label,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(fontSize: 13.5, color: color ?? p.text),
          ),
        ),
      ],
    ),
  );
}

/// Shows a desktop-native right-click context menu for a vault file or folder
/// item at [globalPosition].
///
/// Follows standard desktop file-manager selection rules:
/// * Right-clicking an unselected item selects just that item.
/// * Right-clicking an already-selected item preserves the multi-selection so
///   Move/Copy/Tag/Compress/Export/Delete apply to the full selection.
Future<void> showVaultItemContextMenu(
  BuildContext context, {
  required Offset globalPosition,
  required PyxisAppController app,
  required BrowserController browser,
  required BrowserItem item,
  required VoidCallback onOpen,
}) async {
  final wasAlreadySelected = browser.selectedKeys.contains(item.selectionKey);
  if (!wasAlreadySelected) {
    browser.setSelectionKeys({item.selectionKey});
  }
  final readOnly = app.vaultInfo?.readOnly ?? false;
  final asksFirst = app.settings.deleteForGood ? '…' : '';
  final features = app.vaultInfo?.features;
  final single = browser.selectionCount == 1;
  final entry = item.entry;
  final isImageScrubbable = single &&
      !readOnly &&
      entry != null &&
      entry.kind == 'image' &&
      canStripExifMetadata(entry.name);
  final isSingleArchive = single &&
      !readOnly &&
      entry != null &&
      entry.kind == 'archive';

  final openLabel = item.isFolder
      ? 'Open folder'
      : (entry?.kind == 'audio' || entry?.kind == 'video')
          ? 'Play'
          : 'Open';
  final openIcon = item.isFolder
      ? 'folder'
      : (entry?.kind == 'audio' || entry?.kind == 'video')
          ? 'play'
          : 'maximize';

  final p = PyxisPalette.of(context);
  final menuItems = <PopupMenuEntry<String>>[
    if (single) _menuItem(p, value: 'open', icon: openIcon, label: openLabel),
    if (isImageScrubbable)
      _menuItem(
        p,
        value: 'strip_exif',
        icon: 'shield-check',
        label: 'Strip EXIF metadata',
      ),
    if (single || isImageScrubbable) const PopupMenuDivider(height: 8),
    if (!readOnly && single && (features?.rename ?? true))
      _menuItem(p, value: 'rename', icon: 'pencil', label: 'Rename…'),
    if (!readOnly && (features?.moveCopy ?? true)) ...[
      _menuItem(p, value: 'move', icon: 'folder-input', label: 'Move to…'),
      _menuItem(p, value: 'copy', icon: 'copy', label: 'Copy to…'),
    ],
    if (!readOnly && (features?.tags ?? true))
      _menuItem(p, value: 'tag', icon: 'tag', label: 'Add tag…'),
    if (!readOnly)
      _menuItem(p, value: 'compress', icon: 'archive', label: 'Compress…'),
    if (isSingleArchive)
      _menuItem(p, value: 'extract', icon: 'folder-up', label: 'Extract…'),
    if (!isPyxisOs && (app.platformInfo.export_ || app.platformInfo.saveToDevice))
      _menuItem(
        p,
        value: 'export',
        icon: 'folder-up',
        label: app.platformInfo.saveToDevice ? 'Save to device…' : 'Export…',
      ),
    if (!readOnly && (features?.delete ?? true)) ...[
      const PopupMenuDivider(height: 8),
      _menuItem(
        p,
        value: 'delete',
        icon: 'trash-2',
        label: browser.selectionCount > 1
            ? 'Delete ${browser.selectionCount} items$asksFirst'
            : 'Delete$asksFirst',
        color: p.danger,
      ),
    ],
  ];

  if (menuItems.isEmpty) {
    if (!wasAlreadySelected) browser.clearSelection();
    return;
  }

  final choice = await showMenu<String>(
    context: context,
    position: _menuPositionAt(context, globalPosition),
    items: menuItems,
  );
  if (choice == null || !context.mounted) {
    if (!wasAlreadySelected) browser.clearSelection();
    return;
  }

  try {
    switch (choice) {
      case 'open':
        browser.clearSelection();
        onOpen();
      case 'strip_exif':
        if (entry != null) {
          await _stripExifWithFeedback(context, app, browser, entry);
        }
      case 'rename':
        await showRenameDialog(context, browser, item);
      case 'move':
        await showMoveOrCopyDialog(context, browser, op: FfiOpKind.move);
      case 'copy':
        await showMoveOrCopyDialog(context, browser, op: FfiOpKind.copy);
      case 'tag':
        await showAddTagDialog(context, browser);
      case 'compress':
        await showCompressDialog(context, browser);
      case 'extract':
        if (entry != null) {
          await showExtractDialog(context, browser, entry);
        }
      case 'export':
        await browser.exportSelected();
      case 'delete':
        await deleteSelection(context, browser);
    }
  } finally {
    if (!wasAlreadySelected && browser.hasSelection) {
      browser.clearSelection();
    }
  }
}

Future<void> _stripExifWithFeedback(
  BuildContext context,
  PyxisAppController app,
  BrowserController browser,
  FfiEntryInfo entry,
) async {
  try {
    final res = await app.backend.stripImageMetadata(entryId: entry.id);
    if (res.hadMetadata) {
      app.notifyMediaReplaced(entry.id);
      await app.refreshVault();
      browser.setToast(
        'Removed ${formatSize(res.bytesRemoved)} of EXIF/GPS metadata.',
      );
    } else {
      browser.setToast('No EXIF or GPS metadata found — image is already clean.');
    }
  } catch (e) {
    app.setError(PyxisUiError.from(e));
  }
}

/// Shows a desktop right-click context menu for empty vault canvas space at
/// [globalPosition].
Future<void> showVaultCanvasContextMenu(
  BuildContext context, {
  required Offset globalPosition,
  required PyxisAppController app,
  required BrowserController browser,
  VoidCallback? onNewTextNote,
  VoidCallback? onNewFolder,
  VoidCallback? onAddFiles,
  VoidCallback? onAddFolder,
}) async {
  final readOnly = app.vaultInfo?.readOnly ?? false;
  final features = app.vaultInfo?.features;
  final canWrite = !readOnly && (features?.import_ ?? true);

  final p = PyxisPalette.of(context);
  final menuItems = <PopupMenuEntry<String>>[
    if (canWrite && onNewTextNote != null)
      _menuItem(p, value: 'note', icon: 'file-text', label: 'New text note…'),
    if (!readOnly && (features?.folders ?? true) && onNewFolder != null)
      _menuItem(p, value: 'folder', icon: 'folder-plus', label: 'New folder…'),
    if (canWrite && onAddFiles != null)
      _menuItem(p, value: 'add_files', icon: 'plus', label: 'Add files…'),
    if (canWrite && app.platformInfo.addFolder && onAddFolder != null)
      _menuItem(
        p,
        value: 'add_folder',
        icon: 'folder-plus',
        label: 'Add folder…',
      ),
    if (canWrite) const PopupMenuDivider(height: 8),
    if (browser.visibleItems.isNotEmpty)
      _menuItem(p, value: 'select_all', icon: 'check-check', label: 'Select all'),
    _menuItem(p, value: 'refresh', icon: 'refresh-cw', label: 'Refresh'),
  ];

  final choice = await showMenu<String>(
    context: context,
    position: _menuPositionAt(context, globalPosition),
    items: menuItems,
  );
  if (choice == null || !context.mounted) return;

  switch (choice) {
    case 'note':
      onNewTextNote?.call();
    case 'folder':
      onNewFolder?.call();
    case 'add_files':
      onAddFiles?.call();
    case 'add_folder':
      onAddFolder?.call();
    case 'select_all':
      browser.selectAllVisible();
    case 'refresh':
      await app.refreshVault();
  }
}
