import 'package:flutter/foundation.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/kdf_text.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/platform/pyxis_os.dart';

enum SidebarTab { folders, tags }

/// Manages browser navigation, filtering, sorting, multi-selection, and all
/// file-manager/import/tag mutations inside an unlocked vault.
class BrowserController extends ChangeNotifier {
  BrowserController(this.app);

  final PyxisAppController app;

  String currentFolder = '';
  String searchQuery = '';
  bool searchWholeVault = true;
  final Set<String> activeTags = {};
  SortKey sortKey = SortKey.name;
  SortDir sortDir = SortDir.asc;
  ViewMode viewMode = ViewMode.grid;
  int? gridColumns;
  bool sidebarVisible = true;
  SidebarTab sidebarTab = SidebarTab.folders;

  final Set<String> selectedKeys = {};
  String? _lastAnchorKey;
  List<FfiUndoItem>? lastUndo;
  String? toast;

  FfiEntryList get entryList =>
      app.entryList ??
      const FfiEntryList(
        entries: [],
        folders: [],
        tags: [],
        tagsReadOnly: true,
      );

  List<BrowserItem> get visibleItems => listBrowserItems(
    list: entryList,
    folder: currentFolder,
    search: searchQuery,
    searchWholeVault: searchWholeVault,
    activeTags: activeTags,
    sortKey: sortKey,
    sortDir: sortDir,
  );

  FolderNode get folderTree => buildFolderTree(entryList);

  bool get hasSelection => selectedKeys.isNotEmpty;
  int get selectionCount => selectedKeys.length;

  List<BrowserItem> get selectedItems => visibleItems
      .where((item) => selectedKeys.contains(item.selectionKey))
      .toList();

  List<FfiItemRef> selectedItemRefs() {
    final refs = <FfiItemRef>[];
    for (final key in selectedKeys) {
      if (key.startsWith('e:')) {
        refs.add(FfiItemRef.entry(id: key.substring(2)));
      } else if (key.startsWith('f:')) {
        refs.add(FfiItemRef.folder(path: key.substring(2)));
      }
    }
    return refs;
  }

  void setToast(String? msg) {
    toast = msg;
    notifyListeners();
  }

  void setGridColumns(int columns) {
    final clamped = columns.clamp(1, 5);
    if (gridColumns == clamped) return;
    gridColumns = clamped;
    app.autoLock.recordActivity();
    notifyListeners();
  }

  void navigateTo(String folder) {
    if (currentFolder == folder) return;
    currentFolder = folder;
    clearSelection();
    app.autoLock.recordActivity();
    notifyListeners();
  }

  void goUp() {
    if (currentFolder.isNotEmpty) {
      navigateTo(parentFolderOf(currentFolder));
    }
  }

  void setSearch(String query) {
    searchQuery = query;
    app.autoLock.recordActivity();
    notifyListeners();
  }

  void toggleSearchScope() {
    searchWholeVault = !searchWholeVault;
    notifyListeners();
  }

  void toggleTagFilter(String tag) {
    if (!activeTags.remove(tag)) {
      activeTags.add(tag);
    }
    app.autoLock.recordActivity();
    notifyListeners();
  }

  void clearTagFilters() {
    if (activeTags.isEmpty) return;
    activeTags.clear();
    notifyListeners();
  }

  void setSort(SortKey key, {SortDir? dir}) {
    if (dir != null) {
      sortKey = key;
      sortDir = dir;
    } else if (sortKey == key) {
      sortDir = sortDir == SortDir.asc ? SortDir.desc : SortDir.asc;
    } else {
      sortKey = key;
      sortDir = SortDir.asc;
    }
    notifyListeners();
  }

  void setViewMode(ViewMode mode) {
    if (viewMode == mode) return;
    viewMode = mode;
    notifyListeners();
  }

  void toggleSidebar() {
    sidebarVisible = !sidebarVisible;
    notifyListeners();
  }

  void setSidebarTab(SidebarTab tab) {
    sidebarTab = tab;
    notifyListeners();
  }

  // ---- Selection ---------------------------------------------------------

  void toggleSelect(String key) {
    if (!selectedKeys.remove(key)) {
      selectedKeys.add(key);
    }
    _lastAnchorKey = key;
    app.autoLock.recordActivity();
    notifyListeners();
  }

  void selectOnly(String key) {
    selectedKeys
      ..clear()
      ..add(key);
    _lastAnchorKey = key;
    app.autoLock.recordActivity();
    notifyListeners();
  }

  void selectRangeTo(String targetKey) {
    final items = visibleItems;
    final targetIdx = items.indexWhere((i) => i.selectionKey == targetKey);
    if (targetIdx < 0) return;
    final anchorIdx = _lastAnchorKey == null
        ? targetIdx
        : items.indexWhere((i) => i.selectionKey == _lastAnchorKey);
    final start = anchorIdx < 0 ? targetIdx : (anchorIdx < targetIdx ? anchorIdx : targetIdx);
    final end = anchorIdx < 0 ? targetIdx : (anchorIdx > targetIdx ? anchorIdx : targetIdx);
    for (var i = start; i <= end; i++) {
      selectedKeys.add(items[i].selectionKey);
    }
    notifyListeners();
  }

  void setSelectionKeys(Set<String> keys) {
    selectedKeys
      ..clear()
      ..addAll(keys);
    notifyListeners();
  }

  void selectAllVisible() {
    selectedKeys
      ..clear()
      ..addAll(visibleItems.map((i) => i.selectionKey));
    notifyListeners();
  }

  void clearSelection() {
    if (selectedKeys.isEmpty) return;
    selectedKeys.clear();
    _lastAnchorKey = null;
    notifyListeners();
  }

  /// Resets transient navigation/selection state when the vault locks.
  void resetOnLock() {
    currentFolder = '';
    searchQuery = '';
    activeTags.clear();
    selectedKeys.clear();
    _lastAnchorKey = null;
    lastUndo = null;
    toast = null;
    notifyListeners();
  }

  // ---- File Manager Mutations --------------------------------------------

  Future<bool> createFolder(String folderName) async {
    final trimmed = folderName.trim();
    if (trimmed.isEmpty) return false;
    final fullPath = currentFolder.isEmpty ? trimmed : '$currentFolder/$trimmed';
    app.clearError();
    try {
      await app.backend.fmMkdir(fullPath);
      await app.refreshVault();
      setToast('Created folder "$trimmed".');
      return true;
    } catch (e) {
      app.setError(e);
      return false;
    }
  }

  Future<FfiEntryInfo?> createTextNote(
    String fileName, {
    String content = '',
  }) async {
    final trimmed = fileName.trim();
    if (trimmed.isEmpty) return null;
    app.clearError();
    try {
      final created = await app.backend.createTextFile(
        folder: currentFolder,
        fileName: trimmed,
        content: content,
      );
      await app.refreshVault();
      setToast('Created "$trimmed".');
      return created;
    } catch (e) {
      app.setError(e);
      return null;
    }
  }

  Future<FfiCheckResult?> checkFileOp(FfiOpRequest request) async {
    app.clearError();
    try {
      return await app.backend.fmCheck(request);
    } catch (e) {
      app.setError(e);
      return null;
    }
  }

  Future<FfiOpResult?> applyFileOp(
    FfiOpRequest request, {
    Map<String, String>? decisions,
  }) async {
    app.clearError();
    try {
      final result = await app.backend.fmApply(request, decisions);
      if (result.undo != null && result.undo!.isNotEmpty) {
        lastUndo = result.undo;
      }
      clearSelection();
      await app.refreshVault();
      final verb = switch (request.op) {
        FfiOpKind.move => 'Moved',
        FfiOpKind.copy => 'Copied',
        FfiOpKind.rename => 'Renamed',
      };
      setToast('$verb ${plural(result.done.length, 'item')}.');
      return result;
    } catch (e) {
      app.setError(e);
      return null;
    }
  }

  Future<void> undoLast() async {
    final undo = lastUndo;
    if (undo == null || undo.isEmpty) return;
    app.clearError();
    try {
      await app.backend.fmUndo(undo);
      lastUndo = null;
      await app.refreshVault();
      setToast('Undid last move/rename.');
    } catch (e) {
      app.setError(e);
    }
  }

  Future<void> deleteSelected() async {
    final refs = selectedItemRefs();
    if (refs.isEmpty) return;
    app.clearError();
    try {
      final res = await app.backend.fmDelete(refs);
      for (final ref in refs) {
        ref.when(
          entry: (id) => app.mediaCache.evict(id),
          folder: (_) {},
        );
      }
      clearSelection();
      await app.refreshVault();
      setToast('Deleted ${plural(res.deleted.toInt(), 'file')}.');
    } catch (e) {
      app.setError(e);
    }
  }

  Future<void> exportSelected() async {
    if (isPyxisOs) {
      app.setError(
        PyxisUiError(
          code: 'not-on-this-device',
          message: 'Plaintext export is disabled on pyxisOS.',
        ),
      );
      return;
    }
    final refs = selectedItemRefs();
    if (refs.isEmpty) return;
    app.clearError();
    try {
      if (app.platformInfo.saveToDevice) {
        final saved = await app.backend.saveToDevice(refs);
        if (saved != null) {
          setToast(
            'Saved ${plural(saved.saved.toInt(), 'file')} (${formatSize(saved.bytes.toInt())}).',
          );
        }
      } else {
        final exported = await app.backend.fmExport(refs);
        if (exported != null) {
          setToast(
            'Exported ${plural(exported.files.toInt(), 'file')} to ${exported.dest}.',
          );
        }
      }
    } catch (e) {
      app.setError(e);
    }
  }

  // ---- Tags --------------------------------------------------------------

  Future<void> addTagToSelection(String tag) async {
    final refs = selectedItemRefs();
    final cleaned = normalizeTag(tag);
    if (refs.isEmpty || cleaned.isEmpty) return;
    app.clearError();
    try {
      final res = await app.backend.tagsAdd(refs, cleaned);
      await app.refreshVault();
      setToast('Added tag "${res.tag}" to ${plural(res.changed.toInt(), 'file')}.');
    } catch (e) {
      app.setError(e);
    }
  }

  Future<void> removeTagFromSelection(String tag) async {
    final refs = selectedItemRefs();
    if (refs.isEmpty) return;
    app.clearError();
    try {
      final res = await app.backend.tagsRemove(refs, tag);
      await app.refreshVault();
      setToast('Removed tag "${res.tag}" from ${plural(res.changed.toInt(), 'file')}.');
    } catch (e) {
      app.setError(e);
    }
  }

  Future<void> renameGlobalTag(String from, String to) async {
    final cleaned = normalizeTag(to);
    if (cleaned.isEmpty) return;
    app.clearError();
    try {
      final res = await app.backend.tagsRename(from, cleaned);
      if (activeTags.remove(from)) activeTags.add(res.tag);
      await app.refreshVault();
      setToast('Renamed tag "$from" to "${res.tag}".');
    } catch (e) {
      app.setError(e);
    }
  }

  Future<void> deleteGlobalTag(String tag) async {
    app.clearError();
    try {
      await app.backend.tagsDelete(tag);
      activeTags.remove(tag);
      await app.refreshVault();
      setToast('Deleted tag "$tag".');
    } catch (e) {
      app.setError(e);
    }
  }

  // ---- Imports (returns AddResult so UI can prompt for wipe/grow) --------

  Future<FfiAddResult?> startAddFiles({bool? wipe, bool? delete}) async {
    app.clearError();
    try {
      final res = await app.backend.addFiles(
        prefix: currentFolder,
        wipe: wipe ?? app.settings.wipeAfterImport,
        delete: delete ?? app.settings.deleteAfterImport,
      );
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.setError(e);
      return null;
    }
  }

  Future<FfiAddResult?> startAddFolder({bool? wipe, bool? delete}) async {
    app.clearError();
    try {
      final res = await app.backend.addFolder(
        prefix: currentFolder,
        wipe: wipe ?? app.settings.wipeAfterImport,
        delete: delete ?? app.settings.deleteAfterImport,
      );
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.setError(e);
      return null;
    }
  }

  Future<FfiAddResult?> startImportShared({bool? delete}) async {
    app.clearError();
    try {
      final res = await app.backend.importShared(
        prefix: currentFolder,
        delete: delete ?? app.settings.deleteAfterImport,
      );
      app.sharedWaitingCount = await app.backend.sharedWaiting();
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.setError(e);
      return null;
    }
  }

  Future<FfiAddResult?> confirmPendingImport(
    String token, {
    required bool wipe,
    bool? delete,
  }) async {
    app.clearError();
    try {
      final res = await app.backend.confirmImport(
        token: token,
        wipe: wipe,
        delete: delete,
      );
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.setError(e);
      return null;
    }
  }

  Future<FfiAddResult?> confirmPendingGrow(String token) async {
    app.clearError();
    try {
      final res = await app.backend.confirmContainerGrow(token);
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.setError(e);
      return null;
    }
  }

  Future<void> _afterAdd(FfiAddResult res) async {
    app.progress = null;
    if (res.pending == null && res.pendingGrow == null) {
      await app.refreshVault();
      final msg = describeAdd(res);
      if (msg.isNotEmpty) setToast(msg);
    }
  }

  // ---- In-vault archives (ZIP / 7z / RAR) --------------------------------

  Future<FfiArchiveInspection> inspectArchive(
    String entryId, {
    String? password,
  }) {
    app.autoLock.recordActivity();
    return app.backend.inspectArchive(entryId, password: password);
  }

  Future<FfiCreateArchiveResult> createArchive(FfiCreateArchiveRequest request) async {
    app.clearError();
    app.autoLock.recordActivity();
    try {
      final res = await app.backend.createArchive(request);
      app.progress = null;
      if (!res.cancelled) {
        clearSelection();
        await app.refreshVault();
        final deletedSuffix = res.originalsDeleted > BigInt.zero
            ? ' · deleted ${plural(res.originalsDeleted.toInt(), 'original')}'
            : '';
        setToast(
          'Created "${res.name}" (${formatSize(res.size.toInt())}, '
          '${plural(res.filesArchived.toInt(), 'file')})$deletedSuffix.',
        );
      } else {
        setToast('Compression cancelled.');
      }
      return res;
    } catch (e) {
      app.progress = null;
      rethrow;
    }
  }

  Future<FfiExtractResult> extractArchive(FfiExtractRequest request) async {
    app.clearError();
    app.autoLock.recordActivity();
    // Keep the vault open until the extraction ends; lock then if the
    // idle time ran out meanwhile.
    app.autoLock.beginHold();
    try {
      final res = await app.backend.extractArchive(request);
      app.progress = null;
      clearSelection();
      await app.refreshVault();
      if (res.cancelled) {
        setToast(
          'Extraction cancelled (${plural(res.extractedFiles.toInt(), 'file')} extracted).',
        );
      } else {
        final destLabel = res.destFolder.isEmpty ? 'vault root' : '"${res.destFolder}/"';
        final skippedSuffix = res.skipped.isNotEmpty
            ? ' (${res.skipped.length} skipped)'
            : '';
        final deletedSuffix = res.archiveDeleted ? ' · archive deleted' : '';
        setToast(
          'Extracted ${plural(res.extractedFiles.toInt(), 'file')} into '
          '$destLabel$skippedSuffix$deletedSuffix.',
        );
      }
      return res;
    } catch (e) {
      app.progress = null;
      rethrow;
    } finally {
      app.autoLock.endHold();
    }
  }

  /// Copies files out of an open disc image into the vault (as ciphertext,
  /// like any other import), then refreshes the listing.
  Future<FfiDiscExtractResult> extractDisc(
    FfiDiscExtractRequest request,
  ) async {
    app.clearError();
    app.autoLock.recordActivity();
    app.autoLock.beginHold();
    try {
      final res = await app.backend.extractDisc(request);
      app.progress = null;
      await app.refreshVault();
      if (res.cancelled) {
        setToast(
          'Extraction cancelled (${plural(res.extractedFiles.toInt(), 'file')} extracted).',
        );
      } else {
        final destLabel = res.destFolder.isEmpty
            ? 'vault root'
            : '"${res.destFolder}/"';
        final skipped = res.skipped.length + res.failed.length;
        final skippedSuffix = skipped > 0 ? ' ($skipped skipped)' : '';
        setToast(
          'Extracted ${plural(res.extractedFiles.toInt(), 'file')} into '
          '$destLabel$skippedSuffix.',
        );
      }
      return res;
    } catch (e) {
      app.progress = null;
      rethrow;
    } finally {
      app.autoLock.endHold();
    }
  }
}
