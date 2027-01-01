import 'package:flutter/foundation.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/kdf_text.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/platform/pyxis_os.dart';

enum SidebarTab { folders, tags }

/// Formats a desktop export summary including cancelled state and skipped items.
String describeExport(FfiExportResult exported) {
  final files = exported.files.toInt();
  final parts = <String>[];
  if (exported.cancelled) {
    parts.add(
      files > 0
          ? 'Export cancelled (${plural(files, 'file')} exported to ${exported.dest}).'
          : 'Export cancelled.',
    );
  } else {
    parts.add('Exported ${plural(files, 'file')} to ${exported.dest}.');
  }
  if (exported.skipped.isNotEmpty) {
    final preview = exported.skipped
        .take(3)
        .map((p) => p.reason.isEmpty ? p.from : '${p.from} (${p.reason})')
        .join('; ');
    final more = exported.skipped.length > 3 ? '…' : '';
    parts.add('Skipped ${exported.skipped.length}: $preview$more.');
  }
  return parts.join(' ');
}

/// Formats an Android "Save to device" summary including cancelled/failed items.
String describeSaveToDevice(FfiSaveResult saved) {
  final count = saved.saved.toInt();
  final bytes = saved.bytes.toInt();
  final parts = <String>[];
  if (saved.cancelled) {
    parts.add(
      count > 0
          ? 'Save cancelled (${plural(count, 'file')}, ${formatSize(bytes)} saved).'
          : 'Save cancelled.',
    );
  } else {
    parts.add('Saved ${plural(count, 'file')} (${formatSize(bytes)}).');
  }
  final failedCount = saved.failedCount.toInt();
  if (failedCount > 0) {
    final preview = saved.failed
        .take(3)
        .map((p) => p.reason.isEmpty ? p.file : '${p.file} (${p.reason})')
        .join('; ');
    final more = saved.failed.length > 3 ? '…' : '';
    final detail = preview.isEmpty ? '' : ': $preview$more';
    parts.add('${plural(failedCount, 'file')} failed$detail.');
  }
  return parts.join(' ');
}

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
  bool toastUndoable = false;
  String? toast;

  FfiEntryList get entryList =>
      app.entryList ??
      const FfiEntryList(
        entries: [],
        folders: [],
        tags: [],
        tagsReadOnly: true,
      );

  (FfiEntryList, String, String, bool, SortKey, SortDir, bool)? _itemsAreFor;
  Set<String> _itemsAreForTags = const {};
  List<BrowserItem> _items = const [];

  /// What the current folder shows. Sorted again only when something it
  /// depends on is different: the screen asks for it many times.
  List<BrowserItem> get visibleItems {
    final list = entryList;
    final wanted = (
      list,
      currentFolder,
      searchQuery,
      searchWholeVault,
      sortKey,
      sortDir,
      viewMode == ViewMode.timeline,
    );
    if (wanted != _itemsAreFor || !setEquals(activeTags, _itemsAreForTags)) {
      _items = List.unmodifiable(
        listBrowserItems(
          list: list,
          folder: currentFolder,
          search: searchQuery,
          searchWholeVault: searchWholeVault,
          activeTags: activeTags,
          sortKey: sortKey,
          sortDir: sortDir,
          timeline: viewMode == ViewMode.timeline,
        ),
      );
      _itemsAreFor = wanted;
      _itemsAreForTags = {...activeTags};
    }
    return _items;
  }

  FfiEntryList? _treeIsFor;
  FolderNode _tree = FolderNode(path: '', name: 'Vault');

  FolderNode get folderTree {
    final list = entryList;
    if (!identical(list, _treeIsFor)) {
      _tree = buildFolderTree(list);
      _treeIsFor = list;
    }
    return _tree;
  }

  /// Whether [visibleItems] are in the order of their dates, with a heading
  /// for each month.
  bool get showsMonths =>
      viewMode == ViewMode.timeline ||
      (viewMode == ViewMode.grid && sortKey == SortKey.date);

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

  void setToast(String? msg, {bool undoable = false}) {
    toast = msg;
    toastUndoable =
        msg != null && undoable && lastUndo != null && lastUndo!.isNotEmpty;
    notifyListeners();
  }

  /// Drops any pending move/rename undo state after a non-undoable mutation.
  void invalidateUndo() {
    lastUndo = null;
    toastUndoable = false;
  }

  void setGridColumns(int columns) {
    final clamped = columns.clamp(1, 5);
    if (gridColumns == clamped) return;
    gridColumns = clamped;
    app.autoLock.recordActivity();
    notifyListeners();
  }

  void navigateTo(String folder) {
    final clearingFilters =
        searchWholeVault && (searchQuery.isNotEmpty || activeTags.isNotEmpty);
    if (currentFolder == folder && !clearingFilters) return;
    currentFolder = folder;
    if (clearingFilters) {
      searchQuery = '';
      activeTags.clear();
    }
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
    app.autoLock.recordActivity();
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

  void clearFilters() {
    if (searchQuery.isEmpty && activeTags.isEmpty) return;
    searchQuery = '';
    activeTags.clear();
    app.autoLock.recordActivity();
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
      sortDir = key == SortKey.date ? SortDir.desc : SortDir.asc;
    }
    notifyListeners();
  }

  void setViewMode(ViewMode mode) {
    if (viewMode == mode) return;
    // Something selected may not be on the screen any more.
    if (mode == ViewMode.timeline || viewMode == ViewMode.timeline) {
      selectedKeys.clear();
    }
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
    toastUndoable = false;
    toast = null;
    // They have the names of the files.
    _items = const [];
    _itemsAreFor = null;
    _itemsAreForTags = const {};
    _tree = FolderNode(path: '', name: 'Vault');
    _treeIsFor = null;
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
      invalidateUndo();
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
      invalidateUndo();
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
      final hasUndo = result.undo != null && result.undo!.isNotEmpty;
      if (hasUndo) {
        lastUndo = result.undo;
      } else {
        invalidateUndo();
      }
      clearSelection();
      await app.refreshVault();
      final verb = switch (request.op) {
        FfiOpKind.move => 'Moved',
        FfiOpKind.copy => 'Copied',
        FfiOpKind.rename => 'Renamed',
      };
      setToast('$verb ${plural(result.done.length, 'item')}.', undoable: hasUndo);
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
      invalidateUndo();
      await app.refreshVault();
      setToast('Undone.');
    } catch (e) {
      app.setError(e);
    }
  }

  /// Moves the selection to the trash, or deletes it for good.
  Future<void> deleteSelected({required bool forGood}) async {
    final refs = selectedItemRefs();
    if (refs.isEmpty) return;
    app.clearError();
    final deletedFolderPaths = <String>{};
    final deletedIds = <String>{};
    for (final ref in refs) {
      ref.when(
        entry: (id) => deletedIds.add(id),
        folder: (path) => deletedFolderPaths.add(path),
      );
    }
    if (deletedFolderPaths.isNotEmpty) {
      for (final entry in entryList.entries) {
        for (final folder in deletedFolderPaths) {
          if (entry.name.startsWith('$folder/')) {
            deletedIds.add(entry.id);
            break;
          }
        }
      }
    }
    final release = app.autoLock.beginHold();
    try {
      final int deletedFiles;
      var problems = const <String>[];
      List<FfiUndoItem>? undo;
      if (forGood) {
        final res = await app.backend.fmDelete(refs);
        deletedFiles = res.deleted.toInt();
      } else {
        final res = await app.backend.fmTrash(refs);
        deletedFiles = res.files.toInt();
        problems = res.errors;
        undo = res.undo;
      }
      for (final id in deletedIds) {
        app.mediaCache.evict(id);
      }
      if (deletedIds.isNotEmpty) {
        await app.audio.removeDeletedEntries(deletedIds);
      }
      invalidateUndo();
      lastUndo = undo;
      clearSelection();
      await app.refreshVault();
      final deletedFolders = deletedFolderPaths.length;
      final what = [
        if (deletedFiles > 0 || deletedFolders == 0)
          plural(deletedFiles, 'file'),
        if (deletedFolders > 0) plural(deletedFolders, 'folder'),
      ].join(' and ');
      if (problems.isNotEmpty) app.setError(problems.join('\n'));
      setToast(
        forGood ? 'Deleted $what.' : 'Moved $what to the trash.',
        undoable: !forGood,
      );
    } catch (e) {
      app.setError(e);
    } finally {
      release();
    }
  }

  Future<void> restoreFromTrash(List<String> ids) async {
    final files = await app.backend.trashRestore(ids);
    invalidateUndo();
    await app.refreshVault();
    setToast('Restored ${plural(files, 'file')}.');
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
    final release = app.autoLock.beginHold();
    try {
      if (app.platformInfo.saveToDevice) {
        final saved = await app.backend.saveToDevice(refs);
        if (saved != null) {
          setToast(describeSaveToDevice(saved));
        }
      } else {
        final exported = await app.backend.fmExport(refs);
        if (exported != null) {
          setToast(describeExport(exported));
        }
      }
    } catch (e) {
      app.setError(e);
    } finally {
      app.clearProgress();
      release();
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
      invalidateUndo();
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
      invalidateUndo();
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
      invalidateUndo();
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
      invalidateUndo();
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
    final release = app.autoLock.beginHold();
    try {
      final res = await app.backend.addFiles(
        prefix: currentFolder,
        wipe: wipe ?? app.settings.wipeAfterImport,
        delete: delete ?? app.settings.deleteAfterImport,
      );
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.clearProgress();
      app.setError(e);
      return null;
    } finally {
      release();
    }
  }

  Future<FfiAddResult?> startAddFolder({bool? wipe, bool? delete}) async {
    app.clearError();
    final release = app.autoLock.beginHold();
    try {
      final res = await app.backend.addFolder(
        prefix: currentFolder,
        wipe: wipe ?? app.settings.wipeAfterImport,
        delete: delete ?? app.settings.deleteAfterImport,
      );
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.clearProgress();
      app.setError(e);
      return null;
    } finally {
      release();
    }
  }

  Future<FfiAddResult?> importDropped({bool? wipe, bool? delete}) async {
    app.clearError();
    final release = app.autoLock.beginHold();
    try {
      final res = await app.backend.importDropped(
        prefix: currentFolder,
        wipe: wipe ?? app.settings.wipeAfterImport,
        delete: delete ?? app.settings.deleteAfterImport,
      );
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.clearProgress();
      app.setError(e);
      return null;
    } finally {
      release();
    }
  }

  Future<FfiAddResult?> startImportShared({bool? delete}) async {
    app.clearError();
    final release = app.autoLock.beginHold();
    try {
      final res = await app.backend.importShared(
        prefix: currentFolder,
        delete: delete ?? app.settings.deleteAfterImport,
      );
      app.sharedWaitingCount = await app.backend.sharedWaiting();
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.clearProgress();
      app.setError(e);
      return null;
    } finally {
      release();
    }
  }

  Future<FfiAddResult?> confirmPendingImport(
    String token, {
    required bool wipe,
    bool? delete,
  }) async {
    app.clearError();
    final release = app.autoLock.beginHold();
    try {
      final res = await app.backend.confirmImport(
        token: token,
        wipe: wipe,
        delete: delete,
      );
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.clearProgress();
      app.setError(e);
      return null;
    } finally {
      release();
    }
  }

  Future<FfiAddResult?> confirmPendingGrow(
    String token, {
    bool emptyTrash = false,
  }) async {
    app.clearError();
    final release = app.autoLock.beginHold();
    try {
      final res = emptyTrash
          ? await app.backend.emptyTrashAndImport(token)
          : await app.backend.confirmContainerGrow(token);
      await _afterAdd(res);
      return res;
    } catch (e) {
      app.clearProgress();
      app.setError(e);
      return null;
    } finally {
      release();
    }
  }

  Future<void> _afterAdd(FfiAddResult res) async {
    app.clearProgress();
    if (res.pending == null && res.pendingGrow == null) {
      invalidateUndo();
      await app.refreshVault(enqueueNewVideoThumbs: true);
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
    final release = app.autoLock.beginHold();
    try {
      final res = await app.backend.createArchive(request);
      app.clearProgress();
      if (!res.cancelled) {
        invalidateUndo();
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
      app.clearProgress();
      rethrow;
    } finally {
      release();
    }
  }

  Future<FfiExtractResult> extractArchive(FfiExtractRequest request) async {
    app.clearError();
    app.autoLock.recordActivity();
    // Keep the vault open until the extraction ends; lock then if the
    // idle time ran out meanwhile.
    final release = app.autoLock.beginHold();
    try {
      final res = await app.backend.extractArchive(request);
      app.clearProgress();
      if (res.extractedFiles > BigInt.zero || res.archiveDeleted) {
        invalidateUndo();
      }
      clearSelection();
      await app.refreshVault(
        enqueueNewVideoThumbs: res.extractedFiles > BigInt.zero,
      );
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
      app.clearProgress();
      rethrow;
    } finally {
      release();
    }
  }

  /// Copies files out of an open disc image into the vault (as ciphertext,
  /// like any other import), then refreshes the listing.
  Future<FfiDiscExtractResult> extractDisc(
    FfiDiscExtractRequest request,
  ) async {
    app.clearError();
    app.autoLock.recordActivity();
    final release = app.autoLock.beginHold();
    try {
      final res = await app.backend.extractDisc(request);
      app.clearProgress();
      if (res.extractedFiles > BigInt.zero) {
        invalidateUndo();
      }
      await app.refreshVault(
        enqueueNewVideoThumbs: res.extractedFiles > BigInt.zero,
      );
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
      app.clearProgress();
      rethrow;
    } finally {
      release();
    }
  }
}
