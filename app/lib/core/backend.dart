import 'dart:convert';
import 'dart:typed_data';

import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';

/// One full-text search hit inside an encrypted text/Markdown note.
class TextSearchHit {
  const TextSearchHit({
    required this.entryId,
    required this.name,
    required this.lineNumber,
    required this.matchCount,
    required this.snippet,
  });

  final String entryId;
  final String name;
  final int lineNumber;
  final int matchCount;
  final String snippet;

  factory TextSearchHit.fromJson(Map<String, dynamic> json) => TextSearchHit(
    entryId: json['entryId'] as String? ?? '',
    name: json['name'] as String? ?? '',
    lineNumber: (json['lineNumber'] as num?)?.toInt() ?? 1,
    matchCount: (json['matchCount'] as num?)?.toInt() ?? 1,
    snippet: json['snippet'] as String? ?? '',
  );
}

/// Outcome of pure-Rust EXIF/GPS/XMP metadata stripping on an image entry.
class StripMetadataResult {
  const StripMetadataResult({
    required this.entryId,
    required this.hadMetadata,
    required this.oldSize,
    required this.newSize,
  });

  final String entryId;
  final bool hadMetadata;
  final int oldSize;
  final int newSize;

  int get bytesRemoved => oldSize > newSize ? oldSize - newSize : 0;

  factory StripMetadataResult.fromJson(Map<String, dynamic> json) =>
      StripMetadataResult(
        entryId: json['entryId'] as String? ?? '',
        hadMetadata: json['hadMetadata'] as bool? ?? false,
        oldSize: (json['oldSize'] as num?)?.toInt() ?? 0,
        newSize: (json['newSize'] as num?)?.toInt() ?? 0,
      );
}

/// One duplicate file returned by [PyxisBackend.findDuplicates].
class DuplicateEntry {
  const DuplicateEntry({
    required this.id,
    required this.name,
    required this.size,
    required this.kind,
    required this.tags,
  });

  final String id;
  final String name;
  final int size;
  final String kind;
  final List<String> tags;

  factory DuplicateEntry.fromJson(Map<String, dynamic> json) => DuplicateEntry(
    id: json['id'] as String? ?? '',
    name: json['name'] as String? ?? '',
    size: (json['size'] as num?)?.toInt() ?? 0,
    kind: json['kind'] as String? ?? 'other',
    tags: (json['tags'] as List<dynamic>? ?? const [])
        .map((e) => e.toString())
        .toList(),
  );
}

/// A group of 2+ entries with identical decrypted content bytes.
class DuplicateGroup {
  const DuplicateGroup({required this.size, required this.entries});

  final int size;
  final List<DuplicateEntry> entries;

  int get reclaimableBytes =>
      entries.length > 1 ? size * (entries.length - 1) : 0;

  factory DuplicateGroup.fromJson(Map<String, dynamic> json) => DuplicateGroup(
    size: (json['size'] as num?)?.toInt() ?? 0,
    entries: (json['entries'] as List<dynamic>? ?? const [])
        .map((e) => DuplicateEntry.fromJson(e as Map<String, dynamic>))
        .toList(),
  );
}

/// Summary of an in-vault content-hash duplicate scan.
class DuplicateScanResult {
  const DuplicateScanResult({
    required this.groups,
    required this.duplicateFiles,
    required this.reclaimableBytes,
  });

  final List<DuplicateGroup> groups;
  final int duplicateFiles;
  final int reclaimableBytes;

  factory DuplicateScanResult.fromJson(Map<String, dynamic> json) =>
      DuplicateScanResult(
        groups: (json['groups'] as List<dynamic>? ?? const [])
            .map((e) => DuplicateGroup.fromJson(e as Map<String, dynamic>))
            .toList(),
        duplicateFiles: (json['duplicateFiles'] as num?)?.toInt() ?? 0,
        reclaimableBytes: (json['reclaimableBytes'] as num?)?.toInt() ?? 0,
      );

  /// What is left of this scan when the vault holds [sizes] (entry id to
  /// size) now. A file that is gone or has another size is no longer a known
  /// copy, and one file alone is no duplicate.
  DuplicateScanResult stillIn(Map<String, int> sizes) {
    final left = [
      for (final g in groups)
        DuplicateGroup(
          size: g.size,
          entries: [
            for (final e in g.entries)
              if (sizes[e.id] == g.size) e,
          ],
        ),
    ].where((g) => g.entries.length > 1).toList();
    return DuplicateScanResult(
      groups: left,
      duplicateFiles: left.fold(0, (n, g) => n + g.entries.length - 1),
      reclaimableBytes: left.fold(0, (n, g) => n + g.reclaimableBytes),
    );
  }
}

/// Abstract contract over `PyxisHandle` so UI slices can be tested cleanly in
/// headless Flutter widget tests without loading the native shared library.
abstract class PyxisBackend {
  PyxisHandle? get rawHandle;

  Stream<PyxisEvent> subscribeEvents();
  FfiAppInfo appInfo();
  FfiPlatformInfo platformInfo();
  FfiStrengthChoices kdfPresets();
  Future<List<FfiEstimate>> kdfBenchmark();

  FfiSettingsView getSettings();
  Future<FfiSettingsView> saveSettings(FfiSettingsInput input);

  Future<FfiFolderInfo?> pickFolder();
  Future<FfiFolderInfo?> pickVault();
  Future<FfiFolderInfo> selectFolderPath(String path);

  /// The start screen's vaults. The calls below take the id of one of them.
  Future<FfiVaultList> listVaults();
  Future<FfiFolderInfo> openKnownVault(String id);

  /// Puts a vault on the list without opening it. Returns its id, or null if
  /// the picker was cancelled.
  Future<String?> addExistingVault();
  Future<String> addVaultPath(String path);
  Future<void> forgetVault(String id);
  Future<void> forgetAllVaults();

  /// Lets the user say where a missing vault is now.
  Future<String?> locateVault(String id);
  Future<void> pinVault(String id, {required bool pinned});

  /// An empty [label] is the name of the folder again.
  Future<void> setVaultLabel(String id, String label);

  /// Deletes a vault for good. [folderName] is what the user typed. Returns
  /// whether its folder is gone too.
  Future<bool> deleteVault(String id, {required String folderName});

  /// A password for the list itself.
  Future<void> listLockEnable(String password);
  Future<void> listLockUnlock(String password);
  Future<void> listLockNow();
  Future<void> listLockChangePassword({
    required String old,
    required String new_,
  });
  Future<void> listLockDisable();
  Future<void> listLockReset();
  Future<void> listLockSetWithVault({required bool enabled});
  Future<FfiQuickStatus> listQuickStatus();
  Future<void> listQuickEnable(String password);
  Future<void> listQuickUnlock();
  Future<void> listQuickDisable();
  Future<FfiFolderInfo> mobileChooseVault({
    required String name,
    required bool create,
    String? place,
  });
  Future<FfiMoveResult?> moveVault(String id);

  /// Android: a vault that another app has, such as one for a server.
  Future<FfiFolderInfo?> pickRemoteVault();

  /// Looks what was saved in the open vault since, if another app has it.
  Future<void> refreshRemote();

  /// Null if the open vault is not in another app.
  Future<FfiRemoteDetails?> remoteDetails();
  Future<void> clearRemoteCache();

  /// How much of each vault on a server is kept on this device, encrypted
  /// (0 = nothing). It is saved, and what is over it is deleted.
  Future<void> setRemoteCacheLimit(int? limitBytes);

  /// What is on this device of all vaults on servers, encrypted.
  Future<int> remoteCachedBytes();

  /// Deletes that. No vault has to be open.
  Future<void> clearAllRemoteCaches();

  /// Direct remote vault profiles (Android TV: SFTP, WebDAV HTTPS, S3).
  Future<List<FfiDirectProfile>> directRemoteList();
  Future<FfiDirectTestResult> directRemoteTest({
    required FfiDirectProfile profile,
    String? credential,
  });
  Future<FfiDirectProfile> directRemoteSave({
    required FfiDirectProfile profile,
    String? credential,
  });
  Future<void> directRemoteDelete(String profileId);
  Future<FfiDirectProfile> directRemoteSetCredentialMode({
    required String profileId,
    required String mode,
    String? credential,
  });
  Future<FfiDirectProfile> directRemoteSetPinned({
    required String profileId,
    required bool pinned,
  });
  Future<FfiFolderInfo> directRemoteSelect({
    required String profileId,
    String? serverCredential,
  });
  Future<String> directRemoteGenerateSshKey(String profileId);
  Future<String> directRemoteStageSshKeyFile({
    required String profileId,
    required String path,
    String? passphrase,
  });
  void directRemoteDiscardStagedCredential(String profileId);

  /// Ends every wait for the other app. Comes before [lock] and
  /// [onAppPaused], which could else not start: every worker may be waiting.
  void interruptRemote();

  Future<void> createVault({
    required String password,
    String? algorithm,
    String? strength,
    int? pageSize,
    int? pageCount,
  });

  /// Makes a vault for a synced folder. With [hideUsed] its size does not
  /// say how much is in it. With [large] it can have 4 TiB instead of 1.
  Future<void> createSyncedVault({
    required String password,
    required bool hideUsed,
    required bool large,
    String? algorithm,
    String? strength,
  });
  Future<void> unlock(String password);

  /// Opens the pending local vault (e.g. USB drive on Android TV) strictly
  /// read-only without creating `.pyxis.lock`.
  Future<void> unlockReadonly(String password);

  /// pyxisOS (F9): check the password against the read-only folder picked
  /// with [selectFolderPath]; nothing is written there.
  Future<void> verifyPasswordReadonly(String password);

  /// pyxisOS (F9): open the writable exposure of the vault just verified.
  Future<void> unlockVerified(String writablePath);

  /// pyxisOS (F9): drop a verified key that will not be used.
  void forgetVerified();
  Future<void> lock();
  void cancelOperation();

  /// Whether a long operation goes on, which the progress bar is for.
  bool isOperationRunning();

  Future<FfiVaultInfo> vaultInfo();
  Future<FfiEntryList> listEntries();
  Future<MediaBytes> getThumbnail(String id);
  Future<MediaBytes> getImage(String id);
  Future<String?> videoProblem(String id);
  Future<void> saveVideoThumb(String id, Uint8List bytes);
  Future<bool> generateVideoThumb(String id);

  Future<FfiAddResult> addFiles({required String prefix, bool? wipe, bool? delete});
  Future<FfiAddResult> addFolder({required String prefix, bool? wipe, bool? delete});
  Future<FfiAddResult> importDropped({required String prefix, bool? wipe, bool? delete});
  Future<FfiAddResult> confirmImport({required String token, required bool wipe, bool? delete});
  Future<FfiAddResult> confirmContainerGrow(String token);

  /// Asks again if an empty trash does not make enough room.
  Future<FfiAddResult> emptyTrashAndImport(String token);
  void discardImport(String token);
  Future<int> sharedWaiting();
  Future<FfiAddResult> importShared({required String prefix, bool? delete});
  void discardShared();

  Future<String?> exportEntry(String id);
  Future<FfiSaveResult?> saveToDevice(List<FfiItemRef> items);

  Future<FfiCheckResult> fmCheck(FfiOpRequest request);
  Future<FfiOpResult> fmApply(FfiOpRequest request, Map<String, String>? decisions);
  Future<FfiOpResult> fmUndo(List<FfiUndoItem> items);
  Future<String> fmMkdir(String path);
  Future<FfiDeleteResult> fmDelete(List<FfiItemRef> items);
  Future<FfiTrashResult> fmTrash(List<FfiItemRef> items);
  Future<List<FfiTrashItem>> trashList();

  /// Says how many files are back.
  Future<int> trashRestore(List<String> ids);
  Future<void> trashDelete(List<String> ids);
  Future<FfiExportResult?> fmExport(List<FfiItemRef> items);

  Future<FfiArchiveInspection> inspectArchive(String entryId, {String? password});
  Future<FfiExtractResult> extractArchive(FfiExtractRequest request);
  Future<FfiCreateArchiveResult> createArchive(FfiCreateArchiveRequest request);

  /// Opens a vault `.iso` for read-only browsing (one disc at a time).
  Future<FfiDiscInfo> inspectDisc(String entryId);
  Future<FfiDiscFolder> listDiscFolder({
    required String token,
    required int index,
  });
  Future<MediaBytes> getDiscImage({required String token, required int index});
  Future<String> readDiscText({required String token, required int index});
  Future<FfiPdfOpenResult> openDiscPdf({
    required String token,
    required int index,
    String? password,
  });
  Future<FfiDiscExtractResult> extractDisc(FfiDiscExtractRequest request);
  Future<void> closeDisc({String? token});

  Future<FfiTagChange> tagsAdd(List<FfiItemRef> items, String tag);
  Future<FfiTagChange> tagsRemove(List<FfiItemRef> items, String tag);
  Future<FfiTagChange> tagsRename(String from, String to);
  Future<FfiTagChange> tagsDelete(String tag);

  Future<FfiVaultSize> vaultSize();
  Future<FfiVaultDetails> vaultDetails();
  Future<FfiCapacityStatus> growContainer({int? pageCount});
  Future<FfiCompactionPlan?> containerCompactionPlan();
  Future<FfiCompactionPlan?> compactContainer();
  Future<FfiCheckView> checkContainer();

  /// Makes repair data for the open vault, or checks the vault against it and
  /// repairs what is damaged.
  Future<FfiRepaired> protectVault();

  /// Deletes the repair data of the open vault.
  Future<void> unprotectVault();

  /// What a sync app still has to bring to the open vault. Null if it is not
  /// one for a synced folder.
  Future<FfiSyncStatus?> syncStatus();

  /// What [cleanUp] would do. Null if there is nothing to gain, or if the
  /// vault is not one for a synced folder.
  Future<FfiCleanupDetails?> cleanupDetails();

  /// Makes a vault for a synced folder as small as it can be, now. All devices
  /// must have synced before. Saved changes that can't be read are only
  /// deleted with [dropUnread].
  Future<void> cleanUp({required bool dropUnread});

  /// Copies everything into a new vault at [dest]: for a synced folder, or
  /// with a single file. The open vault stays as it is, and the new one has
  /// another master key.
  Future<void> convertVault({
    required String dest,
    required String password,
    required bool toSynced,
    required bool hideUsed,
    required bool large,
  });

  /// Copies the version open here into a new vault next to this one, or in a
  /// picked folder. Returns its path, or null if the picker was cancelled.
  Future<String?> saveOpenVersion({required bool choosePlace});

  /// The copies of the open vault next to it that can be merged.
  Future<List<FfiMergeCopy>> mergeCopies();

  /// Another vault folder to merge. Null if the picker was cancelled.
  Future<FfiMergeCopy?> pickMergeFolder();

  /// Lets the user choose the keyfile of the other vault. Returns its name.
  Future<String?> pickMergeKeyfile();

  /// Opens a copy read-only and says what merging it would do.
  Future<FfiMergePreview> openMerge(String path, {String? password});

  /// Does what the last [openMerge] said. Unless [grow] is set, it fails with
  /// `container-needs-growth` if the vault has to grow for it.
  Future<void> runMerge(FfiMergeDecision decision, {required bool grow});

  /// Lets go of the other copy and its key.
  Future<void> closeMerge();
  Future<String?> pickRecoverDest();

  /// Android: where a recovered vault called [name] goes; [place] is the
  /// "Where to keep it" choice (`app`, `default`, `pick`). Null if the
  /// folder picker was cancelled.
  Future<String?> recoverDestFromName(String name, {String? place});

  /// Android: where a copy of the open vault called [name] goes, for
  /// [convertVault]. With [toSynced], the folder that the user picks can also
  /// be in another app. Null if the folder picker was cancelled.
  Future<FfiCopyDest?> copyDestFromName(
    String name, {
    required String place,
    required bool toSynced,
  });
  Future<FfiSalvageView> recoverContainer({
    required String dest,
    required String password,
    required bool includePartial,
  });

  /// pyxisOS (F8): recover a (possibly read-only) container vault at [source]
  /// into an existing, empty directory [dest] without an open session.
  Future<FfiSalvageView> recoverContainerIntoDir({
    required String source,
    required String dest,
    required String sourcePassword,
    required String destPassword,
    required bool includePartial,
  });
  Future<void> changePassword({
    required String currentPassword,
    required String newPassword,
    String? strength,
  });
  Future<FfiRekeyResult> rekeyVault(String password);

  Future<FfiQuickStatus> quickStatus();
  Future<void> quickUnlock();
  Future<void> quickEnable({
    required String password,
    String? preset,
    FfiQuickPolicy? policy,
    required bool autoPrompt,
  });
  Future<FfiQuickPolicyChange> quickSetPolicy({
    String? preset,
    FfiQuickPolicy? policy,
    required bool autoPrompt,
    String? password,
  });
  Future<void> quickDisable();
  Future<void> quickLockRequirePassword();

  Future<FfiPdfOpenResult> openPdf({
    required String entryId,
    String? password,
  });
  Future<MediaBytes> renderPdfPage({
    required String docToken,
    required int pageIndex,
    required int targetWidthPx,
  });
  Future<List<FfiPdfSearchHit>> searchPdf({
    required String docToken,
    required String query,
  });
  Future<void> closePdf({String? docToken});

  Future<String> readTextFile({required String entryId});
  Future<FfiEntryInfo> saveTextFile({
    required String entryId,
    required String content,
  });
  Future<FfiEntryInfo> createTextFile({
    required String folder,
    required String fileName,
    required String content,
  });
  Future<List<TextSearchHit>> searchTextFiles({required String query});
  Future<StripMetadataResult> stripImageMetadata({required String entryId});
  Future<DuplicateScanResult> findDuplicates();
  Future<FfiFoundDates> findDates();

  Future<String?> pickKeyfile();
  Future<String> useKeyfile(String path);
  Future<String?> generateKeyfile();
  Future<void> clearPendingKeyfile();
  Future<String> generateRecoveryKey({required String currentPassword});
  Future<void> removeRecoveryKey({required String currentPassword});
  Future<void> unlockWithRecoveryKey({
    required String recoveryKey,
    required String newPassword,
    required bool keepRecovery,
    required bool usePendingKeyfile,
  });
  Future<void> setKeyfile({
    required String currentPassword,
    required bool attachPending,
  });

  Future<void> onAppPaused();
  Future<int> onAppResumed();
  void onWindowHidden();
  void onDragDrop(String kind, List<String> paths);
  void recordWatchdogProbe(int delayMs);
  Future<FfiMainThreadLag> diagPing();
  Future<void> shutdown();
}

/// Production backend backed by `flutter_rust_bridge` [PyxisHandle].
class FfiPyxisBackend implements PyxisBackend {
  FfiPyxisBackend(this._handle);

  final PyxisHandle _handle;

  @override
  PyxisHandle get rawHandle => _handle;

  @override
  Stream<PyxisEvent> subscribeEvents() => _handle.subscribeEvents();
  @override
  FfiAppInfo appInfo() => _handle.appInfo();
  @override
  FfiPlatformInfo platformInfo() => _handle.platformInfo();
  @override
  FfiStrengthChoices kdfPresets() => kdfPresetsFn();
  @override
  Future<List<FfiEstimate>> kdfBenchmark() => _handle.kdfBenchmark();
  @override
  FfiSettingsView getSettings() => _handle.getSettings();
  @override
  Future<FfiSettingsView> saveSettings(FfiSettingsInput input) =>
      _handle.saveSettings(settings: input);
  @override
  Future<FfiFolderInfo?> pickFolder() => _handle.pickFolder();
  @override
  Future<FfiFolderInfo?> pickVault() => _handle.pickVault();
  @override
  Future<FfiFolderInfo> selectFolderPath(String path) =>
      _handle.selectFolderPath(path: path);
  @override
  Future<FfiVaultList> listVaults() => _handle.listVaults();
  @override
  Future<FfiFolderInfo> openKnownVault(String id) =>
      _handle.openKnownVault(id: id);
  @override
  Future<String?> addExistingVault() => _handle.addExistingVault();
  @override
  Future<String> addVaultPath(String path) => _handle.addVaultPath(path: path);
  @override
  Future<void> forgetVault(String id) => _handle.forgetVault(id: id);
  @override
  Future<void> forgetAllVaults() => _handle.forgetAllVaults();
  @override
  Future<String?> locateVault(String id) => _handle.locateVault(id: id);
  @override
  Future<void> pinVault(String id, {required bool pinned}) =>
      _handle.pinVault(id: id, pinned: pinned);
  @override
  Future<void> setVaultLabel(String id, String label) =>
      _handle.setVaultLabel(id: id, label: label);
  @override
  Future<bool> deleteVault(String id, {required String folderName}) =>
      _handle.deleteVault(id: id, folderName: folderName);
  @override
  Future<void> listLockEnable(String password) =>
      _handle.listLockEnable(password: password);
  @override
  Future<void> listLockUnlock(String password) =>
      _handle.listLockUnlock(password: password);
  @override
  Future<void> listLockNow() => _handle.listLockNow();
  @override
  Future<void> listLockChangePassword({
    required String old,
    required String new_,
  }) => _handle.listLockChangePassword(old: old, new_: new_);
  @override
  Future<void> listLockDisable() => _handle.listLockDisable();
  @override
  Future<void> listLockReset() => _handle.listLockReset();
  @override
  Future<void> listLockSetWithVault({required bool enabled}) =>
      _handle.listLockSetWithVault(enabled: enabled);
  @override
  Future<FfiQuickStatus> listQuickStatus() => _handle.listQuickStatus();
  @override
  Future<void> listQuickEnable(String password) =>
      _handle.listQuickEnable(password: password);
  @override
  Future<void> listQuickUnlock() => _handle.listQuickUnlock();
  @override
  Future<void> listQuickDisable() => _handle.listQuickDisable();
  @override
  Future<FfiFolderInfo> mobileChooseVault({
    required String name,
    required bool create,
    String? place,
  }) => _handle.mobileChooseVault(name: name, create: create, place: place);
  @override
  Future<FfiMoveResult?> moveVault(String id) => _handle.moveVault(id: id);
  @override
  Future<FfiFolderInfo?> pickRemoteVault() => _handle.pickRemoteVault();
  @override
  Future<void> refreshRemote() => _handle.refreshRemote();
  @override
  Future<FfiRemoteDetails?> remoteDetails() => _handle.remoteDetails();
  @override
  Future<void> clearRemoteCache() => _handle.clearRemoteCache();
  @override
  Future<void> setRemoteCacheLimit(int? limitBytes) =>
      _handle.setRemoteCacheLimit(
        limitBytes: limitBytes == null ? null : BigInt.from(limitBytes),
      );
  @override
  Future<int> remoteCachedBytes() async =>
      (await _handle.remoteCachedBytes()).toInt();
  @override
  Future<void> clearAllRemoteCaches() => _handle.clearAllRemoteCaches();
  @override
  Future<List<FfiDirectProfile>> directRemoteList() =>
      _handle.directRemoteList();
  @override
  Future<FfiDirectTestResult> directRemoteTest({
    required FfiDirectProfile profile,
    String? credential,
  }) => _handle.directRemoteTest(profile: profile, credential: credential);
  @override
  Future<FfiDirectProfile> directRemoteSave({
    required FfiDirectProfile profile,
    String? credential,
  }) => _handle.directRemoteSave(profile: profile, credential: credential);
  @override
  Future<void> directRemoteDelete(String profileId) =>
      _handle.directRemoteDelete(profileId: profileId);
  @override
  Future<FfiDirectProfile> directRemoteSetCredentialMode({
    required String profileId,
    required String mode,
    String? credential,
  }) => _handle.directRemoteSetCredentialMode(
    profileId: profileId,
    mode: mode,
    credential: credential,
  );
  @override
  Future<FfiDirectProfile> directRemoteSetPinned({
    required String profileId,
    required bool pinned,
  }) => _handle.directRemoteSetPinned(profileId: profileId, pinned: pinned);
  @override
  Future<FfiFolderInfo> directRemoteSelect({
    required String profileId,
    String? serverCredential,
  }) => _handle.directRemoteSelect(
    profileId: profileId,
    serverCredential: serverCredential,
  );
  @override
  Future<String> directRemoteGenerateSshKey(String profileId) =>
      _handle.directRemoteGenerateSshKey(profileId: profileId);
  @override
  Future<String> directRemoteStageSshKeyFile({
    required String profileId,
    required String path,
    String? passphrase,
  }) => _handle.directRemoteStageSshKeyFile(
    profileId: profileId,
    path: path,
    passphrase: passphrase,
  );
  @override
  void directRemoteDiscardStagedCredential(String profileId) =>
      _handle.directRemoteDiscardStagedCredential(profileId: profileId);
  @override
  void interruptRemote() => _handle.interruptRemote();
  @override
  Future<void> createVault({
    required String password,
    String? algorithm,
    String? strength,
    int? pageSize,
    int? pageCount,
  }) => _handle.createVault(
    password: password,
    algorithm: algorithm,
    strength: strength,
    pageSize: pageSize,
    pageCount: pageCount,
  );
  @override
  Future<void> createSyncedVault({
    required String password,
    required bool hideUsed,
    required bool large,
    String? algorithm,
    String? strength,
  }) => _handle.createSyncedVault(
    password: password,
    algorithm: algorithm,
    strength: strength,
    hideUsed: hideUsed,
    large: large,
  );
  @override
  Future<void> unlock(String password) => _handle.unlock(password: password);
  @override
  Future<void> unlockReadonly(String password) =>
      _handle.unlockReadonly(password: password);
  @override
  Future<void> verifyPasswordReadonly(String password) =>
      _handle.verifyPasswordReadonly(password: password);
  @override
  Future<void> unlockVerified(String writablePath) =>
      _handle.unlockVerified(writablePath: writablePath);
  @override
  void forgetVerified() => _handle.forgetVerified();
  @override
  Future<void> lock() => _handle.lock();
  @override
  void cancelOperation() => _handle.cancelOperation();
  @override
  bool isOperationRunning() => _handle.isOperationRunning();
  @override
  Future<FfiVaultInfo> vaultInfo() => _handle.vaultInfo();
  @override
  Future<FfiEntryList> listEntries() => _handle.listEntries();
  @override
  Future<MediaBytes> getThumbnail(String id) => _handle.getThumbnail(id: id);
  @override
  Future<MediaBytes> getImage(String id) => _handle.getImage(id: id);
  @override
  @override
  Future<String?> videoProblem(String id) => _handle.videoProblem(id: id);
  @override
  Future<void> saveVideoThumb(String id, Uint8List bytes) =>
      _handle.saveVideoThumb(id: id, bytes: bytes);
  @override
  Future<bool> generateVideoThumb(String id) =>
      _handle.generateVideoThumb(id: id);
  @override
  Future<FfiAddResult> addFiles({
    required String prefix,
    bool? wipe,
    bool? delete,
  }) => _handle.addFiles(prefix: prefix, wipe: wipe, delete: delete);
  @override
  Future<FfiAddResult> addFolder({
    required String prefix,
    bool? wipe,
    bool? delete,
  }) => _handle.addFolder(prefix: prefix, wipe: wipe, delete: delete);
  @override
  Future<FfiAddResult> importDropped({
    required String prefix,
    bool? wipe,
    bool? delete,
  }) => _handle.importDropped(prefix: prefix, wipe: wipe, delete: delete);
  @override
  Future<FfiAddResult> confirmImport({
    required String token,
    required bool wipe,
    bool? delete,
  }) => _handle.confirmImport(token: token, wipe: wipe, delete: delete);
  @override
  Future<FfiAddResult> confirmContainerGrow(String token) =>
      _handle.confirmContainerGrow(token: token);
  @override
  Future<FfiAddResult> emptyTrashAndImport(String token) =>
      _handle.emptyTrashAndImport(token: token);
  @override
  void discardImport(String token) => _handle.discardImport(token: token);
  @override
  Future<int> sharedWaiting() async => (await _handle.sharedWaiting()).toInt();
  @override
  Future<FfiAddResult> importShared({required String prefix, bool? delete}) =>
      _handle.importShared(prefix: prefix, delete: delete);
  @override
  void discardShared() => _handle.discardShared();
  @override
  Future<String?> exportEntry(String id) => _handle.exportEntry(id: id);
  @override
  Future<FfiSaveResult?> saveToDevice(List<FfiItemRef> items) =>
      _handle.saveToDevice(items: items);
  @override
  Future<FfiCheckResult> fmCheck(FfiOpRequest request) =>
      _handle.fmCheck(request: request);
  @override
  Future<FfiOpResult> fmApply(
    FfiOpRequest request,
    Map<String, String>? decisions,
  ) => _handle.fmApply(request: request, decisions: decisions);
  @override
  Future<FfiOpResult> fmUndo(List<FfiUndoItem> items) =>
      _handle.fmUndo(items: items);
  @override
  Future<String> fmMkdir(String path) => _handle.fmMkdir(path: path);
  @override
  Future<FfiDeleteResult> fmDelete(List<FfiItemRef> items) =>
      _handle.fmDelete(items: items);
  @override
  Future<FfiTrashResult> fmTrash(List<FfiItemRef> items) =>
      _handle.fmTrash(items: items);
  @override
  Future<List<FfiTrashItem>> trashList() => _handle.trashList();
  @override
  Future<int> trashRestore(List<String> ids) async =>
      (await _handle.trashRestore(ids: ids)).toInt();
  @override
  Future<void> trashDelete(List<String> ids) => _handle.trashDelete(ids: ids);
  @override
  Future<FfiExportResult?> fmExport(List<FfiItemRef> items) =>
      _handle.fmExport(items: items);
  @override
  Future<FfiArchiveInspection> inspectArchive(
    String entryId, {
    String? password,
  }) => _handle.inspectArchive(entryId: entryId, password: password);
  @override
  Future<FfiExtractResult> extractArchive(FfiExtractRequest request) =>
      _handle.extractArchive(request: request);
  @override
  Future<FfiCreateArchiveResult> createArchive(
    FfiCreateArchiveRequest request,
  ) => _handle.createArchive(request: request);
  @override
  Future<FfiDiscInfo> inspectDisc(String entryId) =>
      _handle.inspectDisc(entryId: entryId);
  @override
  Future<FfiDiscFolder> listDiscFolder({
    required String token,
    required int index,
  }) => _handle.listDiscFolder(token: token, index: index);
  @override
  Future<MediaBytes> getDiscImage({
    required String token,
    required int index,
  }) => _handle.getDiscImage(token: token, index: index);
  @override
  Future<String> readDiscText({required String token, required int index}) =>
      _handle.readDiscText(token: token, index: index);
  @override
  Future<FfiPdfOpenResult> openDiscPdf({
    required String token,
    required int index,
    String? password,
  }) => _handle.openDiscPdf(token: token, index: index, password: password);
  @override
  Future<FfiDiscExtractResult> extractDisc(FfiDiscExtractRequest request) =>
      _handle.extractDisc(request: request);
  @override
  Future<void> closeDisc({String? token}) => _handle.closeDisc(token: token);
  @override
  Future<FfiTagChange> tagsAdd(List<FfiItemRef> items, String tag) =>
      _handle.tagsAdd(items: items, tag: tag);
  @override
  Future<FfiTagChange> tagsRemove(List<FfiItemRef> items, String tag) =>
      _handle.tagsRemove(items: items, tag: tag);
  @override
  Future<FfiTagChange> tagsRename(String from, String to) =>
      _handle.tagsRename(from: from, to: to);
  @override
  Future<FfiTagChange> tagsDelete(String tag) => _handle.tagsDelete(tag: tag);
  @override
  Future<FfiVaultSize> vaultSize() => _handle.vaultSize();
  @override
  Future<FfiVaultDetails> vaultDetails() => _handle.vaultDetails();
  @override
  Future<FfiCapacityStatus> growContainer({int? pageCount}) =>
      _handle.growContainer(pageCount: pageCount);
  @override
  Future<FfiCompactionPlan?> containerCompactionPlan() =>
      _handle.containerCompactionPlan();
  @override
  Future<FfiCompactionPlan?> compactContainer() => _handle.compactContainer();
  @override
  Future<FfiCheckView> checkContainer() => _handle.checkContainer();
  @override
  Future<FfiRepaired> protectVault() => _handle.protectVault();
  @override
  Future<void> unprotectVault() => _handle.unprotectVault();
  @override
  Future<FfiSyncStatus?> syncStatus() => _handle.syncStatus();
  @override
  Future<FfiCleanupDetails?> cleanupDetails() => _handle.cleanupDetails();
  @override
  Future<void> cleanUp({required bool dropUnread}) =>
      _handle.cleanUp(dropUnread: dropUnread);
  @override
  Future<void> convertVault({
    required String dest,
    required String password,
    required bool toSynced,
    required bool hideUsed,
    required bool large,
  }) => _handle.convertVault(
    dest: dest,
    password: password,
    toSynced: toSynced,
    hideUsed: hideUsed,
    large: large,
  );
  @override
  Future<String?> saveOpenVersion({required bool choosePlace}) =>
      _handle.saveOpenVersion(choosePlace: choosePlace);
  @override
  Future<List<FfiMergeCopy>> mergeCopies() => _handle.mergeCopies();
  @override
  Future<FfiMergeCopy?> pickMergeFolder() => _handle.pickMergeFolder();
  @override
  Future<String?> pickMergeKeyfile() => _handle.pickMergeKeyfile();
  @override
  Future<FfiMergePreview> openMerge(String path, {String? password}) =>
      _handle.openMerge(path: path, password: password);
  @override
  Future<void> runMerge(FfiMergeDecision decision, {required bool grow}) =>
      _handle.runMerge(decision: decision, grow: grow);
  @override
  Future<void> closeMerge() => _handle.closeMerge();
  @override
  Future<String?> pickRecoverDest() => _handle.pickRecoverDest();
  @override
  Future<String?> recoverDestFromName(String name, {String? place}) =>
      _handle.recoverDestFromName(name: name, place: place);
  @override
  Future<FfiCopyDest?> copyDestFromName(
    String name, {
    required String place,
    required bool toSynced,
  }) => _handle.copyDestFromName(name: name, place: place, toSynced: toSynced);
  @override
  Future<FfiSalvageView> recoverContainer({
    required String dest,
    required String password,
    required bool includePartial,
  }) => _handle.recoverContainer(
    dest: dest,
    password: password,
    includePartial: includePartial,
  );
  @override
  Future<FfiSalvageView> recoverContainerIntoDir({
    required String source,
    required String dest,
    required String sourcePassword,
    required String destPassword,
    required bool includePartial,
  }) => _handle.recoverContainerIntoDir(
    source: source,
    dest: dest,
    sourcePassword: sourcePassword,
    destPassword: destPassword,
    includePartial: includePartial,
  );
  @override
  Future<void> changePassword({
    required String currentPassword,
    required String newPassword,
    String? strength,
  }) => _handle.changePassword(
    currentPassword: currentPassword,
    newPassword: newPassword,
    strength: strength,
  );
  @override
  Future<FfiRekeyResult> rekeyVault(String password) =>
      _handle.rekeyVault(password: password);
  @override
  Future<FfiQuickStatus> quickStatus() => _handle.quickStatus();
  @override
  Future<void> quickUnlock() => _handle.quickUnlock();
  @override
  Future<void> quickEnable({
    required String password,
    String? preset,
    FfiQuickPolicy? policy,
    required bool autoPrompt,
  }) => _handle.quickEnable(
    password: password,
    preset: preset,
    policy: policy,
    autoPrompt: autoPrompt,
  );
  @override
  Future<FfiQuickPolicyChange> quickSetPolicy({
    String? preset,
    FfiQuickPolicy? policy,
    required bool autoPrompt,
    String? password,
  }) => _handle.quickSetPolicy(
    preset: preset,
    policy: policy,
    autoPrompt: autoPrompt,
    password: password,
  );
  @override
  Future<void> quickDisable() => _handle.quickDisable();
  @override
  Future<void> quickLockRequirePassword() =>
      _handle.quickLockRequirePassword();
  @override
  Future<FfiPdfOpenResult> openPdf({
    required String entryId,
    String? password,
  }) => _handle.openPdf(entryId: entryId, password: password);
  @override
  Future<MediaBytes> renderPdfPage({
    required String docToken,
    required int pageIndex,
    required int targetWidthPx,
  }) => _handle.renderPdfPage(
    docToken: docToken,
    pageIndex: pageIndex,
    targetWidthPx: targetWidthPx,
  );
  @override
  Future<List<FfiPdfSearchHit>> searchPdf({
    required String docToken,
    required String query,
  }) => _handle.searchPdf(docToken: docToken, query: query);
  @override
  Future<void> closePdf({String? docToken}) =>
      _handle.closePdf(docToken: docToken);
  @override
  Future<String> readTextFile({required String entryId}) =>
      _handle.readTextFile(entryId: entryId);
  @override
  Future<FfiEntryInfo> saveTextFile({
    required String entryId,
    required String content,
  }) => _handle.saveTextFile(entryId: entryId, content: content);
  @override
  Future<FfiEntryInfo> createTextFile({
    required String folder,
    required String fileName,
    required String content,
  }) => _handle.createTextFile(
    folder: folder,
    fileName: fileName,
    content: content,
  );
  @override
  Future<List<TextSearchHit>> searchTextFiles({required String query}) async {
    final raw = await _handle.searchTextFiles(query: query);
    final decoded = jsonDecode(raw) as List<dynamic>;
    return decoded
        .map((e) => TextSearchHit.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  @override
  Future<StripMetadataResult> stripImageMetadata({
    required String entryId,
  }) async {
    final raw = await _handle.stripImageMetadata(entryId: entryId);
    return StripMetadataResult.fromJson(
      jsonDecode(raw) as Map<String, dynamic>,
    );
  }

  @override
  Future<FfiFoundDates> findDates() => _handle.findDates();

  @override
  Future<DuplicateScanResult> findDuplicates() async {
    final raw = await _handle.findDuplicates();
    return DuplicateScanResult.fromJson(
      jsonDecode(raw) as Map<String, dynamic>,
    );
  }

  @override
  Future<String?> pickKeyfile() => _handle.pickKeyfile();

  @override
  Future<String> useKeyfile(String path) => _handle.useKeyfile(path: path);
  @override
  Future<String?> generateKeyfile() => _handle.generateKeyfile();
  @override
  Future<void> clearPendingKeyfile() => _handle.clearPendingKeyfile();
  @override
  Future<String> generateRecoveryKey({required String currentPassword}) =>
      _handle.generateRecoveryKey(currentPassword: currentPassword);
  @override
  Future<void> removeRecoveryKey({required String currentPassword}) =>
      _handle.removeRecoveryKey(currentPassword: currentPassword);
  @override
  Future<void> unlockWithRecoveryKey({
    required String recoveryKey,
    required String newPassword,
    required bool keepRecovery,
    required bool usePendingKeyfile,
  }) => _handle.unlockWithRecoveryKey(
    recoveryKey: recoveryKey,
    newPassword: newPassword,
    keepRecovery: keepRecovery,
    usePendingKeyfile: usePendingKeyfile,
  );
  @override
  Future<void> setKeyfile({
    required String currentPassword,
    required bool attachPending,
  }) => _handle.setKeyfile(
    currentPassword: currentPassword,
    attachPending: attachPending,
  );

  @override
  Future<void> onAppPaused() => _handle.onAppPaused();
  @override
  Future<int> onAppResumed() async => (await _handle.onAppResumed()).toInt();
  @override
  void onWindowHidden() => _handle.onWindowHidden();
  @override
  void onDragDrop(String kind, List<String> paths) =>
      _handle.onDragDrop(kind: kind, paths: paths);
  @override
  void recordWatchdogProbe(int delayMs) =>
      _handle.recordWatchdogProbe(delayMs: BigInt.from(delayMs));
  @override
  Future<FfiMainThreadLag> diagPing() => _handle.diagPing();
  @override
  Future<void> shutdown() => _handle.shutdown();
}

/// Wrapper so [FfiPyxisBackend] can invoke the top-level generated `kdfPresets()`.
FfiStrengthChoices kdfPresetsFn() => kdfPresets();
