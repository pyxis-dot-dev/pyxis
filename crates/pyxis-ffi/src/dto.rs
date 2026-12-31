//! Plain data transfer objects crossing the `flutter_rust_bridge` boundary.
//!
//! No keys, passphrases, vault handles, or plaintext paths outside user-chosen
//! vault/export destinations appear in outbound DTOs.

use pyxis_service::archive::{
    ArchiveFormat, ArchiveInspection, ArchiveIssue, CompressionLevel, ConflictMode,
    CreateArchiveRequest, CreateArchiveResult, ExtractRequest, ExtractResult,
};
use pyxis_service::config::ContainerGrow;
use pyxis_service::contain::{
    CapacityStatus, CheckView, CompactionPlanDto, HealthyView, IssueView, PartialView, SalvageView,
    SlotView, VaultFeatures,
};
use pyxis_service::devicesave::{SaveProblem, SaveResult};
use pyxis_service::disc::{
    DiscBootEntry, DiscDvd, DiscExtractRequest, DiscExtractResult, DiscFolder, DiscInfo,
    DiscMember, DiscSkipped,
};
use pyxis_service::errors::AppError;
use pyxis_service::files::{
    CaseTwin, CheckResult, ConflictInfo, DeleteResult, ExportRenamed, ExportResult, ItemDone,
    ItemProblem, ItemRef, OpKind, OpRequest, OpResult, UndoItem,
};
use pyxis_service::import::FileProblem;
use pyxis_service::importer::{DeleteReport, WipeReport};
use pyxis_service::merge::{
    MergeConflictItem, MergeCopy, MergeDecision, MergePreview, MergeRename, MergeSide,
    MergeUnsureItem,
};
use pyxis_service::panel::{
    AppInfo, LastVault, RekeyResult, SettingsInput, SettingsView, VaultDetails, VaultSize,
};
use pyxis_service::pdf::{PdfOpenResult, PdfPageSize, PdfSearchHit};
use pyxis_service::platform::{Platform, PlatformInfo};
use pyxis_service::protect::ProtectionView;
use pyxis_service::quick::flow::{PolicyChange, Status};
use pyxis_service::quick::policy::Policy;
use pyxis_service::remote::{
    CopyDest, DirectCredentialMode, DirectHostKeyChallenge, DirectProfile, DirectProtocol,
    DirectTestResult, RemoteDetails,
};
use pyxis_service::strength::{Estimate, PresetView, StrengthChoices};
use pyxis_service::synced::{CleanupDetails, SyncStatus, SyncedDetails};
use pyxis_service::tagcmds::TagChange;
use pyxis_service::trash::{TrashItem, TrashResult};
use pyxis_service::vaults::{VaultItem, VaultListView};
use pyxis_service::watchdog::MainThreadLag;
use pyxis_service::{
    AddResult, EntryInfo, EntryList, FolderInfo, GrowPendingView, MoveResult, PendingView,
    TagCount, VaultInfo,
};
use std::fmt;

#[derive(Debug, Clone)]
pub struct FfiError {
    pub code: String,
    pub message: String,
    pub hint: String,
    pub detail: String,
}

impl From<AppError> for FfiError {
    fn from(e: AppError) -> Self {
        Self {
            code: e.code.to_owned(),
            message: e.message,
            hint: e.hint,
            detail: e.detail,
        }
    }
}

impl std::fmt::Display for FfiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for FfiError {}

/// Raw decrypted media bytes (image or thumbnail) returned straight to Flutter
/// RAM (`Uint8List`) without ever touching disk.
///
/// `Debug` is written by hand so a logged value shows the length and MIME
/// type only — never the (plaintext) bytes.
#[derive(Clone)]
pub struct MediaBytes {
    pub bytes: Vec<u8>,
    pub mime: String,
}

impl std::fmt::Debug for MediaBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaBytes")
            .field("bytes_len", &self.bytes.len())
            .field("mime", &self.mime)
            .finish_non_exhaustive()
    }
}

/// Outbound events pushed from Rust to Flutter via `StreamSink<PyxisEvent>`.
#[derive(Debug, Clone)]
pub enum PyxisEvent {
    Progress {
        label: String,
        done: u64,
        total: u64,
        cancellable: bool,
        /// True when `done`/`total` count bytes (the UI then shows sizes
        /// and a speed); false for counts of files or pages.
        bytes: bool,
    },
    WindowHidden,
    LockedInBackground,
    FileDrop {
        phase: String,
        count: u64,
        accepted: bool,
    },
    SharedWaiting {
        count: u64,
    },
    /// Another program replaced the open vault's files. Nothing more can be
    /// saved to it; the open version can be kept as a copy.
    VaultFileReplaced,
    /// Pages of the open vault were damaged. So many were repaired with the
    /// repair data, and so many could not be.
    VaultRepaired {
        pages: u64,
        lost: u64,
    },
}

#[derive(Debug, Clone)]
pub struct FfiPlatformInfo {
    pub platform: String,
    pub folder_picker: bool,
    pub add_folder: bool,
    pub drop_import: bool,
    pub export: bool,
    pub wipe_originals: bool,
    pub delete_originals: bool,
    pub always_lock_in_background: bool,
    pub save_to_device: bool,
    pub vaults_anywhere: bool,
    pub quick_unlock: bool,
}

impl From<PlatformInfo> for FfiPlatformInfo {
    fn from(p: PlatformInfo) -> Self {
        Self {
            platform: match p.platform {
                Platform::Desktop => "desktop".into(),
                Platform::Android => "android".into(),
            },
            folder_picker: p.folder_picker,
            add_folder: p.add_folder,
            drop_import: p.drop_import,
            export: p.export,
            wipe_originals: p.wipe_originals,
            delete_originals: p.delete_originals,
            always_lock_in_background: p.always_lock_in_background,
            save_to_device: p.save_to_device,
            vaults_anywhere: p.vaults_anywhere,
            quick_unlock: p.quick_unlock,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiFolderInfo {
    pub path: String,
    pub kind: String,
    pub requires_keyfile: bool,
    pub has_recovery_key: bool,
    /// The vault is in another app, and can only be viewed.
    pub remote: bool,
}

impl From<FolderInfo> for FfiFolderInfo {
    fn from(v: FolderInfo) -> Self {
        Self {
            path: v.path,
            kind: v.kind.to_owned(),
            requires_keyfile: v.requires_keyfile,
            has_recovery_key: v.has_recovery_key,
            remote: v.remote,
        }
    }
}

/// One vault on the start screen.
#[derive(Clone)]
pub struct FfiVaultItem {
    /// What every call about this vault wants. A path, but not on Android for
    /// one in the app's own folder.
    pub id: String,
    /// The name the user gave it, or that of its folder.
    pub name: String,
    pub folder_name: String,
    /// The folder it is in, shortly. Empty if that says nothing.
    pub place: String,
    /// "folder", "app" (in the app's own folder) or "remote" (in another app,
    /// and can only be viewed).
    pub kind: String,
    pub missing: bool,
    pub pinned: bool,
    /// The last one that was opened.
    pub last: bool,
    /// Made for a synced folder.
    pub synced: bool,
    pub requires_keyfile: bool,
    pub quick_unlock: bool,
}

impl From<VaultItem> for FfiVaultItem {
    fn from(v: VaultItem) -> Self {
        Self {
            id: v.id,
            name: v.name,
            folder_name: v.folder_name,
            place: v.place,
            kind: v.kind.as_str().into(),
            missing: v.missing,
            pinned: v.pinned,
            last: v.last,
            synced: v.synced,
            requires_keyfile: v.requires_keyfile,
            quick_unlock: v.quick_unlock,
        }
    }
}

/// The start screen's list of vaults.
#[derive(Clone)]
pub struct FfiVaultList {
    /// "off" (it has no password), "locked" or "unlocked".
    pub state: String,
    /// Whether locking a vault also locks the list.
    pub lock_with_vault: bool,
    /// Empty while the list is locked.
    pub vaults: Vec<FfiVaultItem>,
}

impl From<VaultListView> for FfiVaultList {
    fn from(v: VaultListView) -> Self {
        Self {
            state: v.state.as_str().into(),
            lock_with_vault: v.lock_with_vault,
            vaults: v.vaults.into_iter().map(Into::into).collect(),
        }
    }
}

/// The open vault, if it is in another app.
#[derive(Debug, Clone)]
pub struct FfiRemoteDetails {
    pub name: String,
    /// What is on this device of it, encrypted.
    pub cached_bytes: u64,
    /// It can only be viewed, because the user has not allowed Pyxis to change
    /// files in its folder. Choosing the folder again asks for that.
    pub needs_permission: bool,
}

impl From<RemoteDetails> for FfiRemoteDetails {
    fn from(v: RemoteDetails) -> Self {
        Self {
            name: v.name,
            cached_bytes: v.cached_bytes,
            needs_permission: v.needs_permission,
        }
    }
}

/// Where a copy of the open vault is to go.
#[derive(Debug, Clone)]
pub struct FfiCopyDest {
    /// For `convert_vault`.
    pub path: String,
    /// If it is in another app: the name of the folder that was chosen there.
    pub remote_folder: Option<String>,
}

impl From<CopyDest> for FfiCopyDest {
    fn from(v: CopyDest) -> Self {
        Self {
            path: v.path,
            remote_folder: v.remote_folder,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiMoveResult {
    pub path: String,
    pub place: String,
    pub old_left: bool,
}

impl From<MoveResult> for FfiMoveResult {
    fn from(v: MoveResult) -> Self {
        Self {
            path: v.path,
            place: v.place,
            old_left: v.old_left,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiVaultFeatures {
    pub rename: bool,
    pub move_copy: bool,
    pub folders: bool,
    pub tags: bool,
    pub rekey: bool,
    pub grow: bool,
    pub import: bool,
    pub delete: bool,
    pub export: bool,
}

impl From<VaultFeatures> for FfiVaultFeatures {
    fn from(v: VaultFeatures) -> Self {
        Self {
            rename: v.rename,
            move_copy: v.move_copy,
            folders: v.folders,
            tags: v.tags,
            rekey: v.rekey,
            grow: v.grow,
            import: v.import,
            delete: v.delete,
            export: v.export,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiVaultInfo {
    pub algorithm: String,
    pub algorithm_id: u8,
    pub read_only: bool,
    /// It is in another app.
    pub remote: bool,
    pub warning: Option<String>,
    pub reserved_bytes: Option<u64>,
    pub page_size: Option<u32>,
    pub page_count: Option<u32>,
    pub free_pages: Option<u32>,
    pub payload_per_page: Option<u32>,
    pub features: FfiVaultFeatures,
}

impl From<VaultInfo> for FfiVaultInfo {
    fn from(v: VaultInfo) -> Self {
        Self {
            algorithm: v.algorithm.to_owned(),
            algorithm_id: v.algorithm_id,
            read_only: v.read_only,
            remote: v.remote,
            warning: v.warning,
            reserved_bytes: v.reserved_bytes,
            page_size: v.page_size,
            page_count: v.page_count,
            free_pages: v.free_pages,
            payload_per_page: v.payload_per_page,
            features: v.features.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiEntryInfo {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub kind: String,
    pub tags: Vec<String>,
    /// When it was last changed: seconds since 1970, UTC.
    pub modified: Option<i64>,
    /// When a photo or video was taken: seconds since 1970 on the clock of the
    /// camera.
    pub taken: Option<i64>,
    /// By how many minutes that clock was ahead of UTC, if the camera said so.
    pub taken_offset: Option<i32>,
    /// When it came into the vault: seconds since 1970, UTC.
    pub saved_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct FfiFoundDates {
    pub looked_at: u32,
    pub found: u32,
}

impl From<EntryInfo> for FfiEntryInfo {
    fn from(v: EntryInfo) -> Self {
        Self {
            id: v.id,
            name: v.name,
            size: v.size,
            kind: v.kind.to_owned(),
            tags: v.tags,
            modified: v.dates.modified,
            taken: v.dates.taken.map(|t| t.local),
            taken_offset: v.dates.taken.and_then(|t| t.offset_minutes.map(i32::from)),
            saved_at: v.saved_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiTagCount {
    pub name: String,
    pub count: u64,
}

impl From<TagCount> for FfiTagCount {
    fn from(v: TagCount) -> Self {
        Self {
            name: v.name,
            count: v.count as u64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiEntryList {
    pub entries: Vec<FfiEntryInfo>,
    pub folders: Vec<String>,
    pub tags: Vec<FfiTagCount>,
    pub tags_read_only: bool,
}

impl From<EntryList> for FfiEntryList {
    fn from(v: EntryList) -> Self {
        Self {
            entries: v.entries.into_iter().map(Into::into).collect(),
            folders: v.folders,
            tags: v.tags.into_iter().map(Into::into).collect(),
            tags_read_only: v.tags_read_only,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiFileProblem {
    pub file: String,
    pub error: FfiError,
}

impl From<FileProblem> for FfiFileProblem {
    fn from(v: FileProblem) -> Self {
        Self {
            file: v.file,
            error: v.error.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiWipeReport {
    pub wiped: u64,
    pub kept: u64,
    pub reasons: Vec<String>,
    pub notes: Vec<String>,
    pub folders_removed: u64,
}

impl From<WipeReport> for FfiWipeReport {
    fn from(v: WipeReport) -> Self {
        Self {
            wiped: v.wiped as u64,
            kept: v.kept as u64,
            reasons: v.reasons,
            notes: v.notes,
            folders_removed: v.folders_removed as u64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiDeleteReport {
    pub deleted: u64,
    pub kept: u64,
    pub deleted_files: Vec<String>,
    pub not_deleted: Vec<FfiFileProblem>,
    pub not_imported: u64,
}

impl From<DeleteReport> for FfiDeleteReport {
    fn from(v: DeleteReport) -> Self {
        Self {
            deleted: v.deleted as u64,
            kept: v.kept as u64,
            deleted_files: v.deleted_files,
            not_deleted: v.not_deleted.into_iter().map(Into::into).collect(),
            not_imported: v.not_imported as u64,
        }
    }
}

#[derive(Clone)]
pub struct FfiPendingView {
    pub token: String,
    pub files: u64,
    pub bytes: u64,
    pub mode: Option<String>,
}

impl fmt::Debug for FfiPendingView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPendingView")
            .field("files", &self.files)
            .field("bytes", &self.bytes)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl From<PendingView> for FfiPendingView {
    fn from(v: PendingView) -> Self {
        Self {
            token: v.token,
            files: v.files as u64,
            bytes: v.bytes,
            mode: v.mode.map(str::to_owned),
        }
    }
}

#[derive(Clone)]
pub struct FfiGrowPendingView {
    pub token: String,
    pub current_pages: u32,
    pub proposed_pages: u32,
    pub current_bytes: u64,
    pub proposed_bytes: u64,
    pub extra_bytes: u64,
    pub available_bytes: Option<u64>,
}

impl fmt::Debug for FfiGrowPendingView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiGrowPendingView")
            .field("current_pages", &self.current_pages)
            .field("proposed_pages", &self.proposed_pages)
            .field("current_bytes", &self.current_bytes)
            .field("proposed_bytes", &self.proposed_bytes)
            .field("extra_bytes", &self.extra_bytes)
            .field("available_bytes", &self.available_bytes)
            .finish_non_exhaustive()
    }
}

impl From<GrowPendingView> for FfiGrowPendingView {
    fn from(v: GrowPendingView) -> Self {
        Self {
            token: v.token,
            current_pages: v.current_pages,
            proposed_pages: v.proposed_pages,
            current_bytes: v.current_bytes,
            proposed_bytes: v.proposed_bytes,
            extra_bytes: v.extra_bytes,
            available_bytes: v.available_bytes,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiAddResult {
    pub added: u64,
    pub errors: Vec<String>,
    pub cancelled: bool,
    pub wipe: Option<FfiWipeReport>,
    pub pending: Option<FfiPendingView>,
    pub pending_grow: Option<FfiGrowPendingView>,
    pub deleted: Option<FfiDeleteReport>,
    pub problems: Vec<FfiFileProblem>,
    pub needs_growth: bool,
}

impl From<AddResult> for FfiAddResult {
    fn from(v: AddResult) -> Self {
        Self {
            added: v.added as u64,
            errors: v.errors,
            cancelled: v.cancelled,
            wipe: v.wipe.map(Into::into),
            pending: v.pending.map(Into::into),
            pending_grow: v.pending_grow.map(Into::into),
            deleted: v.deleted.map(Into::into),
            problems: v.problems.into_iter().map(Into::into).collect(),
            needs_growth: v.needs_growth,
        }
    }
}

#[derive(Debug, Clone)]
pub enum FfiItemRef {
    Entry { id: String },
    Folder { path: String },
}

impl From<FfiItemRef> for ItemRef {
    fn from(v: FfiItemRef) -> Self {
        match v {
            FfiItemRef::Entry { id } => ItemRef::Entry { id },
            FfiItemRef::Folder { path } => ItemRef::Folder { path },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum FfiOpKind {
    Move,
    Copy,
    Rename,
}

impl From<FfiOpKind> for OpKind {
    fn from(v: FfiOpKind) -> Self {
        match v {
            FfiOpKind::Move => OpKind::Move,
            FfiOpKind::Copy => OpKind::Copy,
            FfiOpKind::Rename => OpKind::Rename,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiOpRequest {
    pub op: FfiOpKind,
    pub items: Vec<FfiItemRef>,
    pub dest: Option<String>,
    pub new_name: Option<String>,
}

impl From<FfiOpRequest> for OpRequest {
    fn from(v: FfiOpRequest) -> Self {
        Self {
            op: v.op.into(),
            items: v.items.into_iter().map(Into::into).collect(),
            dest: v.dest,
            new_name: v.new_name,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiConflictInfo {
    pub from: String,
    pub target: String,
    pub kind: String,
    pub can_replace: bool,
}

impl From<ConflictInfo> for FfiConflictInfo {
    fn from(v: ConflictInfo) -> Self {
        Self {
            from: v.from,
            target: v.target,
            kind: v.kind.to_owned(),
            can_replace: v.can_replace,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiCaseTwin {
    pub name: String,
    pub twin: String,
}

impl From<CaseTwin> for FfiCaseTwin {
    fn from(v: CaseTwin) -> Self {
        Self {
            name: v.name,
            twin: v.twin,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiCheckResult {
    pub count: u64,
    pub conflicts: Vec<FfiConflictInfo>,
    pub case_twins: Vec<FfiCaseTwin>,
}

impl From<CheckResult> for FfiCheckResult {
    fn from(v: CheckResult) -> Self {
        Self {
            count: v.count as u64,
            conflicts: v.conflicts.into_iter().map(Into::into).collect(),
            case_twins: v.case_twins.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiItemDone {
    pub from: String,
    pub to: String,
    pub id: String,
}

impl From<ItemDone> for FfiItemDone {
    fn from(v: ItemDone) -> Self {
        Self {
            from: v.from,
            to: v.to,
            id: v.id,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiItemProblem {
    pub from: String,
    pub reason: String,
}

impl From<ItemProblem> for FfiItemProblem {
    fn from(v: ItemProblem) -> Self {
        Self {
            from: v.from,
            reason: v.reason,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiUndoItem {
    pub id: String,
    pub name: String,
}

impl From<UndoItem> for FfiUndoItem {
    fn from(v: UndoItem) -> Self {
        Self {
            id: v.id,
            name: v.name,
        }
    }
}

impl From<FfiUndoItem> for UndoItem {
    fn from(v: FfiUndoItem) -> Self {
        Self {
            id: v.id,
            name: v.name,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiOpResult {
    pub done: Vec<FfiItemDone>,
    pub skipped: Vec<FfiItemProblem>,
    pub failed: Vec<FfiItemProblem>,
    pub replaced: u64,
    pub cancelled: bool,
    pub undo: Option<Vec<FfiUndoItem>>,
    pub mode: String,
}

impl From<OpResult> for FfiOpResult {
    fn from(v: OpResult) -> Self {
        Self {
            done: v.done.into_iter().map(Into::into).collect(),
            skipped: v.skipped.into_iter().map(Into::into).collect(),
            failed: v.failed.into_iter().map(Into::into).collect(),
            replaced: v.replaced as u64,
            cancelled: v.cancelled,
            undo: v.undo.map(|u| u.into_iter().map(Into::into).collect()),
            mode: v.mode.to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiDeleteResult {
    pub deleted: u64,
    pub errors: Vec<String>,
}

impl From<DeleteResult> for FfiDeleteResult {
    fn from(v: DeleteResult) -> Self {
        Self {
            deleted: v.deleted as u64,
            errors: v.errors,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiTrashResult {
    /// How many files are in the trash now.
    pub files: u64,
    pub errors: Vec<String>,
    pub undo: Vec<FfiUndoItem>,
}

impl From<TrashResult> for FfiTrashResult {
    fn from(v: TrashResult) -> Self {
        Self {
            files: v.files as u64,
            errors: v.errors,
            undo: v.undo.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiTrashItem {
    pub id: String,
    /// Where it was.
    pub name: String,
    pub is_folder: bool,
    pub size: u64,
    /// In ms since 1970, UTC. What was deleted together has the same time.
    pub deleted_at: i64,
}

impl From<TrashItem> for FfiTrashItem {
    fn from(v: TrashItem) -> Self {
        Self {
            id: v.id,
            name: v.name,
            is_folder: v.is_folder,
            size: v.size,
            deleted_at: i64::try_from(v.deleted_at).unwrap_or(i64::MAX),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiExportRenamed {
    pub from: String,
    pub to: String,
}

impl From<ExportRenamed> for FfiExportRenamed {
    fn from(v: ExportRenamed) -> Self {
        Self {
            from: v.from,
            to: v.to,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiExportResult {
    pub dest: String,
    pub files: u64,
    pub folders: u64,
    pub bytes: u64,
    pub skipped: Vec<FfiItemProblem>,
    pub renamed: Vec<FfiExportRenamed>,
    pub cancelled: bool,
}

impl From<ExportResult> for FfiExportResult {
    fn from(v: ExportResult) -> Self {
        Self {
            dest: v.dest,
            files: v.files as u64,
            folders: v.folders as u64,
            bytes: v.bytes,
            skipped: v.skipped.into_iter().map(Into::into).collect(),
            renamed: v.renamed.into_iter().map(Into::into).collect(),
            cancelled: v.cancelled,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiSaveProblem {
    pub file: String,
    pub reason: String,
}

impl From<SaveProblem> for FfiSaveProblem {
    fn from(v: SaveProblem) -> Self {
        Self {
            file: v.file,
            reason: v.reason,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiSaveResult {
    pub saved: u64,
    pub bytes: u64,
    pub folders: u64,
    pub names: Vec<String>,
    pub folder: Option<String>,
    pub failed: Vec<FfiSaveProblem>,
    pub failed_count: u64,
    pub cancelled: bool,
    pub left_partial: u64,
}

impl From<SaveResult> for FfiSaveResult {
    fn from(v: SaveResult) -> Self {
        Self {
            saved: v.saved as u64,
            bytes: v.bytes,
            folders: v.folders as u64,
            names: v.names,
            folder: v.folder,
            failed: v.failed.into_iter().map(Into::into).collect(),
            failed_count: v.failed_count as u64,
            cancelled: v.cancelled,
            left_partial: v.left_partial as u64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiTagChange {
    pub changed: u64,
    pub files: u64,
    pub tag: String,
}

impl From<TagChange> for FfiTagChange {
    fn from(v: TagChange) -> Self {
        Self {
            changed: v.changed as u64,
            files: v.files as u64,
            tag: v.tag,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiLastVault {
    pub path: String,
    pub name: String,
}

impl From<LastVault> for FfiLastVault {
    fn from(v: LastVault) -> Self {
        Self {
            path: v.path,
            name: v.name,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiSettingsView {
    pub auto_lock_minutes: u32,
    pub lock_when_hidden: bool,
    pub playback_keeps_unlocked: bool,
    /// Bytes per vault on a server, 0 = off. `None` if nobody chose.
    pub remote_cache_limit: Option<u64>,
    pub remember_last_vault: bool,
    pub last_vault: Option<FfiLastVault>,
    pub wipe_after_import: bool,
    pub container_grow: String,
    pub delete_after_import: bool,
    pub delete_for_good: bool,
    pub theme_mode: String,
    pub dark_surface: String,
    pub light_surface: String,
    pub accent_preset: String,
    pub custom_accent_hex: Option<String>,
    pub ui_density: String,
    pub text_scale: String,
    pub reduced_motion: bool,
    pub auto_lock_choices: Vec<u32>,
    pub notice: Option<String>,
}

impl From<SettingsView> for FfiSettingsView {
    fn from(v: SettingsView) -> Self {
        Self {
            auto_lock_minutes: v.auto_lock_minutes,
            lock_when_hidden: v.lock_when_hidden,
            playback_keeps_unlocked: v.playback_keeps_unlocked,
            remote_cache_limit: v.remote_cache_limit,
            remember_last_vault: v.remember_last_vault,
            last_vault: v.last_vault.map(Into::into),
            wipe_after_import: v.wipe_after_import,
            container_grow: match v.container_grow {
                ContainerGrow::Ask => "ask".into(),
                ContainerGrow::Auto => "auto".into(),
            },
            delete_after_import: v.delete_after_import,
            delete_for_good: v.delete_for_good,
            theme_mode: v.theme_mode.as_str().into(),
            dark_surface: v.dark_surface.as_str().into(),
            light_surface: v.light_surface.as_str().into(),
            accent_preset: v.accent_preset.as_str().into(),
            custom_accent_hex: v.custom_accent_hex,
            ui_density: v.ui_density.as_str().into(),
            text_scale: v.text_scale.as_str().into(),
            reduced_motion: v.reduced_motion,
            auto_lock_choices: v.auto_lock_choices,
            notice: v.notice,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiSettingsInput {
    pub auto_lock_minutes: u32,
    pub lock_when_hidden: bool,
    pub playback_keeps_unlocked: bool,
    pub remember_last_vault: bool,
    pub wipe_after_import: Option<bool>,
    pub container_grow: Option<String>,
    pub delete_after_import: Option<bool>,
    pub delete_for_good: Option<bool>,
    pub theme_mode: Option<String>,
    pub dark_surface: Option<String>,
    pub light_surface: Option<String>,
    pub accent_preset: Option<String>,
    pub custom_accent_hex: Option<String>,
    pub ui_density: Option<String>,
    pub text_scale: Option<String>,
    pub reduced_motion: Option<bool>,
}

impl From<FfiSettingsInput> for SettingsInput {
    fn from(v: FfiSettingsInput) -> Self {
        Self {
            auto_lock_minutes: v.auto_lock_minutes,
            lock_when_hidden: v.lock_when_hidden,
            playback_keeps_unlocked: v.playback_keeps_unlocked,
            remember_last_vault: v.remember_last_vault,
            wipe_after_import: v.wipe_after_import,
            container_grow: v.container_grow,
            delete_after_import: v.delete_after_import,
            delete_for_good: v.delete_for_good,
            theme_mode: v.theme_mode,
            dark_surface: v.dark_surface,
            light_surface: v.light_surface,
            accent_preset: v.accent_preset,
            custom_accent_hex: v.custom_accent_hex,
            ui_density: v.ui_density,
            text_scale: v.text_scale,
            reduced_motion: v.reduced_motion,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiAppInfo {
    pub version: String,
    pub git: String,
    pub license: String,
    pub min_password_chars: u64,
    pub config_file: Option<String>,
}

impl From<AppInfo> for FfiAppInfo {
    fn from(v: AppInfo) -> Self {
        Self {
            version: v.version.to_owned(),
            git: v.git.to_owned(),
            license: v.license.to_owned(),
            min_password_chars: v.min_password_chars as u64,
            config_file: v.config_file,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiVaultDetails {
    pub folder: String,
    pub algorithm: String,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    pub strength: Option<String>,
    pub reserved_bytes: Option<u64>,
    pub page_count: Option<u32>,
    pub free_pages: Option<u32>,
    pub page_size: Option<u32>,
    pub next_page_count: Option<u32>,
    pub next_reserved_bytes: Option<u64>,
    /// Of a vault for a synced folder. It has no reserved size, so the
    /// numbers above are missing.
    pub synced: Option<FfiSyncedDetails>,
    pub has_recovery_key: bool,
    pub requires_keyfile: bool,
    pub memory_locked: bool,
    /// Missing if this vault can't have repair data.
    pub protection: Option<FfiProtection>,
}

/// The repair data of the open vault (`vault.pxr`).
#[derive(Debug, Clone)]
pub struct FfiProtection {
    pub is_on: bool,
    pub bytes: u64,
    /// If not, it will be in a moment.
    pub up_to_date: bool,
    /// Damaged pages that could not be repaired.
    pub lost_pages: u64,
    /// Why it could not be brought up to date.
    pub problem: Option<String>,
}

impl From<ProtectionView> for FfiProtection {
    fn from(v: ProtectionView) -> Self {
        Self {
            is_on: v.on,
            bytes: v.bytes,
            up_to_date: v.up_to_date,
            lost_pages: v.lost_pages,
            problem: v.problem,
        }
    }
}

/// What a repair of the open vault did.
#[derive(Debug, Clone)]
pub struct FfiRepaired {
    pub pages: u64,
    /// Damaged pages that could not be repaired.
    pub lost: u64,
}

/// Figures about an open vault for a synced folder.
#[derive(Debug, Clone)]
pub struct FfiSyncedDetails {
    /// It is padded, so its size does not say how much is in it.
    pub hide_used: bool,
    /// It can have 4 TiB instead of 1.
    pub large: bool,
    /// The size of all files in the folder, which others can see.
    pub total_bytes: u64,
    pub used_bytes: u64,
}

impl From<SyncedDetails> for FfiSyncedDetails {
    fn from(v: SyncedDetails) -> Self {
        Self {
            hide_used: v.hide_used,
            large: v.large,
            total_bytes: v.total_bytes,
            used_bytes: v.used_bytes,
        }
    }
}

/// What a sync app still has to bring to the open vault, and what other
/// devices saved at the same time.
#[derive(Debug, Clone)]
pub struct FfiSyncStatus {
    /// Saved changes that can't be read yet.
    pub unread: u64,
    /// States of the vault that are still to be merged.
    pub others: u64,
    /// The ids of the files whose data is not here.
    pub missing: Vec<String>,
    /// The names of files of which both versions were kept when the vault was
    /// unlocked, because two devices had changed them.
    pub both_kept: Vec<String>,
}

impl From<SyncStatus> for FfiSyncStatus {
    fn from(v: SyncStatus) -> Self {
        Self {
            unread: v.unread,
            others: v.others,
            missing: v.missing,
            both_kept: v.both_kept,
        }
    }
}

/// What cleaning up a vault for a synced folder would do.
#[derive(Debug, Clone)]
pub struct FfiCleanupDetails {
    pub current_bytes: u64,
    /// About how large the folder is then.
    pub proposed_bytes: u64,
    /// About how much has to be uploaded for it.
    pub written_bytes: u64,
    /// Saved changes that could not be read for a month. They stay, unless
    /// the user wants them deleted.
    pub unread: u64,
}

impl From<CleanupDetails> for FfiCleanupDetails {
    fn from(v: CleanupDetails) -> Self {
        Self {
            current_bytes: v.current_bytes,
            proposed_bytes: v.proposed_bytes,
            written_bytes: v.written_bytes,
            unread: v.unread,
        }
    }
}

impl From<VaultDetails> for FfiVaultDetails {
    fn from(v: VaultDetails) -> Self {
        Self {
            folder: v.folder,
            algorithm: v.algorithm.to_owned(),
            kdf_memory_kib: v.kdf_memory_kib,
            kdf_iterations: v.kdf_iterations,
            kdf_parallelism: v.kdf_parallelism,
            strength: v.strength.map(str::to_owned),
            reserved_bytes: v.reserved_bytes,
            page_count: v.page_count,
            free_pages: v.free_pages,
            page_size: v.page_size,
            next_page_count: v.next_page_count,
            next_reserved_bytes: v.next_reserved_bytes,
            synced: v.synced.map(Into::into),
            has_recovery_key: v.has_recovery_key,
            requires_keyfile: v.requires_keyfile,
            memory_locked: v.master_key_locked,
            protection: v.protection.map(Into::into),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiVaultSize {
    pub bytes: u64,
    pub files: u64,
    pub free_bytes: Option<u64>,
}

impl From<VaultSize> for FfiVaultSize {
    fn from(v: VaultSize) -> Self {
        Self {
            bytes: v.bytes,
            files: v.files as u64,
            free_bytes: v.free_bytes,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiRekeyResult {
    pub reencrypted: u64,
    pub cancelled: bool,
    pub locked: bool,
}

impl From<RekeyResult> for FfiRekeyResult {
    fn from(v: RekeyResult) -> Self {
        Self {
            reencrypted: v.reencrypted as u64,
            cancelled: v.cancelled,
            locked: v.locked,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiCapacityStatus {
    pub page_size: u32,
    pub page_count: u32,
    pub reserved_bytes: u64,
    pub payload_per_page: u32,
    pub free_pages: u32,
    pub next_page_count: Option<u32>,
    pub next_reserved_bytes: Option<u64>,
}

impl From<CapacityStatus> for FfiCapacityStatus {
    fn from(v: CapacityStatus) -> Self {
        Self {
            page_size: v.page_size,
            page_count: v.page_count,
            reserved_bytes: v.reserved_bytes,
            payload_per_page: v.payload_per_page,
            free_pages: v.free_pages,
            next_page_count: v.next_page_count,
            next_reserved_bytes: v.next_reserved_bytes,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiCompactionPlan {
    pub current_pages: u32,
    pub proposed_pages: u32,
    pub current_bytes: u64,
    pub proposed_bytes: u64,
    pub freed_bytes: u64,
}

impl From<CompactionPlanDto> for FfiCompactionPlan {
    fn from(v: CompactionPlanDto) -> Self {
        Self {
            current_pages: v.current_pages,
            proposed_pages: v.proposed_pages,
            current_bytes: v.current_bytes,
            proposed_bytes: v.proposed_bytes,
            freed_bytes: v.freed_bytes,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiSlotView {
    pub authentic: bool,
    pub generation: Option<u64>,
    pub reason: Option<String>,
}

impl From<SlotView> for FfiSlotView {
    fn from(v: SlotView) -> Self {
        Self {
            authentic: v.authentic,
            generation: v.generation,
            reason: v.reason,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiHealthyView {
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub thumbnail_ok: bool,
}

impl From<HealthyView> for FfiHealthyView {
    fn from(v: HealthyView) -> Self {
        Self {
            name: v.name,
            kind: v.kind.to_owned(),
            size: v.size,
            thumbnail_ok: v.thumbnail_ok,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiIssueView {
    pub name: Option<String>,
    pub kind: Option<String>,
    pub size: Option<u64>,
    pub reason: String,
}

impl From<IssueView> for FfiIssueView {
    fn from(v: IssueView) -> Self {
        Self {
            name: v.name,
            kind: v.kind.map(str::to_owned),
            size: v.size,
            reason: v.reason,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiPartialView {
    pub name: String,
    pub original_size: u64,
    pub authentic_bytes: u64,
    pub authentic_pages: u32,
    pub total_pages: u32,
    pub reason: String,
}

impl From<PartialView> for FfiPartialView {
    fn from(v: PartialView) -> Self {
        Self {
            name: v.name,
            original_size: v.original_size,
            authentic_bytes: v.authentic_bytes,
            authentic_pages: v.authentic_pages,
            total_pages: v.total_pages,
            reason: v.reason,
        }
    }
}

/// Another copy that can be merged into the open vault.
#[derive(Debug, Clone)]
pub struct FfiMergeCopy {
    pub path: String,
    pub name: String,
    /// A vault folder of its own, and not a file in the open vault's folder.
    pub is_folder: bool,
    /// What another device saved in the same synced folder at the same time.
    /// It has no name.
    pub is_other_device: bool,
    /// Seconds since 1970.
    pub modified: Option<i64>,
    pub needs_password: bool,
    pub needs_keyfile: bool,
}

impl From<MergeCopy> for FfiMergeCopy {
    fn from(v: MergeCopy) -> Self {
        Self {
            path: v.path,
            name: v.name,
            is_folder: v.is_folder,
            is_other_device: v.is_other_device,
            modified: v.modified,
            needs_password: v.needs_password,
            needs_keyfile: v.needs_keyfile,
        }
    }
}

/// One of the two versions of a file that was changed in both copies.
#[derive(Debug, Clone)]
pub struct FfiMergeSide {
    /// The name it gets if both versions are kept.
    pub name: String,
    pub size: u64,
    /// Seconds since 1970, by the clock of the device that saved it.
    pub saved_at: Option<i64>,
}

impl From<MergeSide> for FfiMergeSide {
    fn from(v: MergeSide) -> Self {
        Self {
            name: v.name,
            size: v.size,
            saved_at: v.saved_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiMergeConflict {
    pub id: String,
    pub ours: FfiMergeSide,
    pub theirs: FfiMergeSide,
}

impl From<MergeConflictItem> for FfiMergeConflict {
    fn from(v: MergeConflictItem) -> Self {
        Self {
            id: v.id,
            ours: v.ours.into(),
            theirs: v.theirs.into(),
        }
    }
}

/// A file that only one copy has, where it is not known whether the other
/// one deleted it.
#[derive(Debug, Clone)]
pub struct FfiMergeUnsure {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub is_ours: bool,
}

impl From<MergeUnsureItem> for FfiMergeUnsure {
    fn from(v: MergeUnsureItem) -> Self {
        Self {
            id: v.id,
            name: v.name,
            size: v.size,
            is_ours: v.is_ours,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiMergeRename {
    pub from: String,
    pub to: String,
}

impl From<MergeRename> for FfiMergeRename {
    fn from(v: MergeRename) -> Self {
        Self {
            from: v.from,
            to: v.to,
        }
    }
}

/// What a merge would do.
#[derive(Debug, Clone)]
pub struct FfiMergePreview {
    /// If not, the files of the other vault are only added.
    pub same_vault: bool,
    /// If not, the last change of the other copy may be missing.
    pub complete: bool,
    pub nothing_new: bool,
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub deleted: Vec<String>,
    pub renamed: Vec<FfiMergeRename>,
    /// How many files change in the trash only.
    pub in_trash: u64,
    pub retagged: u64,
    pub conflicts: Vec<FfiMergeConflict>,
    pub unsure: Vec<FfiMergeUnsure>,
    pub skipped: u64,
    pub tags_left_out: u64,
    pub bytes: u64,
}

impl From<MergePreview> for FfiMergePreview {
    fn from(v: MergePreview) -> Self {
        Self {
            same_vault: v.same_vault,
            complete: v.complete,
            nothing_new: v.nothing_new,
            added: v.added,
            updated: v.updated,
            deleted: v.deleted,
            renamed: v.renamed.into_iter().map(Into::into).collect(),
            in_trash: v.in_trash,
            retagged: v.retagged,
            conflicts: v.conflicts.into_iter().map(Into::into).collect(),
            unsure: v.unsure.into_iter().map(Into::into).collect(),
            skipped: v.skipped,
            tags_left_out: v.tags_left_out,
            bytes: v.bytes,
        }
    }
}

/// What the user decided. Whatever is not in a list is kept.
#[derive(Debug, Clone)]
pub struct FfiMergeDecision {
    /// Conflicts (by id) of which only this vault's version is kept.
    pub keep_ours: Vec<String>,
    /// Conflicts (by id) of which only the other copy's version is kept.
    pub keep_theirs: Vec<String>,
    /// Unsure files (by id) to delete.
    pub delete: Vec<String>,
}

impl From<FfiMergeDecision> for MergeDecision {
    fn from(v: FfiMergeDecision) -> Self {
        Self {
            keep_ours: v.keep_ours,
            keep_theirs: v.keep_theirs,
            delete: v.delete,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiCheckView {
    pub header_ok: bool,
    /// Empty for a vault for a synced folder: it has none.
    pub slots: Vec<FfiSlotView>,
    pub health: Option<String>,
    pub generation: Option<u64>,
    pub used_older_generation: bool,
    pub index_ok: bool,
    pub index_reason: Option<String>,
    pub fully_ok: bool,
    pub healthy: Vec<FfiHealthyView>,
    pub damaged: Vec<FfiIssueView>,
    pub partial: Vec<FfiPartialView>,
    /// Of a vault for a synced folder.
    pub sync_status: Option<FfiSyncStatus>,
    /// Damaged pages that could be read with the repair data, so nothing in
    /// them is lost.
    pub repaired_pages: u64,
}

impl From<CheckView> for FfiCheckView {
    fn from(v: CheckView) -> Self {
        Self {
            header_ok: v.header_ok,
            slots: v.slots.into_iter().map(Into::into).collect(),
            health: v.health.map(str::to_owned),
            generation: v.generation,
            used_older_generation: v.used_older_generation,
            index_ok: v.index_ok,
            index_reason: v.index_reason,
            fully_ok: v.fully_ok,
            healthy: v.healthy.into_iter().map(Into::into).collect(),
            damaged: v.damaged.into_iter().map(Into::into).collect(),
            partial: v.partial.into_iter().map(Into::into).collect(),
            sync_status: v.sync.map(Into::into),
            repaired_pages: v.repaired_pages as u64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiSalvageView {
    pub dest: String,
    pub used_older_generation: bool,
    pub generation: Option<u64>,
    pub recovered: Vec<FfiHealthyView>,
    pub partial_recovered: Vec<FfiPartialView>,
    pub lost: Vec<FfiIssueView>,
    pub partial_skipped: Vec<FfiPartialView>,
    /// What the source did not have in one state, if it is a vault for a
    /// synced folder. The new vault has nothing of the rest.
    pub sync_status: Option<FfiSyncStatus>,
    /// The source needs a keyfile. The new vault does not.
    pub dropped_keyfile: bool,
}

impl From<SalvageView> for FfiSalvageView {
    fn from(v: SalvageView) -> Self {
        Self {
            dest: v.dest,
            used_older_generation: v.used_older_generation,
            generation: v.generation,
            recovered: v.recovered.into_iter().map(Into::into).collect(),
            partial_recovered: v.partial_recovered.into_iter().map(Into::into).collect(),
            lost: v.lost.into_iter().map(Into::into).collect(),
            partial_skipped: v.partial_skipped.into_iter().map(Into::into).collect(),
            sync_status: v.sync.map(Into::into),
            dropped_keyfile: v.dropped_keyfile,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiPresetView {
    pub id: String,
    pub label: String,
    pub memory_mib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub warning: Option<String>,
    pub memory_warning: Option<String>,
}

impl From<PresetView> for FfiPresetView {
    fn from(v: PresetView) -> Self {
        Self {
            id: v.id.to_owned(),
            label: v.label.to_owned(),
            memory_mib: v.memory_mib,
            iterations: v.iterations,
            parallelism: v.parallelism,
            warning: v.warning.map(str::to_owned),
            memory_warning: v.memory_warning,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiStrengthChoices {
    pub presets: Vec<FfiPresetView>,
    pub default_preset: String,
}

impl From<StrengthChoices> for FfiStrengthChoices {
    fn from(v: StrengthChoices) -> Self {
        Self {
            presets: v.presets.into_iter().map(Into::into).collect(),
            default_preset: v.default.to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiEstimate {
    pub id: String,
    pub millis: u64,
}

impl From<Estimate> for FfiEstimate {
    fn from(v: Estimate) -> Self {
        Self {
            id: v.id.to_owned(),
            millis: v.millis,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiQuickPolicy {
    pub password_every_mins: u32,
    pub idle_mins: u32,
    pub max_failures: u32,
    pub quick_unlocks: u32,
    pub password_after_app_restart: bool,
}

impl From<Policy> for FfiQuickPolicy {
    fn from(v: Policy) -> Self {
        Self {
            password_every_mins: v.password_every_mins,
            idle_mins: v.idle_mins,
            max_failures: v.max_failures,
            quick_unlocks: v.quick_unlocks,
            password_after_app_restart: v.password_after_app_restart,
        }
    }
}

impl From<FfiQuickPolicy> for Policy {
    fn from(v: FfiQuickPolicy) -> Self {
        Self {
            password_every_mins: v.password_every_mins,
            idle_mins: v.idle_mins,
            max_failures: v.max_failures,
            quick_unlocks: v.quick_unlocks,
            password_after_app_restart: v.password_after_app_restart,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiQuickStatus {
    pub enabled: bool,
    pub allowed: bool,
    pub auto_prompt: bool,
    pub reason: Option<String>,
    pub message: String,
    pub policy: Option<FfiQuickPolicy>,
    pub preset: Option<String>,
    pub key_level: Option<String>,
    pub turned_off: Option<String>,
}

impl From<Status> for FfiQuickStatus {
    fn from(v: Status) -> Self {
        Self {
            enabled: v.enabled,
            allowed: v.allowed,
            auto_prompt: v.auto_prompt,
            reason: v.reason.map(str::to_owned),
            message: v.message,
            policy: v.policy.map(Into::into),
            preset: v.preset.map(str::to_owned),
            key_level: v.key_level.map(str::to_owned),
            turned_off: v.turned_off.map(str::to_owned),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiQuickPolicyChange {
    pub needs_password: bool,
}

impl From<PolicyChange> for FfiQuickPolicyChange {
    fn from(v: PolicyChange) -> Self {
        Self {
            needs_password: v.needs_password,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiMainThreadLag {
    pub worst_ms: u64,
    pub waiting_ms: u64,
    pub events: Vec<String>,
}

impl From<MainThreadLag> for FfiMainThreadLag {
    fn from(v: MainThreadLag) -> Self {
        Self {
            worst_ms: v.worst_ms,
            waiting_ms: v.waiting_ms,
            events: v.events,
        }
    }
}

// ---- In-vault archives (ZIP / 7z / RAR) ------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiArchiveFormat {
    Zip,
    SevenZ,
    Rar,
}

impl From<ArchiveFormat> for FfiArchiveFormat {
    fn from(v: ArchiveFormat) -> Self {
        match v {
            ArchiveFormat::Zip => Self::Zip,
            ArchiveFormat::SevenZ => Self::SevenZ,
            ArchiveFormat::Rar => Self::Rar,
        }
    }
}

impl From<FfiArchiveFormat> for ArchiveFormat {
    fn from(v: FfiArchiveFormat) -> Self {
        match v {
            FfiArchiveFormat::Zip => Self::Zip,
            FfiArchiveFormat::SevenZ => Self::SevenZ,
            FfiArchiveFormat::Rar => Self::Rar,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiCompressionLevel {
    Store,
    Fast,
    Normal,
    Max,
}

impl From<FfiCompressionLevel> for CompressionLevel {
    fn from(v: FfiCompressionLevel) -> Self {
        match v {
            FfiCompressionLevel::Store => Self::Store,
            FfiCompressionLevel::Fast => Self::Fast,
            FfiCompressionLevel::Normal => Self::Normal,
            FfiCompressionLevel::Max => Self::Max,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiConflictMode {
    KeepBoth,
    Skip,
    Replace,
}

impl From<FfiConflictMode> for ConflictMode {
    fn from(v: FfiConflictMode) -> Self {
        match v {
            FfiConflictMode::KeepBoth => Self::KeepBoth,
            FfiConflictMode::Skip => Self::Skip,
            FfiConflictMode::Replace => Self::Replace,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiArchiveIssue {
    pub name: String,
    pub reason: String,
}

impl From<ArchiveIssue> for FfiArchiveIssue {
    fn from(v: ArchiveIssue) -> Self {
        Self {
            name: v.name,
            reason: v.reason,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiArchiveInspection {
    pub format: FfiArchiveFormat,
    pub encrypted: bool,
    pub header_encrypted: bool,
    pub entry_count: u64,
    pub total_uncompressed_bytes: u64,
    pub sample_names: Vec<String>,
    pub truncated_sample: bool,
}

impl From<ArchiveInspection> for FfiArchiveInspection {
    fn from(v: ArchiveInspection) -> Self {
        Self {
            format: v.format.into(),
            encrypted: v.encrypted,
            header_encrypted: v.header_encrypted,
            entry_count: v.entry_count as u64,
            total_uncompressed_bytes: v.total_uncompressed_bytes,
            sample_names: v.sample_names,
            truncated_sample: v.truncated_sample,
        }
    }
}

/// Request to extract an in-vault archive. Intentionally does not implement
/// `Debug` or `Clone` so the raw FFI `password` string cannot be formatted
/// into logs or duplicated on the heap before `From` wraps it in `Zeroizing`.
pub struct FfiExtractRequest {
    pub entry_id: String,
    pub dest_folder: String,
    pub create_subfolder: bool,
    pub password: Option<String>,
    pub conflict_mode: FfiConflictMode,
    pub delete_archive: bool,
}

impl From<FfiExtractRequest> for ExtractRequest {
    fn from(v: FfiExtractRequest) -> Self {
        Self {
            entry_id: v.entry_id,
            dest_folder: v.dest_folder,
            create_subfolder: v.create_subfolder,
            password: v.password.map(zeroize::Zeroizing::new),
            conflict_mode: v.conflict_mode.into(),
            delete_archive: v.delete_archive,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiExtractResult {
    pub format: FfiArchiveFormat,
    pub dest_folder: String,
    pub extracted_files: u64,
    pub created_folders: u64,
    pub skipped: Vec<FfiArchiveIssue>,
    pub failed: Vec<FfiArchiveIssue>,
    pub cancelled: bool,
    pub archive_deleted: bool,
}

impl From<ExtractResult> for FfiExtractResult {
    fn from(v: ExtractResult) -> Self {
        Self {
            format: v.format.into(),
            dest_folder: v.dest_folder,
            extracted_files: v.extracted_files as u64,
            created_folders: v.created_folders as u64,
            skipped: v.skipped.into_iter().map(Into::into).collect(),
            failed: v.failed.into_iter().map(Into::into).collect(),
            cancelled: v.cancelled,
            archive_deleted: v.archive_deleted,
        }
    }
}

/// Request to create an in-vault archive. Intentionally does not implement
/// `Debug` or `Clone` so the raw FFI `password` string cannot be formatted
/// into logs or duplicated on the heap before `From` wraps it in `Zeroizing`.
pub struct FfiCreateArchiveRequest {
    pub items: Vec<FfiItemRef>,
    pub dest_folder: String,
    pub archive_name: String,
    pub format: FfiArchiveFormat,
    pub level: FfiCompressionLevel,
    pub password: Option<String>,
    pub encrypt_headers: bool,
    pub delete_originals: bool,
}

impl From<FfiCreateArchiveRequest> for CreateArchiveRequest {
    fn from(v: FfiCreateArchiveRequest) -> Self {
        Self {
            items: v.items.into_iter().map(Into::into).collect(),
            dest_folder: v.dest_folder,
            archive_name: v.archive_name,
            format: v.format.into(),
            level: v.level.into(),
            password: v.password.map(zeroize::Zeroizing::new),
            encrypt_headers: v.encrypt_headers,
            delete_originals: v.delete_originals,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiCreateArchiveResult {
    pub entry_id: String,
    pub name: String,
    pub format: FfiArchiveFormat,
    pub size: u64,
    pub files_archived: u64,
    pub folders_archived: u64,
    pub originals_deleted: u64,
    pub cancelled: bool,
}

impl From<CreateArchiveResult> for FfiCreateArchiveResult {
    fn from(v: CreateArchiveResult) -> Self {
        Self {
            entry_id: v.entry_id,
            name: v.name,
            format: v.format.into(),
            size: v.size,
            files_archived: v.files_archived as u64,
            folders_archived: v.folders_archived as u64,
            originals_deleted: v.originals_deleted as u64,
            cancelled: v.cancelled,
        }
    }
}

// ---- In-vault PDF viewer DTOs ----------------------------------------------

#[derive(Debug, Clone)]
pub struct FfiPdfPageSize {
    pub width_pt: f32,
    pub height_pt: f32,
}

impl From<PdfPageSize> for FfiPdfPageSize {
    fn from(v: PdfPageSize) -> Self {
        Self {
            width_pt: v.width_pt,
            height_pt: v.height_pt,
        }
    }
}

#[derive(Clone)]
pub struct FfiPdfOpenResult {
    pub doc_token: Option<String>,
    pub page_count: u32,
    pub pages: Vec<FfiPdfPageSize>,
    pub encrypted: bool,
    pub password_required: bool,
}

impl fmt::Debug for FfiPdfOpenResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPdfOpenResult")
            .field("page_count", &self.page_count)
            .field("pages", &self.pages)
            .field("encrypted", &self.encrypted)
            .field("password_required", &self.password_required)
            .finish_non_exhaustive()
    }
}

impl From<PdfOpenResult> for FfiPdfOpenResult {
    fn from(v: PdfOpenResult) -> Self {
        Self {
            doc_token: v.doc_token,
            page_count: v.page_count,
            pages: v.pages.into_iter().map(Into::into).collect(),
            encrypted: v.encrypted,
            password_required: v.password_required,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiPdfSearchHit {
    pub page_index: u32,
    pub match_count: u32,
    pub snippet: String,
}

impl From<PdfSearchHit> for FfiPdfSearchHit {
    fn from(v: PdfSearchHit) -> Self {
        Self {
            page_index: v.page_index,
            match_count: v.match_count,
            snippet: v.snippet,
        }
    }
}

// ---- Disc images (.iso) in the vault ----------------------------------------

/// One file or folder of the open disc.
#[derive(Debug, Clone)]
pub struct FfiDiscMember {
    pub index: u32,
    /// Display name (hostile characters replaced; not a path).
    pub name: String,
    /// `"folder"`, or the viewer kind (`"image"`, `"text"`, `"pdf"`, ...).
    pub kind: String,
    pub is_dir: bool,
    pub size: u64,
    /// Unix seconds.
    pub modified: Option<i64>,
    pub hidden: bool,
    pub child_count: u32,
    /// Why it cannot be opened or extracted (unsafe name, zisofs), if so.
    pub problem: Option<String>,
}

impl From<DiscMember> for FfiDiscMember {
    fn from(v: DiscMember) -> Self {
        Self {
            index: v.index as u32,
            name: v.name,
            kind: v.kind.to_owned(),
            is_dir: v.is_dir,
            size: v.size,
            modified: v.modified,
            hidden: v.hidden,
            child_count: v.child_count as u32,
            problem: v.problem,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiDiscFolder {
    pub index: u32,
    pub parent: Option<u32>,
    /// Display path from the disc root (`""` for the root).
    pub path: String,
    pub children: Vec<FfiDiscMember>,
}

impl From<DiscFolder> for FfiDiscFolder {
    fn from(v: DiscFolder) -> Self {
        Self {
            index: v.index as u32,
            parent: v.parent.map(|p| p as u32),
            path: v.path,
            children: v.children.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FfiDiscSkipped {
    pub symlinks: u32,
    pub special: u32,
    pub malformed: u32,
    pub loops: u32,
    pub too_deep: u32,
    pub out_of_range: u32,
    pub unsupported: u32,
}

impl From<DiscSkipped> for FfiDiscSkipped {
    fn from(v: DiscSkipped) -> Self {
        Self {
            symlinks: v.symlinks as u32,
            special: v.special as u32,
            malformed: v.malformed as u32,
            loops: v.loops as u32,
            too_deep: v.too_deep as u32,
            out_of_range: v.out_of_range as u32,
            unsupported: v.unsupported as u32,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiDiscBootEntry {
    pub platform: String,
    pub bootable: bool,
    pub emulation: String,
}

impl From<DiscBootEntry> for FfiDiscBootEntry {
    fn from(v: DiscBootEntry) -> Self {
        Self {
            platform: v.platform.to_owned(),
            bootable: v.bootable,
            emulation: v.emulation.to_owned(),
        }
    }
}

/// One title (a film, an episode, an extra) of a DVD-Video disc.
#[derive(Debug, Clone)]
pub struct FfiDvdTitle {
    pub seconds: u32,
    pub chapters: u32,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct FfiDiscDvd {
    /// In disc order; never empty. Title `n` plays as
    /// `pyxis://disc/<token>/t<n>`, counted from 0.
    pub titles: Vec<FfiDvdTitle>,
    /// CSS-scrambled: the titles cannot be played.
    pub copy_protected: bool,
}

impl From<DiscDvd> for FfiDiscDvd {
    fn from(v: DiscDvd) -> Self {
        Self {
            titles: v
                .titles
                .into_iter()
                .map(|t| FfiDvdTitle {
                    seconds: t.seconds,
                    chapters: t.chapters as u32,
                    bytes: t.bytes,
                })
                .collect(),
            copy_protected: v.copy_protected,
        }
    }
}

/// An open disc. `token` is the handle for the other disc calls, so the
/// `Debug` output leaves it out (`LAW-07.1`).
#[derive(Clone)]
pub struct FfiDiscInfo {
    pub token: String,
    pub entry_id: String,
    pub volume_label: String,
    pub system_id: String,
    pub publisher: String,
    pub preparer: String,
    pub application: String,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    /// `"iso9660"`, `"joliet"` or `"rockRidge"`.
    pub names: String,
    pub joliet: bool,
    pub rock_ridge: bool,
    pub udf: bool,
    pub boot: Vec<FfiDiscBootEntry>,
    pub file_count: u32,
    pub folder_count: u32,
    pub total_bytes: u64,
    pub image_bytes: u64,
    pub skipped: FfiDiscSkipped,
    /// The disc's DVD-Video titles, if it is one.
    pub dvd: Option<FfiDiscDvd>,
    pub root: FfiDiscFolder,
}

impl fmt::Debug for FfiDiscInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDiscInfo")
            .field("token", &"[REDACTED]")
            .field("names", &self.names)
            .field("file_count", &self.file_count)
            .field("folder_count", &self.folder_count)
            .field("total_bytes", &self.total_bytes)
            .finish_non_exhaustive()
    }
}

impl From<DiscInfo> for FfiDiscInfo {
    fn from(v: DiscInfo) -> Self {
        Self {
            token: v.token,
            entry_id: v.entry_id,
            volume_label: v.volume_label,
            system_id: v.system_id,
            publisher: v.publisher,
            preparer: v.preparer,
            application: v.application,
            created: v.created,
            modified: v.modified,
            names: v.names.to_owned(),
            joliet: v.joliet,
            rock_ridge: v.rock_ridge,
            udf: v.udf,
            boot: v.boot.into_iter().map(Into::into).collect(),
            file_count: v.file_count as u32,
            folder_count: v.folder_count as u32,
            total_bytes: v.total_bytes,
            image_bytes: v.image_bytes,
            skipped: v.skipped.into(),
            dvd: v.dvd.map(Into::into),
            root: v.root.into(),
        }
    }
}

/// Request to extract from the open disc. Holds the disc token, so no
/// `Debug` (`LAW-07.1`).
pub struct FfiDiscExtractRequest {
    pub token: String,
    /// Members to extract (folders with their contents); empty = all.
    pub items: Vec<u32>,
    pub dest_folder: String,
    pub create_subfolder: bool,
    pub conflict_mode: FfiConflictMode,
}

impl From<FfiDiscExtractRequest> for DiscExtractRequest {
    fn from(v: FfiDiscExtractRequest) -> Self {
        Self {
            token: v.token,
            items: v.items.into_iter().map(|i| i as usize).collect(),
            dest_folder: v.dest_folder,
            create_subfolder: v.create_subfolder,
            conflict_mode: v.conflict_mode.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiDiscExtractResult {
    pub dest_folder: String,
    pub extracted_files: u64,
    pub created_folders: u64,
    pub skipped: Vec<FfiArchiveIssue>,
    pub failed: Vec<FfiArchiveIssue>,
    pub cancelled: bool,
    pub disc_skipped: FfiDiscSkipped,
}

impl From<DiscExtractResult> for FfiDiscExtractResult {
    fn from(v: DiscExtractResult) -> Self {
        Self {
            dest_folder: v.dest_folder,
            extracted_files: v.extracted_files as u64,
            created_folders: v.created_folders as u64,
            skipped: v.skipped.into_iter().map(Into::into).collect(),
            failed: v.failed.into_iter().map(Into::into).collect(),
            cancelled: v.cancelled,
            disc_skipped: v.disc_skipped.into(),
        }
    }
}

/// Non-secret metadata for a direct remote pack-vault profile (Android TV).
#[derive(Clone)]
pub struct FfiDirectProfile {
    pub id: String,
    pub label: String,
    /// `"sftp"`, `"webdav"`, or `"s3"`.
    pub protocol: String,
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    pub remote_path: String,
    pub bucket: Option<String>,
    pub region: Option<String>,
    pub path_style: bool,
    pub pinned_host_key_sha256: Option<String>,
    /// `"saved_keystore"` or `"ask_every_time"`.
    pub credential_mode: String,
    /// Comes first in the list.
    pub pinned: bool,
}

impl fmt::Debug for FfiDirectProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiDirectProfile")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("protocol", &self.protocol)
            .field("credential_mode", &self.credential_mode)
            .field("has_pinned_key", &self.pinned_host_key_sha256.is_some())
            .finish_non_exhaustive()
    }
}

impl From<DirectProfile> for FfiDirectProfile {
    fn from(p: DirectProfile) -> Self {
        Self {
            id: p.id,
            label: p.label,
            protocol: p.protocol.as_str().to_owned(),
            host: p.host,
            port: p.port,
            username: p.username,
            remote_path: p.remote_path,
            bucket: p.bucket,
            region: p.region,
            path_style: p.path_style,
            pinned_host_key_sha256: p.pinned_host_key_sha256,
            credential_mode: match p.credential_mode {
                DirectCredentialMode::SavedKeystore => "saved_keystore".into(),
                DirectCredentialMode::AskEveryTime => "ask_every_time".into(),
            },
            pinned: p.pinned,
        }
    }
}

pub(crate) fn parse_direct_protocol(s: &str) -> Result<DirectProtocol, FfiError> {
    match s {
        "sftp" => Ok(DirectProtocol::Sftp),
        "webdav" => Ok(DirectProtocol::WebDav),
        "s3" => Ok(DirectProtocol::S3),
        _ => Err(FfiError {
            code: "invalid-input".into(),
            message: "Unsupported remote protocol.".into(),
            hint: String::new(),
            detail: String::new(),
        }),
    }
}

pub(crate) fn parse_direct_credential_mode(s: &str) -> Result<DirectCredentialMode, FfiError> {
    match s {
        "saved_keystore" => Ok(DirectCredentialMode::SavedKeystore),
        "ask_every_time" => Ok(DirectCredentialMode::AskEveryTime),
        _ => Err(FfiError {
            code: "invalid-input".into(),
            message: "Unsupported credential mode.".into(),
            hint: String::new(),
            detail: String::new(),
        }),
    }
}

impl TryFrom<FfiDirectProfile> for DirectProfile {
    type Error = FfiError;

    fn try_from(p: FfiDirectProfile) -> Result<Self, Self::Error> {
        Ok(DirectProfile {
            id: p.id,
            label: p.label,
            protocol: parse_direct_protocol(&p.protocol)?,
            host: p.host,
            port: p.port,
            username: p.username,
            remote_path: p.remote_path,
            bucket: p.bucket,
            region: p.region,
            path_style: p.path_style,
            pinned_host_key_sha256: p.pinned_host_key_sha256,
            credential_mode: parse_direct_credential_mode(&p.credential_mode)?,
            pinned: p.pinned,
        })
    }
}

#[derive(Debug, Clone)]
pub struct FfiDirectHostKeyChallenge {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub is_mismatch: bool,
}

impl From<DirectHostKeyChallenge> for FfiDirectHostKeyChallenge {
    fn from(c: DirectHostKeyChallenge) -> Self {
        Self {
            host: c.host,
            port: c.port,
            key_type: c.key_type,
            fingerprint_sha256: c.fingerprint_sha256,
            is_mismatch: c.is_mismatch,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FfiDirectTestResult {
    pub ok: bool,
    pub message: String,
    pub host_key_challenge: Option<FfiDirectHostKeyChallenge>,
}

impl From<DirectTestResult> for FfiDirectTestResult {
    fn from(r: DirectTestResult) -> Self {
        Self {
            ok: r.ok,
            message: r.message,
            host_key_challenge: r.host_key_challenge.map(Into::into),
        }
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn pending_view_debug_never_prints_token() {
        let secret = "pending-token-must-not-print";
        let view = FfiPendingView {
            token: secret.into(),
            files: 3,
            bytes: 4096,
            mode: Some("delete".into()),
        };
        let shown = format!("{view:?}");
        assert!(!shown.contains(secret), "token leaked: {shown}");
        assert!(shown.contains("files: 3"));
        assert!(shown.contains("4096"));
        assert!(shown.contains(".."));
    }

    #[test]
    fn grow_pending_view_debug_never_prints_token() {
        let secret = "grow-token-must-not-print";
        let view = FfiGrowPendingView {
            token: secret.into(),
            current_pages: 16,
            proposed_pages: 32,
            current_bytes: 1024,
            proposed_bytes: 2048,
            extra_bytes: 1024,
            available_bytes: Some(9999),
        };
        let shown = format!("{view:?}");
        assert!(!shown.contains(secret), "token leaked: {shown}");
        assert!(shown.contains("proposed_pages: 32"));
        assert!(shown.contains(".."));
    }

    #[test]
    fn add_result_debug_never_prints_nested_tokens() {
        let s1 = "nested-pending-tok-aaa";
        let s2 = "nested-grow-tok-bbb";
        let res = FfiAddResult {
            added: 1,
            errors: vec![],
            cancelled: false,
            wipe: None,
            pending: Some(FfiPendingView {
                token: s1.into(),
                files: 1,
                bytes: 10,
                mode: None,
            }),
            pending_grow: Some(FfiGrowPendingView {
                token: s2.into(),
                current_pages: 4,
                proposed_pages: 8,
                current_bytes: 40,
                proposed_bytes: 80,
                extra_bytes: 40,
                available_bytes: None,
            }),
            deleted: None,
            problems: vec![],
            needs_growth: true,
        };
        let shown = format!("{res:?}");
        assert!(!shown.contains(s1), "pending token leaked: {shown}");
        assert!(!shown.contains(s2), "grow token leaked: {shown}");
        assert!(shown.contains("needs_growth: true"));
    }

    #[test]
    fn pdf_open_result_debug_never_prints_doc_token() {
        let secret = "pdf-doc-token-secret-xyz";
        let res = FfiPdfOpenResult {
            doc_token: Some(secret.into()),
            page_count: 12,
            pages: vec![FfiPdfPageSize {
                width_pt: 612.0,
                height_pt: 792.0,
            }],
            encrypted: true,
            password_required: false,
        };
        let shown = format!("{res:?}");
        assert!(!shown.contains(secret), "doc_token leaked: {shown}");
        assert!(shown.contains("page_count: 12"));
        assert!(shown.contains("encrypted: true"));
        assert!(shown.contains(".."));
    }
}
