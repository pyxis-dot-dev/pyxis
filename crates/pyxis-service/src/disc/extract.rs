//! Extracting files from an open disc into the vault (ciphertext only).

use super::{disc_error, disc_source, get_active_disc, member_path};
use crate::archive::guard::{ArchiveLimits, display_name};
use crate::archive::progress::ByteProgress;
use crate::archive::{
    ArchiveIssue, ConflictMode, ExtractContext, archive_stem, find_free_folder_name,
    folder_entry_path, record_folder_ancestors,
};
use crate::disc::DiscSkipped;
use crate::errors::AppError;
use crate::{AppService, import};
use pyxis_core::ops;
use pyxis_core::problem::Problem;
use pyxis_disc::{EntryKind, MemberReader};
use serde::Serialize;
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Parameters for [`AppService::extract_disc`]. Holds the disc token, so
/// no `Debug` (`LAW-07.1`).
#[derive(Clone)]
pub struct DiscExtractRequest {
    pub token: String,
    /// Members to extract (folders with everything in them). Empty: the
    /// whole disc.
    pub items: Vec<usize>,
    pub dest_folder: String,
    /// Put everything in a new folder named after the image.
    pub create_subfolder: bool,
    pub conflict_mode: ConflictMode,
}

/// Outcome of [`AppService::extract_disc`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscExtractResult {
    pub dest_folder: String,
    pub extracted_files: usize,
    pub created_folders: usize,
    pub skipped: Vec<ArchiveIssue>,
    pub failed: Vec<ArchiveIssue>,
    pub cancelled: bool,
    /// What the parser already left out of the tree (symlinks, devices…).
    pub disc_skipped: DiscSkipped,
}

impl AppService {
    /// Copies files of the open disc into the vault, streaming each one from
    /// the image's vault pages into new vault pages (no plaintext on disk).
    pub fn extract_disc(&self, req: DiscExtractRequest) -> Result<DiscExtractResult, AppError> {
        self.extract_disc_with_limits(req, ArchiveLimits::default())
    }

    pub(crate) fn extract_disc_with_limits(
        &self,
        req: DiscExtractRequest,
        limits: ArchiveLimits,
    ) -> Result<DiscExtractResult, AppError> {
        self.ensure_not_rekeying()?;
        if !req.dest_folder.is_empty() {
            import::check_prefix(&req.dest_folder)?;
        }
        let session = self.current_session().ok_or_else(AppError::locked)?;
        session.require_mutable()?;
        let disc = get_active_disc(&session, &req.token)?;
        let img = &disc.image;

        // Members to extract, parents before children, each with how many
        // leading path segments to drop (a selected folder keeps its own
        // name; the whole disc keeps none of the root's).
        let roots = if req.items.is_empty() {
            vec![0]
        } else {
            req.items.clone()
        };
        let mut chosen: Vec<Option<usize>> = vec![None; img.entries.len()];
        for &root in &roots {
            let Some(entry) = img.entries.get(root) else {
                return Err(AppError::with(
                    Problem::NotFound,
                    "No such file on this disc.",
                ));
            };
            let strip = entry.depth.saturating_sub(1);
            let mut stack = vec![root];
            while let Some(i) = stack.pop() {
                if i != 0 && chosen[i].is_none_or(|s| strip < s) {
                    chosen[i] = Some(strip);
                }
                stack.extend_from_slice(disc.children(i));
            }
        }
        let plan: Vec<(usize, usize)> = chosen
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.map(|s| (i, s)))
            .collect();
        let total_bytes: u64 = plan.iter().map(|&(i, _)| img.entries[i].size).sum();

        let operation = self.begin_operation()?;
        let cancel = operation.cancel_flag();
        let progress = ByteProgress::new(
            Arc::clone(&self.providers.events),
            "Extracting…".into(),
            Arc::new(AtomicU64::new(0)),
            total_bytes,
        );

        let dest_root = if req.create_subfolder {
            let (name, _) = session.container_meta(&disc.entry_id)?;
            let mut files = HashSet::new();
            let mut folders = HashSet::new();
            for e in session.container_list()? {
                if let Some(folder) = folder_entry_path(&e) {
                    record_folder_ancestors(folder, &mut folders);
                } else {
                    files.insert(e.name.clone());
                    record_folder_ancestors(ops::parent(&e.name), &mut folders);
                }
            }
            let folder =
                find_free_folder_name(&req.dest_folder, &archive_stem(&name), &files, &folders);
            session.container_mkdir(&folder)?;
            folder
        } else {
            req.dest_folder.clone()
        };

        let mut ctx = ExtractContext::new(
            Arc::clone(&session),
            dest_root.clone(),
            req.conflict_mode,
            limits,
            Arc::clone(&progress),
            Arc::clone(&cancel),
        )?;
        ctx.set_total_items(plan.len());

        let run = catch_unwind(AssertUnwindSafe(|| -> Result<(), AppError> {
            // Folders whose own name was refused: their contents go too.
            let mut blocked = vec![false; img.entries.len()];
            for &(i, strip) in &plan {
                ctx.check_active()?;
                let entry = &img.entries[i];
                let is_dir = entry.kind == EntryKind::Dir;
                if blocked[entry.parent] {
                    blocked[i] = true;
                    continue;
                }
                let shown = || {
                    img.path_segments(i)
                        .iter()
                        .map(|s| display_name(s))
                        .collect::<Vec<_>>()
                        .join("/")
                };
                let path = match member_path(img, i) {
                    Ok(p) => p,
                    Err(reason) => {
                        ctx.note_skipped(&shown(), reason);
                        blocked[i] = true;
                        ctx.advance_progress();
                        continue;
                    }
                };
                let rel = path.split('/').skip(strip).collect::<Vec<_>>().join("/");
                if is_dir {
                    ctx.commit_dir(&rel)?;
                } else if entry.zisofs {
                    ctx.note_skipped(&shown(), "compressed (zisofs) file");
                } else {
                    let src = disc_source(
                        &session,
                        &disc,
                        ctx.cancel_flag(),
                        progress.counter(),
                        Some(Arc::clone(&progress)),
                    );
                    let mut reader = MemberReader::new(src, entry).map_err(disc_error)?;
                    ctx.commit_reader(&rel, &mut reader)?;
                }
                ctx.advance_progress();
            }
            Ok(())
        }));

        progress.finish();
        self.emit_progress(String::new(), 0, 0);

        let outcome = run.unwrap_or_else(|_| {
            Err(AppError::with(
                Problem::Damaged,
                "This disc image appears damaged and could not be extracted safely.",
            ))
        });
        let cancelled = match outcome {
            Ok(()) => false,
            Err(err) if err.message == "Cancelled." && !session.closed.load(Ordering::SeqCst) => {
                true
            }
            Err(err) => return Err(err),
        };
        Ok(DiscExtractResult {
            dest_folder: dest_root,
            extracted_files: ctx.extracted_files,
            created_folders: ctx.created_folders,
            skipped: ctx.skipped,
            failed: ctx.failed,
            cancelled,
            disc_skipped: img.skipped.into(),
        })
    }
}
