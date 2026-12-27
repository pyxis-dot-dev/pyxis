use super::*;
use crate::archive::ConflictMode;
use crate::providers::{HostProviders, StaticPathsProvider};
use pyxis_disc::testkit::{DvdCell, IsoBuilder, ROOT, dvd_title_set};
use pyxis_disc::{DiscLimits, MemSource};
use std::collections::BTreeMap;
use std::io::{Cursor, Seek, SeekFrom};

/// An unlocked service on a small test container (cheap KDF).
fn unlocked_service() -> (tempfile::TempDir, tempfile::TempDir, Arc<AppService>) {
    unlocked_service_with_events(Arc::new(crate::providers::NoopEventSink))
}

fn unlocked_service_with_events(
    events: Arc<dyn crate::providers::EventSink>,
) -> (tempfile::TempDir, tempfile::TempDir, Arc<AppService>) {
    let cfg = tempfile::tempdir().unwrap();
    let vault = tempfile::tempdir().unwrap();
    let providers = HostProviders {
        events,
        paths: Arc::new(StaticPathsProvider {
            config_dir: Some(cfg.path().to_path_buf()),
            data_dir: Some(cfg.path().to_path_buf()),
        }),
        ..HostProviders::default()
    };
    let svc = AppService::new(providers);
    let (_h, key, lock, container) = pyxis_core::container::Container::create_for_tests(
        vault.path(),
        b"disc-test-pass",
        pyxis_core::vault::Algorithm::DEFAULT,
        4096,
        64,
    )
    .unwrap();
    let session = Arc::new(Session::new(
        vault.path().to_path_buf(),
        key,
        lock,
        container,
    ));
    session.set_auto_grow(true);
    *crate::guard(&svc.session) = Some(session);
    (cfg, vault, svc)
}

fn add_bytes(svc: &AppService, name: &str, data: &[u8]) -> String {
    let session = svc.current_session().unwrap();
    let id = session
        .container_add_from_reader(name, data.len() as u64, &mut Cursor::new(data))
        .unwrap();
    store::to_hex(&id)
}

/// Every file in the vault: name -> contents.
fn vault_files(svc: &AppService) -> BTreeMap<String, Vec<u8>> {
    let session = svc.current_session().unwrap();
    session
        .container_list()
        .unwrap()
        .into_iter()
        .filter(|e| crate::archive::folder_entry_path(e).is_none())
        .map(|e| {
            let data = session.container_read(&e.id).unwrap().to_vec();
            (e.name, data)
        })
        .collect()
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed))
        .collect()
}

fn sample_disc() -> Vec<u8> {
    let mut b = IsoBuilder::new("Holiday");
    b.rock_ridge = true;
    b.joliet = true;
    b.extent_chunk = Some(64 * 1024);
    b.file("Fotos/Strand.jpg", &pattern(200_000, 1));
    b.file("Fotos/Berge.jpg", &pattern(3_000, 2));
    b.file("readme.txt", b"hello disc");
    b.dir("Empty");
    b.add_symlink(ROOT, "link", "readme.txt");
    b.build().bytes
}

fn find(svc: &AppService, token: &str, folder: usize, name: &str) -> DiscMember {
    svc.list_disc_folder(token, folder)
        .unwrap()
        .children
        .into_iter()
        .find(|m| m.name == name)
        .unwrap_or_else(|| panic!("{name} not in folder {folder}"))
}

#[test]
fn inspect_lists_folders_and_reads_members_from_the_vault() {
    let (_c, _v, svc) = unlocked_service();
    let id = add_bytes(&svc, "Backups/holiday.iso", &sample_disc());
    let info = svc.inspect_disc(id.clone()).unwrap();
    assert_eq!(info.token.len(), 32);
    assert_eq!(info.entry_id, id);
    assert_eq!(info.volume_label, "Holiday");
    assert_eq!(info.names, "rockRidge");
    assert!(info.joliet && info.rock_ridge && !info.udf);
    assert_eq!((info.file_count, info.folder_count), (3, 2));
    assert_eq!(info.total_bytes, 203_010);
    assert_eq!(info.skipped.symlinks, 1);
    let root: Vec<(&str, &str)> = info
        .root
        .children
        .iter()
        .map(|m| (m.name.as_str(), m.kind))
        .collect();
    assert_eq!(
        root,
        [
            ("Empty", "folder"),
            ("Fotos", "folder"),
            ("readme.txt", "text")
        ]
    );

    let fotos = find(&svc, &info.token, 0, "Fotos");
    assert_eq!(fotos.child_count, 2);
    let folder = svc.list_disc_folder(&info.token, fotos.index).unwrap();
    assert_eq!(folder.path, "Fotos");
    assert_eq!(folder.parent, Some(0));
    let strand = find(&svc, &info.token, fotos.index, "Strand.jpg");
    assert_eq!(strand.kind, "image");
    assert!(strand.problem.is_none());

    let bytes = svc
        .read_disc_member(&info.token, strand.index, 1 << 20)
        .unwrap();
    assert_eq!(&bytes[..], &pattern(200_000, 1)[..]);
    assert!(
        svc.read_disc_member(&info.token, strand.index, 1000)
            .is_err()
    );

    let mut r = svc.open_disc_member(&info.token, strand.index).unwrap();
    r.seek(SeekFrom::Start(150_000)).unwrap();
    let mut chunk = [0u8; 64];
    r.read_exact(&mut chunk).unwrap();
    assert_eq!(&chunk[..], &pattern(200_000, 1)[150_000..150_064]);

    // Viewer reads: pictures with their MIME type, text checked like the
    // editor's, and each viewer refuses the other's files.
    let (img, mime) = svc.read_disc_image(&info.token, strand.index).unwrap();
    assert_eq!((img.len(), mime), (200_000, "image/jpeg"));
    let readme = find(&svc, &info.token, 0, "readme.txt");
    assert_eq!(
        svc.read_disc_text(&info.token, readme.index)
            .unwrap()
            .as_str(),
        "hello disc"
    );
    assert!(svc.read_disc_text(&info.token, strand.index).is_err());
    assert!(svc.read_disc_image(&info.token, readme.index).is_err());

    // Folders and wrong indexes are refused cleanly.
    assert!(svc.open_disc_member(&info.token, fotos.index).is_err());
    assert!(svc.open_disc_member(&info.token, 999).is_err());
    assert!(svc.list_disc_folder(&info.token, strand.index).is_err());
}

#[test]
fn tokens_die_on_close_reopen_and_lock() {
    let (_c, _v, svc) = unlocked_service();
    let id = add_bytes(&svc, "a.iso", &sample_disc());
    let first = svc.inspect_disc(id.clone()).unwrap();
    assert!(
        svc.list_disc_folder("0123456789abcdef0123456789abcdef", 0)
            .is_err()
    );

    let second = svc.inspect_disc(id.clone()).unwrap();
    assert_ne!(first.token, second.token);
    assert!(svc.list_disc_folder(&first.token, 0).is_err());
    svc.close_disc(Some(&first.token)); // stale token: closes nothing
    assert!(svc.list_disc_folder(&second.token, 0).is_ok());
    svc.close_disc(Some(&second.token));
    assert!(svc.list_disc_folder(&second.token, 0).is_err());

    // A reader opened before Lock stops working on Lock.
    let third = svc.inspect_disc(id).unwrap();
    let readme = find(&svc, &third.token, 0, "readme.txt");
    let mut r = svc.open_disc_member(&third.token, readme.index).unwrap();
    let session = svc.current_session().unwrap();
    session.close();
    assert!(crate::guard(&session.active_disc).is_none());
    let mut buf = [0u8; 4];
    let err = r.read(&mut buf).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(get_active_disc(&session, &third.token).is_err());
}

#[test]
fn non_discs_and_limit_breaking_discs_are_refused() {
    let (_c, _v, svc) = unlocked_service();
    let id = add_bytes(&svc, "fake.iso", &[0u8; 40 * 2048]);
    let err = svc.inspect_disc(id).err().unwrap();
    assert!(err.message.contains("not an ISO 9660"), "{}", err.message);

    let id = add_bytes(&svc, "real.iso", &sample_disc());
    let tight = DiscLimits {
        max_entries: 3,
        ..DiscLimits::default()
    };
    assert!(svc.inspect_disc_with_limits(id, tight).is_err());
    assert!(crate::guard(&svc.current_session().unwrap().active_disc).is_none());
}

#[test]
fn extract_whole_disc_into_a_new_folder() {
    let (_c, _v, svc) = unlocked_service();
    let id = add_bytes(&svc, "Backups/holiday.iso", &sample_disc());
    let info = svc.inspect_disc(id).unwrap();
    let res = svc
        .extract_disc(DiscExtractRequest {
            token: info.token.clone(),
            items: Vec::new(),
            dest_folder: "Backups".into(),
            create_subfolder: true,
            conflict_mode: ConflictMode::KeepBoth,
        })
        .unwrap();
    assert_eq!(res.dest_folder, "Backups/holiday");
    assert_eq!(res.extracted_files, 3);
    assert!(res.skipped.is_empty() && res.failed.is_empty() && !res.cancelled);
    assert_eq!(res.disc_skipped.symlinks, 1);
    let files = vault_files(&svc);
    assert_eq!(files["Backups/holiday/readme.txt"], b"hello disc");
    assert_eq!(
        files["Backups/holiday/Fotos/Strand.jpg"],
        pattern(200_000, 1)
    );
    assert_eq!(files["Backups/holiday/Fotos/Berge.jpg"], pattern(3_000, 2));
    let session = svc.current_session().unwrap();
    let folders: Vec<String> = session
        .container_list()
        .unwrap()
        .iter()
        .filter_map(|e| crate::archive::folder_entry_path(e).map(str::to_owned))
        .collect();
    assert!(folders.contains(&"Backups/holiday/Empty".to_owned()));
}

/// Records progress and holds each update a little past the 100 ms
/// throttle, so the next read is always allowed to send one.
#[derive(Default)]
struct SlowRecorder(std::sync::Mutex<Vec<crate::Progress>>);

impl crate::providers::EventSink for SlowRecorder {
    fn progress(&self, progress: crate::Progress) {
        self.0.lock().unwrap().push(progress);
        std::thread::sleep(std::time::Duration::from_millis(120));
    }
}

#[test]
fn extract_progress_moves_inside_one_large_file() {
    let events = Arc::new(SlowRecorder::default());
    let (_c, _v, svc) = unlocked_service_with_events(events.clone());
    let big = pattern(4 * 64 * 1024, 7);
    let mut b = IsoBuilder::new("Big");
    b.file("big.bin", &big);
    let id = add_bytes(&svc, "big.iso", &b.build().bytes);
    let info = svc.inspect_disc(id).unwrap();
    events.0.lock().unwrap().clear();
    let res = svc
        .extract_disc(DiscExtractRequest {
            token: info.token,
            items: Vec::new(),
            dest_folder: String::new(),
            create_subfolder: false,
            conflict_mode: ConflictMode::KeepBoth,
        })
        .unwrap();
    assert_eq!(res.extracted_files, 1);
    let total = big.len() as u64;
    let sent = events.0.lock().unwrap().clone();
    // Before the one file is done (label still 0/1), the byte count
    // must already be moving: the bar is not stuck until the file ends.
    let mid_file: Vec<u64> = sent
        .iter()
        .filter(|p| p.label == "Extracting (0/1)…" && p.total == total)
        .map(|p| p.done)
        .collect();
    assert!(
        mid_file.iter().any(|&d| d > 0 && d < total),
        "no progress inside the file: {mid_file:?}"
    );
    assert!(mid_file.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(vault_files(&svc)["big.bin"], big);
}

#[test]
fn extract_a_selection_keeps_its_folder_name_and_resolves_conflicts() {
    let (_c, _v, svc) = unlocked_service();
    let id = add_bytes(&svc, "holiday.iso", &sample_disc());
    let info = svc.inspect_disc(id).unwrap();
    let fotos = find(&svc, &info.token, 0, "Fotos");
    let readme = find(&svc, &info.token, 0, "readme.txt");
    let strand = find(&svc, &info.token, fotos.index, "Strand.jpg");
    let req = |items: Vec<usize>, mode| DiscExtractRequest {
        token: info.token.clone(),
        items,
        dest_folder: "Out".into(),
        create_subfolder: false,
        conflict_mode: mode,
    };
    // A folder plus a file inside it: the file goes inside the folder once.
    let res = svc
        .extract_disc(req(vec![fotos.index, strand.index], ConflictMode::KeepBoth))
        .unwrap();
    assert_eq!(res.extracted_files, 2);
    let files = vault_files(&svc);
    assert!(files.contains_key("Out/Fotos/Strand.jpg"));
    assert!(files.contains_key("Out/Fotos/Berge.jpg"));
    assert!(!files.contains_key("Out/Strand.jpg"));

    svc.extract_disc(req(vec![readme.index], ConflictMode::KeepBoth))
        .unwrap();
    svc.extract_disc(req(vec![readme.index], ConflictMode::KeepBoth))
        .unwrap();
    let skip = svc
        .extract_disc(req(vec![readme.index], ConflictMode::Skip))
        .unwrap();
    assert_eq!((skip.extracted_files, skip.skipped.len()), (0, 1));
    let files = vault_files(&svc);
    assert!(files.contains_key("Out/readme.txt"));
    assert!(files.contains_key("Out/readme (2).txt"));
    assert!(
        svc.extract_disc(req(vec![999], ConflictMode::Skip))
            .is_err()
    );
}

#[test]
fn hostile_names_are_skipped_with_their_contents() {
    let (_c, _v, svc) = unlocked_service();
    let mut b = IsoBuilder::new("evil");
    b.rock_ridge = true;
    b.file("ok/good.txt", b"good");
    b.add_file(ROOT, "../../escape.txt", b"x");
    b.add_file(ROOT, "evil\u{202E}gpj.exe", b"x");
    let bad = b.add_dir(ROOT, "a\\b");
    b.add_file(bad, "inside.txt", b"x");
    let empty = b.add_dir(ROOT, "");
    b.add_file(empty, "aliased.txt", b"x");
    let id = add_bytes(&svc, "evil.iso", &b.build().bytes);
    let info = svc.inspect_disc(id).unwrap();
    let flagged: Vec<&str> = info
        .root
        .children
        .iter()
        .filter(|m| m.problem.is_some())
        .map(|m| m.name.as_str())
        .collect();
    assert_eq!(flagged.len(), 4, "{flagged:?}");
    // Display names never carry the BiDi override.
    assert!(flagged.iter().all(|n| !n.contains('\u{202E}')));

    let res = svc
        .extract_disc(DiscExtractRequest {
            token: info.token.clone(),
            items: Vec::new(),
            dest_folder: String::new(),
            create_subfolder: false,
            conflict_mode: ConflictMode::KeepBoth,
        })
        .unwrap();
    assert_eq!(res.extracted_files, 1);
    // One report per refused name; the contents of refused folders are
    // left out without a report each.
    assert_eq!(res.skipped.len(), 4, "{:?}", res.skipped);
    let names: Vec<String> = vault_files(&svc).into_keys().collect();
    assert_eq!(names, ["evil.iso", "ok/good.txt"]);
}

#[test]
fn member_path_refuses_names_that_would_escape_or_alias() {
    let mut b = IsoBuilder::new("names");
    b.rock_ridge = true;
    b.file("Fotos/Strand.jpg", b"a");
    b.add_file(ROOT, "../../etc/passwd", b"b");
    b.add_file(ROOT, "evil\u{202E}gpj.exe", b"c");
    b.add_file(ROOT, "a\\b", b"d");
    b.add_file(ROOT, "C:", b"e");
    b.add_file(ROOT, ".pyxis-folder", b"f");
    b.add_file(ROOT, "", b"g");
    // An empty folder name must not alias its parent ("Fotos/" -> "Fotos").
    let fotos = b.dir("Fotos");
    b.add_dir(fotos, "");
    let iso = b.build();
    let img = inspect(&mut MemSource(&iso.bytes[..]), &DiscLimits::default()).unwrap();
    let ok: Vec<String> = (1..img.entries.len())
        .filter_map(|i| member_path(&img, i).ok())
        .collect();
    assert_eq!(ok, ["Fotos", "Fotos/Strand.jpg"]);
    assert!(member_path(&img, 0).is_err());
    assert!(member_path(&img, 999).is_err());
}

/// A DVD-Video disc with one 20-second title, plus an `.avi` that is not one.
fn dvd_disc(scrambled: bool) -> Vec<u8> {
    dvd_disc_with(scrambled, |_| ())
}

fn dvd_disc_with(scrambled: bool, change: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let cells = [0, 0].map(|start| DvdCell {
        start,
        units: 20,
        angles: 1,
    });
    let (ifo, mut vob) = dvd_title_set(&[cells.to_vec()], scrambled);
    change(&mut vob);
    let mut b = IsoBuilder::new("Film");
    b.file("VIDEO_TS/VTS_01_0.IFO", &ifo);
    b.file("VIDEO_TS/VTS_01_1.VOB", &vob);
    b.file("fake.avi", b"<html>not a video</html>");
    b.build().bytes
}

fn video_problem(svc: &AppService, id: &str) -> Option<&'static str> {
    svc.video_problem(id).unwrap()
}

#[test]
fn dvd_titles_and_disc_videos_open_without_extracting() {
    let (_c, _v, svc) = unlocked_service();
    let id = add_bytes(&svc, "film.iso", &dvd_disc(false));
    let info = svc.inspect_disc(id.clone()).unwrap();
    let dvd = info.dvd.as_ref().unwrap();
    assert!(!dvd.copy_protected);
    assert_eq!(dvd.titles.len(), 1);
    assert_eq!((dvd.titles[0].seconds, dvd.titles[0].chapters), (20, 2));

    let read = |item| {
        let mut stream = svc.open_disc_video(&info.token, item).unwrap();
        assert_eq!(store::to_hex(&stream.disc_id), id);
        let mut data = Vec::new();
        stream.reader.read_to_end(&mut data).unwrap();
        data
    };
    let title = read(DiscVideoItem::Title(0));
    assert_eq!(title.len() as u64, dvd.titles[0].bytes);
    let video_ts = find(&svc, &info.token, 0, "VIDEO_TS").index;
    let vob = find(&svc, &info.token, video_ts, "VTS_01_1.VOB");
    assert_eq!(vob.kind, "video");
    let file = read(DiscVideoItem::Member(vob.index));
    // Same sectors, but the title's second half has its clock moved on.
    assert_eq!(file.len(), title.len());
    assert!(file[..file.len() / 2] == title[..title.len() / 2]);
    assert!(file != title);
    // Nothing was added to the vault.
    assert_eq!(vault_files(&svc).len(), 1);

    let refuse = |token: &str, item| svc.open_disc_video(token, item).err().unwrap();
    refuse(&info.token, DiscVideoItem::Title(1));
    assert_eq!(video_problem(&svc, &id), Some("unsupported"));
    let avi = find(&svc, &info.token, 0, "fake.avi").index;
    refuse(&info.token, DiscVideoItem::Member(avi));
    assert_eq!(video_problem(&svc, &id), Some("invalid-avi"));
    // A good open clears the note.
    read(DiscVideoItem::Title(0));
    assert_eq!(video_problem(&svc, &id), None);

    refuse(&"0".repeat(32), DiscVideoItem::Title(0));
    svc.close_disc(Some(&info.token));
    refuse(&info.token, DiscVideoItem::Title(0));
}

#[test]
fn a_playlist_on_a_disc_is_not_played() {
    let list = b"#EXTM3U\nhttps://evil.example/seen\n";
    let (_c, _v, svc) = unlocked_service();
    let iso = dvd_disc_with(false, |vob| vob[..list.len()].copy_from_slice(list));
    let id = add_bytes(&svc, "film.iso", &iso);
    let info = svc.inspect_disc(id.clone()).unwrap();
    let video_ts = find(&svc, &info.token, 0, "VIDEO_TS").index;
    let vob = find(&svc, &info.token, video_ts, "VTS_01_1.VOB").index;
    for item in [DiscVideoItem::Title(0), DiscVideoItem::Member(vob)] {
        assert!(svc.open_disc_video(&info.token, item).is_err());
        assert_eq!(video_problem(&svc, &id), Some("not-media"), "{item:?}");
    }
}

#[test]
fn copy_protected_dvds_are_listed_but_not_played() {
    let (_c, _v, svc) = unlocked_service();
    let id = add_bytes(&svc, "film.iso", &dvd_disc(true));
    let info = svc.inspect_disc(id.clone()).unwrap();
    let dvd = info.dvd.as_ref().unwrap();
    assert!(dvd.copy_protected);
    assert_eq!(dvd.titles.len(), 1);
    let video_ts = find(&svc, &info.token, 0, "VIDEO_TS").index;
    let vob = find(&svc, &info.token, video_ts, "VTS_01_1.VOB").index;
    for item in [DiscVideoItem::Title(0), DiscVideoItem::Member(vob)] {
        let err = svc.open_disc_video(&info.token, item).err().unwrap();
        assert!(err.message.contains("copy-protected"), "{}", err.message);
        assert_eq!(video_problem(&svc, &id), Some("copy-protected"));
    }
}
