//! Synthetic ISO 9660 images for tests (this crate's and `pyxis-service`'s
//! laws). Built in memory from made-up names and bytes; no real media.
//!
//! The builder writes what the parser reads: volume descriptors, directory
//! records (primary tree, optional Joliet tree), Rock Ridge entries
//! (`SP`/`ER`/`PX`/`NM`/`SL`/`CL`/`PL`/`RE`, optionally through `CE`
//! continuation areas), multi-extent files, L/M path tables (the parser
//! does not use them, but other readers such as libarchive require them)
//! and an El Torito catalog.

use crate::SECTOR_SIZE;
use std::collections::{HashMap, VecDeque};

/// The root folder's node id.
pub const ROOT: usize = 0;

#[derive(Clone)]
enum Kind {
    Dir,
    File(Vec<u8>),
    Symlink(String),
    Device,
}

#[derive(Clone)]
struct Node {
    name: String,
    parent: usize,
    kind: Kind,
    relocated: bool,
    hidden: bool,
}

/// Builds a synthetic image. Set the public switches, add nodes, `build`.
pub struct IsoBuilder {
    pub volume_id: String,
    pub joliet: bool,
    pub rock_ridge: bool,
    /// Put every Rock Ridge entry except `SP` in a `CE` continuation area.
    pub rr_in_continuation: bool,
    pub el_torito: bool,
    /// Split files longer than this many bytes (a multiple of 2048) into
    /// multi-extent records.
    pub extent_chunk: Option<usize>,
    nodes: Vec<Node>,
}

/// A built image and where its directory records are, for mutation tests.
pub struct BuiltIso {
    pub bytes: Vec<u8>,
    /// Byte offset of every directory record written, `.`/`..` included.
    pub records: Vec<usize>,
    /// First sector of every directory extent (all trees).
    pub dir_lbas: Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Which {
    Primary,
    Joliet,
}

#[derive(Clone, Copy)]
enum Rec {
    Dot,
    DotDot,
    Normal(usize),
    /// Rock Ridge `CL` stand-in for a relocated directory.
    ClStub(usize),
    /// A relocated directory inside `rr_moved` (`RE`).
    Relocated(usize),
}

/// One rendered directory record and, if its Rock Ridge entries overflow,
/// the continuation area (sector, bytes) they move to.
type Rendered = (Vec<u8>, Option<(u32, Vec<u8>)>);

#[derive(Default)]
struct Layout {
    dirs: HashMap<(Which, usize), (u32, u32)>,
    files: HashMap<usize, Vec<(u32, u32)>>,
    ce_base: u32,
}

fn both16(v: u16) -> [u8; 4] {
    let mut o = [0u8; 4];
    o[..2].copy_from_slice(&v.to_le_bytes());
    o[2..].copy_from_slice(&v.to_be_bytes());
    o
}

fn both32(v: u32) -> [u8; 8] {
    let mut o = [0u8; 8];
    o[..4].copy_from_slice(&v.to_le_bytes());
    o[4..].copy_from_slice(&v.to_be_bytes());
    o
}

fn entry(sig: &[u8; 2], body: &[u8]) -> Vec<u8> {
    let mut e = vec![sig[0], sig[1], (4 + body.len()) as u8, 1];
    e.extend_from_slice(body);
    e
}

fn px(mode: u32) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [mode, 1, 0, 0] {
        b.extend_from_slice(&both32(v));
    }
    entry(b"PX", &b)
}

fn nm(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let chunks: Vec<&[u8]> = if name.is_empty() {
        vec![&[]]
    } else {
        name.chunks(250).collect()
    };
    for (i, chunk) in chunks.iter().enumerate() {
        let flags = u8::from(i + 1 < chunks.len());
        let mut body = vec![flags];
        body.extend_from_slice(chunk);
        out.extend(entry(b"NM", &body));
    }
    out
}

fn sl(target: &str) -> Vec<u8> {
    let t = &target.as_bytes()[..target.len().min(240)];
    let mut body = vec![0u8, 0, t.len() as u8];
    body.extend_from_slice(t);
    entry(b"SL", &body)
}

fn lba_entry(sig: &[u8; 2], lba: u32) -> Vec<u8> {
    entry(sig, &both32(lba))
}

fn sp() -> Vec<u8> {
    entry(b"SP", &[0xBE, 0xEF, 0])
}

fn er() -> Vec<u8> {
    let id = b"RRIP_1991A";
    let mut body = vec![id.len() as u8, 0, 0, 1];
    body.extend_from_slice(id);
    entry(b"ER", &body)
}

fn ce(lba: u32, len: u32) -> Vec<u8> {
    let mut body = Vec::new();
    for v in [lba, 0, len] {
        body.extend_from_slice(&both32(v));
    }
    entry(b"CE", &body)
}

/// A UTF-8 prefix of at most `max` bytes, cut on a character boundary.
fn utf8_prefix(s: &str, max: usize) -> &[u8] {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s.as_bytes()[..end]
}

fn pad_text(dst: &mut [u8], text: &[u8]) {
    dst.fill(b' ');
    let n = text.len().min(dst.len());
    dst[..n].copy_from_slice(&text[..n]);
}

const RECORD_DATE: [u8; 7] = [126, 1, 2, 3, 4, 5, 0];
const DESCRIPTOR_DATE: &[u8; 17] = b"2026010203040500\0";

impl IsoBuilder {
    pub fn new(volume_id: &str) -> Self {
        Self {
            volume_id: volume_id.to_owned(),
            joliet: false,
            rock_ridge: false,
            rr_in_continuation: false,
            el_torito: false,
            extent_chunk: None,
            nodes: vec![Node {
                name: String::new(),
                parent: ROOT,
                kind: Kind::Dir,
                relocated: false,
                hidden: false,
            }],
        }
    }

    fn add(&mut self, parent: usize, name: &str, kind: Kind) -> usize {
        assert!(
            matches!(self.nodes[parent].kind, Kind::Dir),
            "parent is a folder"
        );
        self.nodes.push(Node {
            name: name.to_owned(),
            parent,
            kind,
            relocated: false,
            hidden: false,
        });
        self.nodes.len() - 1
    }

    pub fn add_dir(&mut self, parent: usize, name: &str) -> usize {
        self.add(parent, name, Kind::Dir)
    }

    pub fn add_file(&mut self, parent: usize, name: &str, data: &[u8]) -> usize {
        self.add(parent, name, Kind::File(data.to_vec()))
    }

    pub fn add_symlink(&mut self, parent: usize, name: &str, target: &str) -> usize {
        self.add(parent, name, Kind::Symlink(target.to_owned()))
    }

    pub fn add_device(&mut self, parent: usize, name: &str) -> usize {
        self.add(parent, name, Kind::Device)
    }

    /// The folder at `path` (`a/b/c`), creating missing parents.
    pub fn dir(&mut self, path: &str) -> usize {
        let mut at = ROOT;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let found = (1..self.nodes.len()).find(|&i| {
                let n = &self.nodes[i];
                n.parent == at && n.name == seg && matches!(n.kind, Kind::Dir)
            });
            at = match found {
                Some(i) => i,
                None => self.add_dir(at, seg),
            };
        }
        at
    }

    /// A file at `path`, creating missing parent folders.
    pub fn file(&mut self, path: &str, data: &[u8]) -> usize {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = self.dir(dir);
        self.add_file(parent, name, data)
    }

    /// Moves a folder to `rr_moved` with `CL`/`RE` links (Rock Ridge only),
    /// the way mastering tools relocate folders deeper than 8 levels.
    pub fn relocate(&mut self, node: usize) {
        self.nodes[node].relocated = true;
    }

    /// Sets the ISO 9660 "existence" (hidden) flag.
    pub fn hide(&mut self, node: usize) {
        self.nodes[node].hidden = true;
    }

    fn rr_moved(&self) -> Option<usize> {
        let any = self.rock_ridge
            && self
                .nodes
                .iter()
                .any(|n| n.relocated && matches!(n.kind, Kind::Dir));
        any.then_some(self.nodes.len())
    }

    fn is_dir(&self, id: usize) -> bool {
        id >= self.nodes.len() || matches!(self.nodes[id].kind, Kind::Dir)
    }

    fn relocated_dir(&self, id: usize) -> bool {
        self.rock_ridge && id < self.nodes.len() && self.nodes[id].relocated && self.is_dir(id)
    }

    fn kids(&self, d: usize) -> impl Iterator<Item = usize> + '_ {
        (1..self.nodes.len()).filter(move |&i| self.nodes[i].parent == d)
    }

    fn records(&self, which: Which, d: usize) -> Vec<Rec> {
        let mut v = vec![Rec::Dot, Rec::DotDot];
        let rr_moved = self.rr_moved();
        if Some(d) == rr_moved {
            v.extend(
                (1..self.nodes.len())
                    .filter(|&i| self.relocated_dir(i))
                    .map(Rec::Relocated),
            );
            return v;
        }
        for c in self.kids(d) {
            let special = matches!(self.nodes[c].kind, Kind::Symlink(_) | Kind::Device);
            if special && (which == Which::Joliet || !self.rock_ridge) {
                continue;
            }
            if which == Which::Primary && self.relocated_dir(c) {
                v.push(Rec::ClStub(c));
            } else {
                v.push(Rec::Normal(c));
            }
        }
        if which == Which::Primary
            && d == ROOT
            && let Some(m) = rr_moved
        {
            v.push(Rec::Normal(m));
        }
        v
    }

    fn primary_parent(&self, d: usize) -> usize {
        match self.rr_moved() {
            Some(m) if d == m => ROOT,
            Some(m) if self.relocated_dir(d) => m,
            _ if d == ROOT => ROOT,
            _ => self.nodes[d].parent,
        }
    }

    fn dir_order(&self, which: Which) -> Vec<usize> {
        let mut order = Vec::new();
        let mut queue = VecDeque::from([ROOT]);
        while let Some(d) = queue.pop_front() {
            order.push(d);
            for r in self.records(which, d) {
                match r {
                    Rec::Normal(c) | Rec::Relocated(c) if self.is_dir(c) => queue.push_back(c),
                    _ => {}
                }
            }
        }
        order
    }

    fn name_of(&self, id: usize) -> &str {
        if id >= self.nodes.len() {
            "rr_moved"
        } else {
            &self.nodes[id].name
        }
    }

    fn ident(&self, which: Which, id: usize) -> Vec<u8> {
        let file = !self.is_dir(id);
        let name = self.name_of(id);
        let mut out = match which {
            Which::Primary if self.rock_ridge => format!("N{id}").into_bytes(),
            Which::Primary => name
                .chars()
                .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'_'))
                .collect(),
            Which::Joliet => {
                let mut b: Vec<u8> = name.encode_utf16().flat_map(u16::to_be_bytes).collect();
                b.truncate(200);
                b
            }
        };
        if out.is_empty() {
            out = match which {
                Which::Joliet => vec![0, b'_'],
                Which::Primary => vec![b'_'],
            };
        }
        if which == Which::Primary {
            out.truncate(200);
        }
        if file {
            match which {
                Which::Joliet => out.extend_from_slice(&[0, b';', 0, b'1']),
                Which::Primary => out.extend_from_slice(b";1"),
            }
        }
        out
    }

    fn mode(&self, id: usize) -> u32 {
        match self.nodes.get(id).map(|n| &n.kind) {
            None | Some(Kind::Dir) => 0o040755,
            Some(Kind::File(_)) => 0o100644,
            Some(Kind::Symlink(_)) => 0o120777,
            Some(Kind::Device) => 0o020644,
        }
    }

    /// Rock Ridge entries for one record (without `SP`).
    fn rr_entries(&self, rec: Rec, d: usize, layout: &Layout) -> Vec<u8> {
        let mut su = Vec::new();
        match rec {
            Rec::Dot if d == ROOT => {
                su.extend(px(0o040755));
                su.extend(er());
            }
            Rec::Dot => su.extend(px(0o040755)),
            Rec::DotDot => {
                su.extend(px(0o040755));
                if self.relocated_dir(d) {
                    let real = self.nodes[d].parent;
                    let lba = layout.dirs.get(&(Which::Primary, real)).map_or(0, |v| v.0);
                    su.extend(lba_entry(b"PL", lba));
                }
            }
            Rec::Normal(c) | Rec::ClStub(c) | Rec::Relocated(c) => {
                su.extend(px(self.mode(c)));
                su.extend(nm(utf8_prefix(self.name_of(c), 1200)));
                if let Some(Kind::Symlink(t)) = self.nodes.get(c).map(|n| &n.kind) {
                    su.extend(sl(t));
                }
                if let Rec::ClStub(_) = rec {
                    let lba = layout.dirs.get(&(Which::Primary, c)).map_or(0, |v| v.0);
                    su.extend(lba_entry(b"CL", lba));
                }
                if let Rec::Relocated(_) = rec {
                    su.extend(entry(b"RE", &[]));
                }
            }
        }
        su
    }

    /// The records of one directory: (record bytes, CE payload).
    fn render_dir(
        &self,
        which: Which,
        d: usize,
        layout: &Layout,
        ce_next: &mut u32,
    ) -> Vec<Rendered> {
        let mut out = Vec::new();
        let parent = match which {
            Which::Primary => self.primary_parent(d),
            Which::Joliet => self.nodes[d].parent,
        };
        for rec in self.records(which, d) {
            let (ident, target, is_dir) = match rec {
                Rec::Dot => (vec![0u8], d, true),
                Rec::DotDot => (vec![1u8], parent, true),
                Rec::Normal(c) | Rec::Relocated(c) | Rec::ClStub(c) => {
                    (self.ident(which, c), c, self.is_dir(c))
                }
            };
            let hidden = target < self.nodes.len()
                && self.nodes[target].hidden
                && !matches!(rec, Rec::Dot | Rec::DotDot);
            let pieces: Vec<(u32, u32)> = if matches!(rec, Rec::ClStub(_)) {
                vec![(0, 0)]
            } else if is_dir {
                vec![*layout.dirs.get(&(which, target)).unwrap_or(&(0, 0))]
            } else {
                match layout.files.get(&target) {
                    Some(p) if !p.is_empty() => p.clone(),
                    _ => vec![(0, 0)],
                }
            };
            let rr = which == Which::Primary && self.rock_ridge;
            let su_body = if rr {
                self.rr_entries(rec, d, layout)
            } else {
                Vec::new()
            };
            let sp_bytes = if rr && d == ROOT && matches!(rec, Rec::Dot) {
                sp()
            } else {
                Vec::new()
            };
            let fixed = 33 + ident.len() + usize::from(ident.len() % 2 == 0);
            let inline_room = 255 - fixed - sp_bytes.len();
            let (inline, payload) = if rr
                && (self.rr_in_continuation || su_body.len() > inline_room)
                && !su_body.is_empty()
            {
                // Like mastering tools: `PX` stays inline, the rest
                // moves to the continuation area.
                let lba = layout.ce_base + *ce_next;
                *ce_next += 1;
                let keep = if su_body.starts_with(b"PX") {
                    usize::from(su_body[2])
                } else {
                    0
                };
                let mut inline = sp_bytes.clone();
                inline.extend_from_slice(&su_body[..keep]);
                let rest = su_body[keep..].to_vec();
                inline.extend(ce(lba, rest.len() as u32));
                (inline, Some((lba, rest)))
            } else {
                let mut inline = sp_bytes.clone();
                inline.extend(su_body);
                (inline, None)
            };
            for (i, &(lba, len)) in pieces.iter().enumerate() {
                let mut flags = 0u8;
                if is_dir && !matches!(rec, Rec::ClStub(_)) {
                    flags |= 0x02;
                }
                if hidden {
                    flags |= 0x01;
                }
                if i + 1 < pieces.len() {
                    flags |= 0x80;
                }
                let total = fixed + inline.len();
                let mut r = vec![0u8; total];
                r[0] = total as u8;
                r[2..10].copy_from_slice(&both32(lba));
                r[10..18].copy_from_slice(&both32(len));
                r[18..25].copy_from_slice(&RECORD_DATE);
                r[25] = flags;
                r[28..32].copy_from_slice(&both16(1));
                r[32] = ident.len() as u8;
                r[33..33 + ident.len()].copy_from_slice(&ident);
                r[fixed..].copy_from_slice(&inline);
                // Only the first record of a chain points at the CE area.
                out.push((r, if i == 0 { payload.clone() } else { None }));
            }
        }
        out
    }

    fn dir_sectors(records: &[Rendered]) -> u32 {
        let mut sectors = 1u32;
        let mut off = 0usize;
        for (r, _) in records {
            if off + r.len() > SECTOR_SIZE {
                sectors += 1;
                off = 0;
            }
            off += r.len();
        }
        sectors
    }

    /// The path table of one tree: every folder in `dirs` order (breadth
    /// first), each naming its parent by 1-based position.
    fn path_table(
        &self,
        which: Which,
        dirs: &[usize],
        layout: &Layout,
        big_endian: bool,
    ) -> Vec<u8> {
        let mut t = Vec::new();
        for &d in dirs {
            let ident = if d == ROOT {
                vec![0u8]
            } else {
                self.ident(which, d)
            };
            let parent = match which {
                Which::Primary => self.primary_parent(d),
                Which::Joliet => self.nodes[d].parent,
            };
            let number = dirs.iter().position(|&x| x == parent).map_or(1, |i| i + 1) as u16;
            let lba = layout.dirs.get(&(which, d)).map_or(0, |v| v.0);
            t.push(ident.len() as u8);
            t.push(0);
            if big_endian {
                t.extend_from_slice(&lba.to_be_bytes());
                t.extend_from_slice(&number.to_be_bytes());
            } else {
                t.extend_from_slice(&lba.to_le_bytes());
                t.extend_from_slice(&number.to_le_bytes());
            }
            t.extend_from_slice(&ident);
            if ident.len() % 2 == 1 {
                t.push(0);
            }
        }
        t
    }

    fn descriptor(&self, kind: u8, root: (u32, u32), total: u32, pt: (u32, u32, u32)) -> Vec<u8> {
        let mut d = vec![0u8; SECTOR_SIZE];
        d[0] = kind;
        d[1..6].copy_from_slice(b"CD001");
        d[6] = 1;
        pad_text(&mut d[8..40], b"PYXIS TEST");
        if kind == 2 {
            let label: Vec<u8> = self
                .volume_id
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect();
            d[40..72].fill(0);
            for pair in d[40..72].as_chunks_mut::<2>().0 {
                pair.copy_from_slice(&[0, b' ']);
            }
            let n = label.len().min(32) & !1;
            d[40..40 + n].copy_from_slice(&label[..n]);
            d[88..91].copy_from_slice(b"%/E");
        } else {
            pad_text(
                &mut d[40..72],
                self.volume_id.to_ascii_uppercase().as_bytes(),
            );
        }
        d[80..88].copy_from_slice(&both32(total));
        d[120..124].copy_from_slice(&both16(1));
        d[124..128].copy_from_slice(&both16(1));
        d[128..132].copy_from_slice(&both16(SECTOR_SIZE as u16));
        d[132..140].copy_from_slice(&both32(pt.0));
        d[140..144].copy_from_slice(&pt.1.to_le_bytes());
        d[148..152].copy_from_slice(&pt.2.to_be_bytes());
        let mut rec = [0u8; 34];
        rec[0] = 34;
        rec[2..10].copy_from_slice(&both32(root.0));
        rec[10..18].copy_from_slice(&both32(root.1));
        rec[18..25].copy_from_slice(&RECORD_DATE);
        rec[25] = 0x02;
        rec[28..32].copy_from_slice(&both16(1));
        rec[32] = 1;
        d[156..190].copy_from_slice(&rec);
        for range in [
            190..318,
            318..446,
            446..574,
            574..702,
            702..739,
            739..776,
            776..813,
        ] {
            d[range].fill(b' ');
        }
        pad_text(&mut d[318..446], b"PYXIS TESTKIT");
        d[813..830].copy_from_slice(DESCRIPTOR_DATE);
        d[830..847].copy_from_slice(DESCRIPTOR_DATE);
        d[881] = 1;
        d
    }

    pub fn build(&self) -> BuiltIso {
        let primary_dirs = self.dir_order(Which::Primary);
        let joliet_dirs = if self.joliet {
            self.dir_order(Which::Joliet)
        } else {
            Vec::new()
        };

        // Descriptor area.
        let mut lba = 16u32;
        let pvd_lba = lba;
        lba += 1;
        let boot_lba = self.el_torito.then(|| {
            lba += 1;
            lba - 1
        });
        let svd_lba = self.joliet.then(|| {
            lba += 1;
            lba - 1
        });
        let term_lba = lba;
        lba += 1;
        let catalog = self.el_torito.then(|| {
            lba += 2;
            (lba - 2, lba - 1)
        });
        // Path tables (L then M) for each tree; their size does not depend
        // on where the folders go.
        let blank = Layout::default();
        let mut tables = HashMap::new();
        for (which, dirs) in [
            (Which::Primary, &primary_dirs),
            (Which::Joliet, &joliet_dirs),
        ] {
            if dirs.is_empty() {
                continue;
            }
            let size = self.path_table(which, dirs, &blank, false).len() as u32;
            let n = size.div_ceil(SECTOR_SIZE as u32);
            tables.insert(which, (size, lba, lba + n));
            lba += 2 * n;
        }

        // Pass 1 with a blank layout: record sizes and the CE count do not
        // depend on where things are.
        let mut ce_count = 0u32;
        let mut sizes = HashMap::new();
        for (which, dirs) in [
            (Which::Primary, &primary_dirs),
            (Which::Joliet, &joliet_dirs),
        ] {
            for &d in dirs {
                let recs = self.render_dir(which, d, &blank, &mut ce_count);
                sizes.insert((which, d), Self::dir_sectors(&recs));
            }
        }

        let mut layout = Layout::default();
        for (which, dirs) in [
            (Which::Primary, &primary_dirs),
            (Which::Joliet, &joliet_dirs),
        ] {
            for &d in dirs {
                let n = sizes[&(which, d)];
                layout
                    .dirs
                    .insert((which, d), (lba, n * SECTOR_SIZE as u32));
                lba += n;
            }
        }
        layout.ce_base = lba;
        lba += ce_count;
        for (id, node) in self.nodes.iter().enumerate() {
            if let Kind::File(data) = &node.kind {
                let chunk = self.extent_chunk.unwrap_or(usize::MAX).max(1);
                let mut pieces = Vec::new();
                for part in data.chunks(chunk) {
                    pieces.push((lba, part.len() as u32));
                    lba += part.len().div_ceil(SECTOR_SIZE) as u32;
                }
                layout.files.insert(id, pieces);
            }
        }
        let total = lba;
        let mut img = vec![0u8; total as usize * SECTOR_SIZE];
        let at = |l: u32| l as usize * SECTOR_SIZE;

        let primary_root = layout.dirs[&(Which::Primary, ROOT)];
        let pvd = self.descriptor(1, primary_root, total, tables[&Which::Primary]);
        img[at(pvd_lba)..at(pvd_lba + 1)].copy_from_slice(&pvd);
        if let Some(svd) = svd_lba {
            let root = layout.dirs[&(Which::Joliet, ROOT)];
            let d = self.descriptor(2, root, total, tables[&Which::Joliet]);
            img[at(svd)..at(svd + 1)].copy_from_slice(&d);
        }
        for (which, dirs) in [
            (Which::Primary, &primary_dirs),
            (Which::Joliet, &joliet_dirs),
        ] {
            if let Some(&(size, l, m)) = tables.get(&which) {
                for (start, big) in [(l, false), (m, true)] {
                    let t = self.path_table(which, dirs, &layout, big);
                    img[at(start)..at(start) + size as usize].copy_from_slice(&t);
                }
            }
        }
        let t = at(term_lba);
        img[t] = 255;
        img[t + 1..t + 6].copy_from_slice(b"CD001");
        img[t + 6] = 1;
        if let (Some(b), Some((cat, image))) = (boot_lba, catalog) {
            let o = at(b);
            img[o + 1..o + 6].copy_from_slice(b"CD001");
            img[o + 6] = 1;
            img[o + 7..o + 30].copy_from_slice(b"EL TORITO SPECIFICATION");
            img[o + 71..o + 75].copy_from_slice(&cat.to_le_bytes());
            let c = at(cat);
            img[c] = 1;
            img[c + 4..c + 9].copy_from_slice(b"PYXIS");
            img[c + 30] = 0x55;
            img[c + 31] = 0xAA;
            let sum = img[c..c + 32]
                .as_chunks::<2>()
                .0
                .iter()
                .fold(0u16, |a, w| a.wrapping_add(u16::from_le_bytes(*w)));
            img[c + 28..c + 30].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
            for (slot, platform) in [(32usize, None), (96, Some(0xEFu8))] {
                let s = c + slot;
                img[s] = 0x88;
                img[s + 6..s + 8].copy_from_slice(&4u16.to_le_bytes());
                img[s + 8..s + 12].copy_from_slice(&image.to_le_bytes());
                if let Some(p) = platform {
                    img[s - 32] = 0x91;
                    img[s - 31] = p;
                    img[s - 30..s - 28].copy_from_slice(&1u16.to_le_bytes());
                }
            }
            img[at(image)..at(image) + 10].copy_from_slice(b"PYXISBOOT!");
        }

        let mut records = Vec::new();
        let mut dir_lbas = Vec::new();
        let mut ce_next = 0u32;
        for (which, dirs) in [
            (Which::Primary, &primary_dirs),
            (Which::Joliet, &joliet_dirs),
        ] {
            for &d in dirs {
                let (start, _) = layout.dirs[&(which, d)];
                dir_lbas.push(start);
                let mut sector = start;
                let mut off = 0usize;
                for (r, payload) in self.render_dir(which, d, &layout, &mut ce_next) {
                    if off + r.len() > SECTOR_SIZE {
                        sector += 1;
                        off = 0;
                    }
                    let pos = at(sector) + off;
                    img[pos..pos + r.len()].copy_from_slice(&r);
                    records.push(pos);
                    off += r.len();
                    if let Some((ce_lba, p)) = payload {
                        let n = p.len().min(SECTOR_SIZE);
                        img[at(ce_lba)..at(ce_lba) + n].copy_from_slice(&p[..n]);
                    }
                }
            }
        }
        for (id, node) in self.nodes.iter().enumerate() {
            if let Kind::File(data) = &node.kind {
                let chunk = self.extent_chunk.unwrap_or(usize::MAX).max(1);
                for (part, &(l, _)) in data.chunks(chunk).zip(&layout.files[&id]) {
                    img[at(l)..at(l) + part.len()].copy_from_slice(part);
                }
            }
        }
        BuiltIso {
            bytes: img,
            records,
            dir_lbas,
        }
    }
}

/// Sectors in one synthetic DVD video unit: navigation, video, audio.
pub const DVD_UNIT_SECTORS: u32 = 3;
/// Clock ticks one synthetic DVD video unit lasts (half a second).
pub const DVD_UNIT_TICKS: u32 = 45_000;

/// One cell of a synthetic DVD title.
#[derive(Debug, Clone, Copy)]
pub struct DvdCell {
    /// Clock at the start of the cell, in 90 kHz ticks.
    pub start: u32,
    pub units: u32,
    /// 1, or how many camera angles are interleaved in it.
    pub angles: u32,
}

/// A synthetic `VTS_nn_0.IFO` and the joined data of its VOB files, one
/// chapter per cell. The video packet of each unit carries, right after its
/// header, the cell (counted over all titles), the angle and the unit.
pub fn dvd_title_set(titles: &[Vec<DvdCell>], scrambled: bool) -> (Vec<u8>, Vec<u8>) {
    let mut vob = Vec::new();
    let mut title_table = vec![0u8; 8 + 4 * titles.len()];
    title_table[..2].copy_from_slice(&(titles.len() as u16).to_be_bytes());
    let mut chains = vec![0u8; 8 + 8 * titles.len()];
    chains[..2].copy_from_slice(&(titles.len() as u16).to_be_bytes());

    let mut cell_no = 0u8;
    for (t, cells) in titles.iter().enumerate() {
        let at = title_table.len() as u32;
        title_table[8 + 4 * t..12 + 4 * t].copy_from_slice(&at.to_be_bytes());
        let mut rows = Vec::new();
        for (c, cell) in cells.iter().enumerate() {
            title_table.extend_from_slice(&(t as u16 + 1).to_be_bytes());
            title_table.extend_from_slice(&(c as u16 + 1).to_be_bytes());
            let first = (vob.len() / SECTOR_SIZE) as u32;
            dvd_cell(&mut vob, *cell, cell_no, scrambled);
            for angle in 0..cell.angles {
                let start = first + angle * DVD_UNIT_SECTORS;
                let last_unit = start + (cell.units - 1) * cell.angles * DVD_UNIT_SECTORS;
                let mut row = [0u8; 24];
                if cell.angles > 1 {
                    let position = match angle {
                        0 => 1,
                        a if a + 1 == cell.angles => 3,
                        _ => 2,
                    };
                    row[0] = position << 6 | 1 << 4 | 4;
                }
                row[4..8].copy_from_slice(&dvd_time(cell.units));
                row[8..12].copy_from_slice(&start.to_be_bytes());
                row[16..20].copy_from_slice(&last_unit.to_be_bytes());
                row[20..24].copy_from_slice(&(last_unit + DVD_UNIT_SECTORS - 1).to_be_bytes());
                rows.push(row);
            }
            cell_no += 1;
        }
        let at = chains.len() as u32;
        chains[12 + 8 * t..16 + 8 * t].copy_from_slice(&at.to_be_bytes());
        let mut chain = [0u8; 236];
        chain[2] = cells.len() as u8;
        chain[3] = rows.len() as u8;
        chain[4..8].copy_from_slice(&dvd_time(cells.iter().map(|c| c.units).sum()));
        chain[0xE8..0xEA].copy_from_slice(&236u16.to_be_bytes());
        chains.extend_from_slice(&chain);
        chains.extend(rows.into_iter().flatten());
    }

    let mut ifo = vec![0u8; SECTOR_SIZE];
    ifo[..12].copy_from_slice(b"DVDVIDEO-VTS");
    for (field, mut table) in [(0xC8, title_table), (0xCC, chains)] {
        let sector = (ifo.len() / SECTOR_SIZE) as u32;
        ifo[field..field + 4].copy_from_slice(&sector.to_be_bytes());
        let last = table.len() as u32 - 1;
        table[4..8].copy_from_slice(&last.to_be_bytes());
        table.resize(table.len().next_multiple_of(SECTOR_SIZE), 0);
        ifo.extend(table);
    }
    (ifo, vob)
}

fn dvd_time(units: u32) -> [u8; 4] {
    let decimal = |v: u32| (v / 10 * 16 + v % 10) as u8;
    let s = units / 2;
    let frames = if units % 2 == 1 { 0x12 } else { 0 };
    [
        decimal(s / 3600),
        decimal(s / 60 % 60),
        decimal(s % 60),
        0x40 | frames,
    ]
}

fn dvd_cell(vob: &mut Vec<u8>, cell: DvdCell, cell_no: u8, scrambled: bool) {
    let pack = || {
        let mut s = vec![0u8; SECTOR_SIZE];
        s[..5].copy_from_slice(&[0, 0, 1, 0xBA, 0x44]);
        s[13] = 0xF8;
        s
    };
    for unit in 0..cell.units {
        let start = cell.start + unit * DVD_UNIT_TICKS;
        for angle in 0..cell.angles {
            let mut nav = pack();
            nav[14..18].copy_from_slice(&[0, 0, 1, 0xBB]);
            nav[19] = 18;
            nav[0x26..0x2D].copy_from_slice(&[0, 0, 1, 0xBF, 0x03, 0xD4, 0]);
            nav[0x39..0x3D].copy_from_slice(&start.to_be_bytes());
            nav[0x3D..0x41].copy_from_slice(&(start + DVD_UNIT_TICKS).to_be_bytes());
            nav[0x400..0x407].copy_from_slice(&[0, 0, 1, 0xBF, 0x03, 0xFA, 1]);
            nav[0x40F..0x413].copy_from_slice(&(DVD_UNIT_SECTORS - 1).to_be_bytes());
            let next = if unit + 1 == cell.units {
                0x3FFF_FFFF
            } else {
                0x8000_0000 | (cell.angles * DVD_UNIT_SECTORS)
            };
            nav[0x541..0x545].copy_from_slice(&next.to_be_bytes());
            vob.extend(nav);

            for id in [0xE0, 0xBD] {
                let mut s = pack();
                s[14..18].copy_from_slice(&[0, 0, 1, id]);
                s[18..20].copy_from_slice(&((SECTOR_SIZE - 20) as u16).to_be_bytes());
                s[20] = if scrambled { 0x90 } else { 0x80 };
                s[21] = 0xC0;
                s[22] = 10;
                s[23..28].copy_from_slice(&mpeg_stamp(3, start + 3600));
                s[28..33].copy_from_slice(&mpeg_stamp(1, start));
                s[33..36].copy_from_slice(&[cell_no, angle as u8, unit as u8]);
                vob.extend(s);
            }
        }
    }
}

fn mpeg_stamp(prefix: u8, v: u32) -> [u8; 5] {
    [
        prefix << 4 | ((v >> 30) as u8) << 1 | 1,
        (v >> 22) as u8,
        (v >> 14) as u8 | 1,
        (v >> 7) as u8,
        (v << 1) as u8 | 1,
    ]
}
