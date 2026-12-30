//! HEIC, the photos of iPhones: an MP4-like file with one or more HEVC pictures.
//!
//! A large photo is cut into tiles, which are joined after decoding. FFmpeg can
//! do all of that only since version 8, and only with a file that it can jump
//! in. So the file is read here, in pure Rust without `unsafe`, and `ffmpeg`
//! gets what every version of it knows: plain HEVC pictures, one after the other
//! through a pipe. It may open pipes only (`-protocol_whitelist pipe`), and
//! never sees the file's EXIF metadata.
//!
//! The file may come from anywhere (Vault Law 14).

mod color;

use crate::vidthumb;
use crate::vidthumb::feed::box_in;
use color::ToSrgb;
use image::{DynamicImage, GenericImage, ImageFormat, RgbImage};
use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DIMENSION: u32 = 20_000;
/// Longest side returned for full-screen viewing (matches 4K displays while
/// bounding uncompressed BMP size in the viewer cache).
pub const MAX_VIEWER_SIDE: u32 = 4096;
/// The photos of current phones have up to 50 million, or 200 million in a
/// special mode.
const MAX_PIXELS: u64 = 256 * 1024 * 1024;
const MAX_TILES: usize = 4096;
/// A small file can name the same bytes again and again.
const MAX_STREAM: usize = 128 * 1024 * 1024;
const MAX_BOXES: usize = 65_536;
/// What the file says about its pictures. For a photo it is some kilobytes.
const MAX_META: usize = 4 * 1024 * 1024;

/// Whether this is a HEIC file, by its first bytes.
pub fn is_heic(data: &[u8]) -> bool {
    let Some((b"ftyp", inner)) = Boxes::new(data).next() else {
        return false;
    };
    // The brand, a version, and the other brands. AVIF has `mif1` too.
    let brands = || inner.as_chunks::<4>().0.iter();
    brands().any(|brand| matches!(brand, b"heic" | b"heix" | b"heim" | b"heis" | b"mif1"))
        && !brands().any(|brand| matches!(brand, b"avif" | b"avis"))
}

/// Decodes a HEIC photo on a computer using `ffmpeg`, and encodes the resulting
/// upright sRGB image as a lossless BMP so Flutter's viewer can display it
/// directly without re-compression or extra FFI types.
pub fn decode_for_viewer(
    data: &[u8],
    stop: &dyn Fn() -> bool,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if crate::platform::detect_pyxis_os() {
        return Err("not on pyxisOS".into());
    }
    let ffmpeg = vidthumb::find_ffmpeg().ok_or("there is no ffmpeg")?;
    let rgb = decode(&ffmpeg, data, MAX_VIEWER_SIDE, stop)?;
    let mut out = Zeroizing::new(Vec::new());
    DynamicImage::ImageRgb8(rgb)
        .write_to(&mut Cursor::new(&mut *out), ImageFormat::Bmp)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// Decodes a HEIC picture with `ffmpeg` to an upright sRGB [`RgbImage`],
/// downscaled so its longest side is at most `max_side`.
pub fn decode(
    ffmpeg: &Path,
    data: &[u8],
    max_side: u32,
    stop: &dyn Fn() -> bool,
) -> Result<RgbImage, String> {
    let photo = Photo::read(data).ok_or("not a HEIC picture that Pyxis understands")?;
    let mut joined = RgbImage::new(photo.width, photo.height);
    let (tile_width, tile_height) = photo.tile;
    let mut found = 0;
    let deadline = Instant::now() + TIMEOUT;
    let mut command = Command::new(ffmpeg);
    command.args(tiles_args(photo.yuv));
    let expected_tile = photo.tile;
    vidthumb::pipe_pictures(
        command,
        Cursor::new(&*photo.stream),
        deadline,
        move |width, height| (width, height) == expected_tile,
        |tile| {
            if let Some(tile) = tile {
                let x = found % photo.columns * tile_width;
                let y = found / photo.columns * tile_height;
                // The last ones stick out.
                if x < photo.width && y < photo.height {
                    let width = tile_width.min(photo.width - x);
                    let height = tile_height.min(photo.height - y);
                    let part = image::imageops::crop_imm(&tile, 0, 0, width, height);
                    // It fits, as was just worked out.
                    drop(joined.copy_from(&*part, x, y));
                }
                found += 1;
            }
            found < photo.columns * photo.rows && !stop() && Instant::now() < deadline
        },
    )
    .map_err(|e| e.to_string())?;
    if found < photo.columns * photo.rows {
        return Err("ffmpeg can't decode this HEIC picture".into());
    }

    let max_side = max_side.clamp(1, MAX_VIEWER_SIDE);
    let mut picture = DynamicImage::from(joined);
    if photo.width.max(photo.height) > max_side {
        picture = picture.thumbnail(max_side, max_side);
    }
    for change in &photo.changes {
        picture = match change {
            Change::TurnLeft(1) => picture.rotate270(),
            Change::TurnLeft(2) => picture.rotate180(),
            Change::TurnLeft(3) => picture.rotate90(),
            Change::TurnLeft(_) => picture,
            Change::UpsideDown => picture.flipv(),
            Change::Mirror => picture.fliph(),
        };
    }
    let mut picture = picture.into_rgb8();
    if let Some(colors) = photo.colors {
        colors.convert(&mut picture);
    }
    Ok(picture)
}

/// The arguments of `ffmpeg` for decoding HEVC tiles from stdin to PPM on stdout.
fn tiles_args(yuv: Yuv) -> Vec<String> {
    let [matrix, range] = yuv.names();
    let filter = format!(
        "scale=in_color_matrix={matrix}:in_range={range}:flags=accurate_rnd+full_chroma_int+bicubic,\
         setpts=N/25/TB"
    );
    [
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostdin",
        "-protocol_whitelist",
        "pipe",
        "-threads",
        "4",
        "-f",
        "hevc",
        "-i",
        "pipe:0",
        "-an",
        "-sn",
        "-dn",
        "-vf",
        &filter,
        "-r",
        "25",
        "-pix_fmt",
        "rgb24",
        "-c:v",
        "ppm",
        "-f",
        "image2pipe",
        "pipe:1",
    ]
    .map(String::from)
    .into()
}

/// How the colors of a picture are encoded, if the file says so. If not, the
/// HEVC data does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Yuv {
    matrix: Option<&'static str>,
    is_full_range: Option<bool>,
}

impl Yuv {
    fn from_file(matrix: u16, is_full_range: bool) -> Self {
        let matrix = match matrix {
            1 => Some("bt709"),
            5 | 6 => Some("bt601"),
            9 => Some("bt2020"),
            _ => None,
        };
        Self {
            matrix,
            is_full_range: Some(is_full_range),
        }
    }

    fn names(self) -> [&'static str; 2] {
        let range = match self.is_full_range {
            Some(true) => "full",
            Some(false) => "limited",
            None => "auto",
        };
        [self.matrix.unwrap_or("auto"), range]
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    /// By so many quarters.
    TurnLeft(u8),
    UpsideDown,
    Mirror,
}

/// The main picture of a file.
struct Photo {
    width: u32,
    height: u32,
    columns: u32,
    rows: u32,
    tile: (u32, u32),
    /// The tiles, row by row, each with all that is needed to decode it.
    stream: Zeroizing<Vec<u8>>,
    /// In this order.
    changes: Vec<Change>,
    colors: Option<ToSrgb>,
    yuv: Yuv,
}

impl Photo {
    fn read(data: &[u8]) -> Option<Self> {
        let file = File::read(data)?;
        let main = file.main;
        let (columns, rows, width, height, tiles) = match file.kind(main)? {
            b"hvc1" | b"hev1" => {
                let (width, height) = file.size(main)?;
                (1, 1, width, height, vec![main])
            }
            b"grid" => {
                let grid = file.content(main)?;
                let mut grid = Fields(&grid);
                // The version, and whether the sizes have 4 bytes.
                let large = grid.number(2)? & 1 == 1;
                let (rows, columns) = (grid.number(1)? + 1, grid.number(1)? + 1);
                let len = if large { 4 } else { 2 };
                let (width, height) = (grid.number(len)?, grid.number(len)?);
                (columns, rows, width, height, file.tiles_of(main)?)
            }
            _ => return None,
        };
        let tile = file.size(*tiles.first()?)?;
        let sizes = 1..=MAX_DIMENSION;
        let pixels = u64::from(tile.0) * u64::from(tile.1) * tiles.len() as u64;
        let is_sane = tiles.len() == (columns * rows) as usize
            && tiles.len() <= MAX_TILES
            && pixels <= MAX_PIXELS
            && [width, height, tile.0, tile.1].iter().all(|n| sizes.contains(n))
            // They cover all of it.
            && u64::from(tile.0) * u64::from(columns) >= width.into()
            && u64::from(tile.1) * u64::from(rows) >= height.into();
        if !is_sane {
            return None;
        }

        let mut stream = Zeroizing::new(Vec::new());
        for id in &tiles {
            if file.size(*id)? != tile {
                return None;
            }
            file.add_tile(*id, &mut stream)?;
        }

        let mut changes = Vec::new();
        for (kind, property) in file.properties(main) {
            let value = property.first().copied();
            match kind {
                b"irot" => changes.push(Change::TurnLeft(value? & 3)),
                b"imir" if value? & 1 == 0 => changes.push(Change::UpsideDown),
                b"imir" => changes.push(Change::Mirror),
                _ => {}
            }
        }
        let mut colors = None;
        let mut yuv = Yuv::default();
        // Those of the whole picture count more than those of a tile.
        for (kind, property) in [tiles[0], main]
            .into_iter()
            .flat_map(|id| file.properties(id))
        {
            let mut fields = Fields(property);
            match (kind, fields.take(4)) {
                (b"colr", Some(b"prof" | b"rICC")) => colors = ToSrgb::from_icc(fields.0),
                (b"colr", Some(b"nclx")) => {
                    let (primaries, _curve) = (fields.number(2)?, fields.number(2)?);
                    let matrix = u16::try_from(fields.number(2)?).ok()?;
                    yuv = Yuv::from_file(matrix, fields.number(1)? >> 7 == 1);
                    if primaries == 12 {
                        colors = colors.or_else(ToSrgb::from_display_p3);
                    }
                }
                _ => {}
            }
        }
        Some(Self {
            width,
            height,
            columns,
            rows,
            tile,
            stream,
            changes,
            colors,
            yuv,
        })
    }
}

type Kind = [u8; 4];

/// What the `meta` box says about the things in the file.
struct File<'a> {
    data: &'a [u8],
    /// Small things can be in the `meta` box itself.
    idat: &'a [u8],
    main: u32,
    kinds: HashMap<u32, &'a Kind>,
    places: HashMap<u32, Place>,
    iref: &'a [u8],
    properties: Vec<(&'a Kind, &'a [u8])>,
    /// Which of them an item has, in the order in which they count.
    properties_of: HashMap<u32, Vec<usize>>,
}

/// Where the content of an item is.
struct Place {
    /// In the `meta` box, and not at a place in the file.
    is_in_meta: bool,
    /// Pyxis can't read it from there.
    is_elsewhere: bool,
    /// Start and length. A length of 0 is up to the end.
    pieces: Vec<(u64, u64)>,
}

impl<'a> File<'a> {
    fn read(data: &'a [u8]) -> Option<Self> {
        let find = |boxes: &'a [u8], name: &Kind| {
            Boxes::new(boxes)
                .find(|(kind, _)| *kind == name)
                .map(|(_, inner)| inner)
        };
        // Version and flags stand before the boxes in it.
        let meta = find(data, b"meta")?.get(4..)?;
        if meta.len() > MAX_META {
            return None;
        }
        let mut pitm = Fields(find(meta, b"pitm")?);
        let main = match pitm.version()? {
            0 => pitm.number(2)?,
            _ => pitm.number(4)?,
        };
        let mut iinf = Fields(find(meta, b"iinf")?);
        let count_len = if iinf.version()? == 0 { 2 } else { 4 };
        iinf.take(count_len)?;
        let kinds = Boxes::new(iinf.0)
            .filter_map(|(_, infe)| {
                let mut infe = Fields(infe);
                let id_len = match infe.version()? {
                    2 => 2,
                    3 => 4,
                    // Older ones do not say what it is.
                    _ => return None,
                };
                let id = infe.number(id_len)?;
                infe.take(2)?;
                Some((id, infe.take(4)?.try_into().ok()?))
            })
            .collect();
        let iprp = find(meta, b"iprp")?;
        let mut properties_of = HashMap::new();
        for (_, ipma) in Boxes::new(iprp).filter(|(kind, _)| *kind == b"ipma") {
            add_properties(ipma, &mut properties_of)?;
        }
        Some(Self {
            data,
            idat: find(meta, b"idat").unwrap_or_default(),
            main,
            kinds,
            places: places(find(meta, b"iloc")?)?,
            iref: find(meta, b"iref").unwrap_or_default(),
            properties: Boxes::new(find(iprp, b"ipco")?).collect(),
            properties_of,
        })
    }

    fn kind(&self, id: u32) -> Option<&'a Kind> {
        self.kinds.get(&id).copied()
    }

    /// The properties of `id`, in the order in which they count.
    fn properties(&self, id: u32) -> impl Iterator<Item = (&'a Kind, &'a [u8])> {
        let places = self.properties_of.get(&id).into_iter().flatten();
        // They are counted from 1, and 0 is none.
        places.filter_map(|place| self.properties.get(place.checked_sub(1)?).copied())
    }

    fn property(&self, id: u32, name: &Kind) -> Option<&'a [u8]> {
        self.properties(id)
            .find(|(kind, _)| *kind == name)
            .map(|found| found.1)
    }

    fn size(&self, id: u32) -> Option<(u32, u32)> {
        let mut size = Fields(self.property(id, b"ispe")?);
        size.take(4)?;
        Some((size.number(4)?, size.number(4)?))
    }

    /// What the grid `id` is made of.
    fn tiles_of(&self, id: u32) -> Option<Vec<u32>> {
        let mut iref = Fields(self.iref);
        let id_len = if iref.version()? == 0 { 2 } else { 4 };
        Boxes::new(iref.0)
            .filter(|(kind, _)| *kind == b"dimg")
            .find_map(|(_, inner)| {
                let mut inner = Fields(inner);
                if inner.number(id_len)? != id {
                    return None;
                }
                let count = inner.number(2)?;
                (0..count).map(|_| inner.number(id_len)).collect()
            })
    }

    /// The bytes of `id`, which can be in several pieces.
    fn content(&self, id: u32) -> Option<Zeroizing<Vec<u8>>> {
        let place = self.places.get(&id).filter(|place| !place.is_elsewhere)?;
        let from = if place.is_in_meta {
            self.idat
        } else {
            self.data
        };
        let mut content = Zeroizing::new(Vec::new());
        for (start, length) in &place.pieces {
            let rest = from.get(usize::try_from(*start).ok()?..)?;
            let length = match usize::try_from(*length).ok()? {
                0 => rest.len(),
                length => length,
            };
            add(&mut content, rest.get(..length)?)?;
        }
        Some(content)
    }

    /// Adds the HEVC picture `id` to `stream`: its settings and its content, with
    /// a mark before each part instead of its length.
    fn add_tile(&self, id: u32, stream: &mut Vec<u8>) -> Option<()> {
        const MARK: &[u8] = &[0, 0, 0, 1];
        if !matches!(self.kind(id)?, b"hvc1" | b"hev1") {
            return None;
        }
        let mut settings = Fields(self.property(id, b"hvcC")?);
        // The last two bits of the 22nd byte: how long a length is, minus 1.
        let length_len = (*settings.take(22)?.last()? & 3) as usize + 1;
        for _ in 0..settings.number(1)? {
            settings.take(1)?;
            for _ in 0..settings.number(2)? {
                let len = settings.number(2)? as usize;
                add(stream, MARK)?;
                add(stream, settings.take(len)?)?;
            }
        }
        let content = self.content(id)?;
        let mut content = Fields(&content);
        while !content.0.is_empty() {
            // Nothing is empty in a real one.
            let len = content.number(length_len).filter(|len| *len > 0)? as usize;
            add(stream, MARK)?;
            add(stream, content.take(len)?)?;
        }
        Some(())
    }
}

fn add(to: &mut Vec<u8>, bytes: &[u8]) -> Option<()> {
    let is_ok = to.len().checked_add(bytes.len())? <= MAX_STREAM;
    is_ok.then(|| to.extend_from_slice(bytes))
}

/// What an `iloc` box says.
fn places(iloc: &[u8]) -> Option<HashMap<u32, Place>> {
    let mut iloc = Fields(iloc);
    let version = iloc.version()?;
    let sizes = iloc.number(2)?;
    let size = |shift: u32| (sizes >> shift & 0xF) as usize;
    let (offset_len, length_len, base_len) = (size(12), size(8), size(4));
    let index_len = if version == 0 { 0 } else { size(0) };
    let id_len = if version < 2 { 2 } else { 4 };
    let mut places = HashMap::new();
    for _ in 0..iloc.number(id_len)? {
        let id = iloc.number(id_len)?;
        let method = if version == 0 {
            0
        } else {
            iloc.number(2)? & 0xF
        };
        // Which other file it is in, and 0 for this one.
        let file = iloc.number(2)?;
        let base = iloc.long(base_len)?;
        let mut place = Place {
            is_in_meta: method == 1,
            is_elsewhere: method > 1 || (method == 0 && file != 0),
            pieces: Vec::new(),
        };
        for _ in 0..iloc.number(2)? {
            // Without it, a tiny box could ask for endless empty pieces.
            if offset_len + length_len == 0 {
                return None;
            }
            iloc.take(index_len)?;
            let start = base.checked_add(iloc.long(offset_len)?)?;
            place.pieces.push((start, iloc.long(length_len)?));
        }
        places.entry(id).or_insert(place);
    }
    Some(places)
}

/// Adds what an `ipma` box says.
fn add_properties(ipma: &[u8], to: &mut HashMap<u32, Vec<usize>>) -> Option<()> {
    let mut ipma = Fields(ipma);
    let head = ipma.number(4)?;
    let (id_len, is_long) = (if head >> 24 == 0 { 2 } else { 4 }, head & 1 == 1);
    for _ in 0..ipma.number(4)? {
        let id = ipma.number(id_len)?;
        // The first bit says whether one has to understand it.
        let places: Option<_> = (0..ipma.number(1)?)
            .map(|_| match is_long {
                true => Some(ipma.number(2)? as usize & 0x7FFF),
                false => Some(ipma.number(1)? as usize & 0x7F),
            })
            .collect();
        to.entry(id).or_insert(places?);
    }
    Some(())
}

/// The boxes in a row, up to one that makes no sense.
struct Boxes<'a> {
    rest: &'a [u8],
    left: usize,
}

impl<'a> Boxes<'a> {
    fn new(rest: &'a [u8]) -> Self {
        Self {
            rest,
            left: MAX_BOXES,
        }
    }
}

impl<'a> Iterator for Boxes<'a> {
    type Item = (&'a Kind, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        let (_, start, size) = box_in(self.rest, self.rest.len() as u64)?;
        let (this, rest) = self.rest.split_at_checked(usize::try_from(size).ok()?)?;
        self.rest = rest;
        Some((this.get(4..8)?.try_into().ok()?, this.get(start..)?))
    }
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (this, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(this)
    }

    /// A number of up to 8 bytes, and 0 if it has none.
    fn long(&mut self, len: usize) -> Option<u64> {
        let bytes = self.take(len).filter(|_| len <= 8)?;
        Some(bytes.iter().fold(0, |n, byte| n << 8 | u64::from(*byte)))
    }

    fn number(&mut self, len: usize) -> Option<u32> {
        u32::try_from(self.long(len)?).ok()
    }

    /// The version of a box, and skips its flags.
    fn version(&mut self) -> Option<u32> {
        Some(self.number(4)? >> 24)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub(crate) const SAMPLE_IPHONE: &[u8] = include_bytes!("heic/iphone.heic");

    fn a_box(kind: &Kind, inner: &[&[u8]]) -> Vec<u8> {
        let inner = inner.concat();
        let mut out = (inner.len() as u32 + 8).to_be_bytes().to_vec();
        out.extend(kind);
        out.extend(inner);
        out
    }

    const HEVC: &[u8] = b"\0\0\0\x02AB\0\0\0\x01C";

    /// A photo of 3 x 2 pixels in tiles of 2 x 2, turned, with version 0 of every
    /// box. `count` is how many tiles it says it has.
    fn photo(count: u8) -> Vec<u8> {
        let infe = |id: u8, kind: &Kind| a_box(b"infe", &[&[2, 0, 0, 0, 0, id, 0, 0], kind, b"\0"]);
        let mut config = vec![0; 22];
        config[21] = 0xFF;
        // One kind of setting, one of it, 3 bytes.
        config.extend([1, 0x20, 0, 1, 0, 3, 7, 8, 9]);
        let ispe = |w: u8, h: u8| a_box(b"ispe", &[&[0, 0, 0, 0, 0, 0, 0, w, 0, 0, 0, h]]);
        let ipco = a_box(
            b"ipco",
            &[
                &a_box(b"hvcC", &[&config]),
                &ispe(2, 2),
                &ispe(3, 2),
                &a_box(b"irot", &[&[1]]),
                &a_box(b"colr", &[b"nclx", &[0, 12, 0, 13, 0, 6, 0x80]]),
            ],
        );
        let ipma = [
            0, 0, 0, 0, 0, 0, 0, 3, 0, 1, 3, 3, 0x84, 5, 0, 2, 2, 0x81, 2, 0, 3, 2, 0x81, 2,
        ];
        // The grid is in the `meta` box, the tiles at the start of `free`.
        let iloc = |at: u8| {
            let len = HEVC.len() as u8;
            let mut iloc = vec![1, 0, 0, 0, 0x44, 0, 0, 3];
            iloc.extend([0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 8]);
            for id in [2, 3] {
                iloc.extend([0, id, 0, 0, 0, 0, 0, 1, 0, 0, 0, at, 0, 0, 0, len]);
            }
            iloc
        };
        let ftyp = a_box(b"ftyp", &[b"heic\0\0\0\0mif1heic"]);
        let free = a_box(b"free", &[HEVC]);
        let iinf = [infe(1, b"grid"), infe(2, b"hvc1"), infe(3, b"hvc1")].concat();
        let meta = a_box(
            b"meta",
            &[
                &[0; 4],
                &a_box(b"pitm", &[&[0, 0, 0, 0, 0, 1]]),
                &a_box(b"iinf", &[&[0, 0, 0, 0, 0, 3], &iinf]),
                &a_box(b"iloc", &[&iloc(ftyp.len() as u8 + 8)]),
                &a_box(
                    b"iref",
                    &[&[0; 4], &a_box(b"dimg", &[&[0, 1, 0, count, 0, 2, 0, 3]])],
                ),
                &a_box(b"iprp", &[&ipco, &a_box(b"ipma", &[&ipma])]),
                &a_box(b"idat", &[&[0, 0, 0, 1, 0, 3, 0, 2]]),
            ],
        );
        [ftyp, free, meta].concat()
    }

    #[test]
    fn a_photo_is_taken_apart() {
        let file = photo(2);
        assert!(is_heic(&file));
        let photo = Photo::read(&file).unwrap();
        assert_eq!((photo.width, photo.height), (3, 2));
        assert_eq!((photo.columns, photo.rows, photo.tile), (2, 1, (2, 2)));
        assert_eq!(photo.changes, [Change::TurnLeft(1)]);
        assert_eq!(photo.yuv.names(), ["bt601", "full"]);
        assert!(photo.colors.is_some());
        let tile = b"\0\0\0\x01\x07\x08\x09\0\0\0\x01AB\0\0\0\x01C";
        assert_eq!(*photo.stream, [&tile[..], tile].concat());
    }

    #[test]
    fn other_files_and_wrong_ones_are_refused() {
        assert!(!is_heic(b""));
        assert!(!is_heic(b"\xFF\xD8\xFF\xE0 a JPEG and no boxes"));
        assert!(!is_heic(&a_box(b"ftyp", &[b"avif\0\0\0\0mif1avif"])));
        assert!(!is_heic(&a_box(b"ftyp", &[b"isom\0\0\0\0mp42"])));
        // One tile is missing.
        assert!(Photo::read(&photo(1)).is_none());
        assert!(Photo::read(&photo(3)).is_none());
    }

    #[test]
    fn the_tiles_of_a_photo_come_from_a_pipe_too() {
        let args = tiles_args(Yuv::default()).join(" ");
        assert!(args.contains("-protocol_whitelist pipe -threads 4 -f hevc -i pipe:0 "));
        assert!(args.ends_with(" pipe:1") && args.contains("-nostdin"));
    }

    #[test]
    fn a_photo_in_tiles_is_joined() {
        let Some(ffmpeg) = vidthumb::find_ffmpeg() else {
            assert!(
                std::env::var_os("PYXIS_NEEDS_FFMPEG").is_none(),
                "no ffmpeg"
            );
            return;
        };
        assert!(is_heic(SAMPLE_IPHONE));
        let picture = decode(&ffmpeg, SAMPLE_IPHONE, MAX_VIEWER_SIDE, &|| false).unwrap();
        assert_eq!(picture.dimensions(), (1000, 900));
        // The bars of the test picture, in all four tiles.
        let bars = [
            ((60, 400), [255u8, 0, 0]),
            ((250, 800), [0, 255, 0]),
            ((700, 300), [255, 0, 255]),
            ((990, 890), [0, 255, 255]),
        ];
        for ((x, y), bar) in bars {
            let pixel = picture.get_pixel(x, y).0;
            let is_close = pixel.iter().zip(bar).all(|(a, b)| a.abs_diff(b) < 12);
            assert!(is_close, "{pixel:?} at {x}, {y}");
        }
        let small = decode(&ffmpeg, SAMPLE_IPHONE, 100, &|| false).unwrap();
        assert_eq!(small.dimensions(), (100, 90));
    }

    #[test]
    fn a_broken_photo_is_an_error_and_lock_ends_it() {
        let Some(ffmpeg) = vidthumb::find_ffmpeg() else {
            assert!(
                std::env::var_os("PYXIS_NEEDS_FFMPEG").is_none(),
                "no ffmpeg"
            );
            return;
        };
        let fails = |photo: &[u8]| decode(&ffmpeg, photo, 100, &|| false).is_err();
        assert!(fails(&SAMPLE_IPHONE[..SAMPLE_IPHONE.len() - 1]));
        let start = SAMPLE_IPHONE
            .windows(4)
            .position(|name| name == b"mdat")
            .unwrap()
            + 4;
        for wrong in [0, 1, 0xFF] {
            let mut broken = SAMPLE_IPHONE.to_vec();
            broken[start..].fill(wrong);
            assert!(fails(&broken), "{wrong}");
        }
        let started = Instant::now();
        assert!(decode(&ffmpeg, SAMPLE_IPHONE, 100, &|| true).is_err());
        assert!(started.elapsed().as_secs() < 10);
    }

    proptest! {
        #[test]
        fn a_damaged_photo_does_no_harm(
            changes in prop::collection::vec((0usize..600, any::<u8>()), 1..8),
            len in 0usize..600,
        ) {
            let mut damaged = photo(2);
            for (at, value) in changes {
                if let Some(byte) = damaged.get_mut(at) {
                    *byte = value;
                }
            }
            is_heic(&damaged);
            Photo::read(&damaged);
            damaged.truncate(len);
            Photo::read(&damaged);
        }
    }
}
