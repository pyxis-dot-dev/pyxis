//! A video as one stream that can be read from its start to its end.
//!
//! A program that gets a video through a pipe can't jump in it. Most formats
//! don't mind, but an MP4 or QuickTime file can have its index (`moov`) after
//! the pictures (`mdat`), as phones write them. Then the index goes first, with
//! every place that it names moved by its own length.
//!
//! The file may come from anywhere (Vault Law 14). One that isn't understood is
//! sent as it is, and `ffmpeg` decides.

use std::collections::VecDeque;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use zeroize::Zeroizing;

/// A longer index is not moved. That of a film of three hours has about 10 MiB.
const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;
/// Boxes looked at in one row.
const MAX_BOXES: usize = 4096;

enum Part {
    File(Range<u64>),
    Index(Zeroizing<Vec<u8>>, usize),
}

pub struct Feed<R> {
    file: R,
    parts: VecDeque<Part>,
}

impl<R: Read + Seek> Feed<R> {
    pub fn new(mut file: R) -> io::Result<Self> {
        let len = file.seek(SeekFrom::End(0))?;
        let parts =
            index_first(&mut file, len)?.unwrap_or_else(|| VecDeque::from([Part::File(0..len)]));
        Ok(Self { file, parts })
    }
}

impl<R: Read + Seek> Read for Feed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while let Some(part) = self.parts.front_mut() {
            let n = match part {
                Part::Index(bytes, at) => {
                    let n = (&bytes[*at..]).read(buf)?;
                    *at += n;
                    n
                }
                Part::File(range) => {
                    let room = usize::try_from(range.end - range.start)
                        .unwrap_or(usize::MAX)
                        .min(buf.len());
                    if room > 0 {
                        self.file.seek(SeekFrom::Start(range.start))?;
                    }
                    let n = self.file.read(&mut buf[..room])?;
                    range.start += n as u64;
                    n
                }
            };
            if n > 0 {
                return Ok(n);
            }
            self.parts.pop_front();
        }
        Ok(0)
    }
}

/// The parts of an MP4 or QuickTime file whose index comes after the pictures,
/// in a better order. `None` for every other file.
fn index_first<R: Read + Seek>(file: &mut R, len: u64) -> io::Result<Option<VecDeque<Part>>> {
    let mut at = 0;
    let mut pictures = None;
    for _ in 0..MAX_BOXES {
        let Some((kind, size)) = box_at(file, at, len)? else {
            return Ok(None);
        };
        match &kind {
            b"mdat" => pictures = pictures.or(Some(at)),
            b"moov" => {
                let Some(pictures) = pictures.filter(|_| size <= MAX_INDEX_BYTES) else {
                    return Ok(None);
                };
                let mut index = Zeroizing::new(vec![0; size as usize]);
                file.seek(SeekFrom::Start(at))?;
                file.read_exact(&mut index)?;
                move_places(&mut index, &(pictures..at), size, 0);
                return Ok(Some(VecDeque::from([
                    Part::File(0..pictures),
                    Part::Index(index, 0),
                    Part::File(pictures..at),
                    Part::File(at + size..len),
                ])));
            }
            b"ftyp" | b"free" | b"skip" | b"wide" | b"uuid" | b"meta" | b"pnot" | b"udta" => {}
            _ => return Ok(None),
        }
        at += size;
    }
    Ok(None)
}

/// The type of the box at `at` and its size, if all of it is in the file.
fn box_at<R: Read + Seek>(file: &mut R, at: u64, len: u64) -> io::Result<Option<([u8; 4], u64)>> {
    let mut head = [0; 16];
    let room = usize::try_from(len.saturating_sub(at))
        .unwrap_or(16)
        .min(16);
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(&mut head[..room])?;
    Ok(box_in(&head[..room], len.saturating_sub(at)).map(|(kind, _, size)| (kind, size)))
}

/// Type, length of the head, and size of the box that `head` starts with, if it
/// has at most `room` bytes.
pub(crate) fn box_in(head: &[u8], room: u64) -> Option<([u8; 4], usize, u64)> {
    let kind = head.get(4..8)?.try_into().ok()?;
    let (start, size) = match u32::from_be_bytes(head.get(..4)?.try_into().ok()?) {
        // Up to the end.
        0 => (8, room),
        1 => (16, u64::from_be_bytes(head.get(8..16)?.try_into().ok()?)),
        size => (8, u64::from(size)),
    };
    (size >= start as u64 && size <= room).then_some((kind, start, size))
}

/// Adds `by` to every place in `moved` that the index in `boxes` names.
fn move_places(mut boxes: &mut [u8], moved: &Range<u64>, by: u64, depth: usize) {
    for _ in 0..MAX_BOXES {
        let Some((kind, start, size)) = box_in(boxes, boxes.len() as u64) else {
            return;
        };
        let (this, rest) = std::mem::take(&mut boxes).split_at_mut(size as usize);
        boxes = rest;
        let inner = &mut this[start..];
        match &kind {
            b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" if depth < 5 => {
                move_places(inner, moved, by, depth + 1);
            }
            // Version and flags, how many there are, and then the places.
            b"stco" => {
                let places = inner.get_mut(8..).unwrap_or_default();
                for place in places.as_chunks_mut::<4>().0 {
                    let old = u64::from(u32::from_be_bytes(*place));
                    if moved.contains(&old) {
                        *place = u32::try_from(old + by).unwrap_or(u32::MAX).to_be_bytes();
                    }
                }
            }
            b"co64" => {
                let places = inner.get_mut(8..).unwrap_or_default();
                for place in places.as_chunks_mut::<8>().0 {
                    let old = u64::from_be_bytes(*place);
                    if moved.contains(&old) {
                        *place = old.saturating_add(by).to_be_bytes();
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    fn a_box(kind: &[u8; 4], inner: &[u8]) -> Vec<u8> {
        let mut out = (inner.len() as u32 + 8).to_be_bytes().to_vec();
        out.extend(kind);
        out.extend(inner);
        out
    }

    fn sent(file: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Feed::new(Cursor::new(file))
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    fn index(places: &[u32], long: &[u64]) -> Vec<u8> {
        let mut stco = vec![0; 8];
        stco.extend(places.iter().flat_map(|p| p.to_be_bytes()));
        let mut co64 = vec![0; 8];
        co64.extend(long.iter().flat_map(|p| p.to_be_bytes()));
        let mut stbl = a_box(b"stsd", &[7; 5]);
        stbl.extend(a_box(b"stco", &stco));
        stbl.extend(a_box(b"co64", &co64));
        let inner = a_box(b"mdia", &a_box(b"minf", &a_box(b"stbl", &stbl)));
        a_box(b"moov", &a_box(b"trak", &inner))
    }

    #[test]
    fn an_index_at_the_end_goes_first_and_still_points_at_the_pictures() {
        let head = a_box(b"ftyp", b"isom");
        let pictures = a_box(b"mdat", b"AAAABBBB");
        let first = (head.len() + 8) as u32;
        let end = (head.len() + pictures.len()) as u32;
        // The last one is after the pictures, where nothing moves.
        let moov = index(&[first, first + 4, 9999], &[u64::from(first) + 4]);
        let tail = a_box(b"free", b"xy");
        let by = moov.len() as u32;

        let file = [&head[..], &pictures, &moov, &tail].concat();
        let moved = index(
            &[first + by, first + 4 + by, 9999],
            &[u64::from(first + 4 + by)],
        );
        let out = sent(&file);
        assert_eq!(out, [&head[..], &moved, &pictures, &tail].concat());
        assert_eq!(&out[(first + 4 + by) as usize..][..4], b"BBBB");
        assert_eq!(out.len() as u32, end + by + tail.len() as u32);
    }

    #[test]
    fn other_files_are_sent_as_they_are() {
        let head = a_box(b"ftyp", b"isom");
        let pictures = a_box(b"mdat", b"AAAABBBB");
        let moov = index(&[24], &[]);
        for file in [
            [&head[..], &moov, &pictures].concat(),
            [&head[..], &pictures].concat(),
            [&head[..], &pictures, &moov[..moov.len() - 1]].concat(),
            b"RIFF\x10\0\0\0AVI LIST".to_vec(),
            Vec::new(),
        ] {
            assert_eq!(sent(&file), file);
        }
    }

    proptest! {
        #[test]
        fn nothing_is_lost_whatever_is_in_the_file(
            kinds in prop::collection::vec((0usize..6, prop::collection::vec(any::<u8>(), 0..40)), 0..6),
            cut in 0usize..200,
        ) {
            let mut file = Vec::new();
            for (kind, inner) in kinds {
                let kind = [b"ftyp", b"mdat", b"moov", b"free", b"stco", b"trak"][kind];
                file.extend(a_box(kind, &inner));
            }
            file.truncate(cut);
            prop_assert_eq!(sent(&file).len(), file.len());
        }
    }
}
