//! The colors of photos: an iPhone, for example, saves them in Display P3, and
//! shown as sRGB they would look pale.
//!
//! This knows the profiles that cameras and phones use, three primary colors
//! and a curve for each (ICC "matrix/TRC"). A picture with another profile, or
//! with one that makes no sense, is shown as sRGB.

use image::RgbImage;

pub struct ToSrgb {
    /// From an encoded value to a linear one, for each channel.
    curves: [Vec<f32>; 3],
    matrix: [[f32; 3]; 3],
}

/// From XYZ (D50, as in every profile) to linear sRGB.
const FROM_XYZ: [[f32; 3]; 3] = [
    [3.133_856, -1.616_867, -0.490_615],
    [-0.978_768, 1.916_141, 0.033_454],
    [0.071_945, -0.228_991, 1.405_243],
];

/// The primary colors of Display P3 in XYZ (D50).
const DISPLAY_P3: [[f32; 3]; 3] = [
    [0.5151, 0.2412, -0.0011],
    [0.2920, 0.6922, 0.0419],
    [0.1571, 0.0666, 0.7841],
];

impl ToSrgb {
    /// For a picture that only says that it is in Display P3, without a profile.
    /// Its curve is that of sRGB.
    pub fn from_display_p3() -> Option<Self> {
        let curve: Vec<f32> = (0..256).map(|i| linear(i as f32 / 255.0)).collect();
        Self::new(DISPLAY_P3, [curve.clone(), curve.clone(), curve])
    }

    /// `None` if nothing has to be converted, or the profile isn't understood.
    pub fn from_icc(profile: &[u8]) -> Option<Self> {
        if profile.get(16..24)? != b"RGB XYZ " {
            return None;
        }
        let primaries = [b"rXYZ", b"gXYZ", b"bXYZ"].map(|name| xyz(tag(profile, name)?));
        let curves = [b"rTRC", b"gTRC", b"bTRC"].map(|name| curve(tag(profile, name)?));
        let [Some(r), Some(g), Some(b)] = primaries else {
            return None;
        };
        let [Some(cr), Some(cg), Some(cb)] = curves else {
            return None;
        };
        Self::new([r, g, b], [cr, cg, cb])
    }

    fn new(primaries: [[f32; 3]; 3], curves: [Vec<f32>; 3]) -> Option<Self> {
        let matrix = FROM_XYZ.map(|row| {
            primaries.map(|color| row[0] * color[0] + row[1] * color[1] + row[2] * color[2])
        });
        let this = Self { curves, matrix };
        (!this.changes_nothing()).then_some(this)
    }

    /// Most pictures have the profile of sRGB itself.
    fn changes_nothing(&self) -> bool {
        let same = |a: f32, b: f32| (a - b).abs() < 0.01;
        let matrix = (0..9).all(|i| {
            let (row, column) = (i / 3, i % 3);
            same(self.matrix[row][column], f32::from(u8::from(row == column)))
        });
        let curves = self.curves.iter().all(|curve| {
            curve
                .iter()
                .enumerate()
                .all(|(i, value)| same(*value, linear(i as f32 / 255.0)))
        });
        matrix && curves
    }

    pub fn convert(&self, picture: &mut RgbImage) {
        const STEPS: usize = 4095;
        let encoded: Vec<u8> = (0..=STEPS)
            .map(|i| (encode(i as f32 / STEPS as f32) * 255.0 + 0.5) as u8)
            .collect();
        for pixel in picture.pixels_mut() {
            let from: [f32; 3] = std::array::from_fn(|i| self.curves[i][usize::from(pixel.0[i])]);
            for (i, row) in self.matrix.iter().enumerate() {
                let value = row[0] * from[0] + row[1] * from[1] + row[2] * from[2];
                // A float too large, or not a number, ends up in range too.
                let step = (value.clamp(0.0, 1.0) * STEPS as f32 + 0.5) as usize;
                pixel.0[i] = encoded[step.min(STEPS)];
            }
        }
    }
}

/// The curve of sRGB, and its reverse.
fn linear(x: f32) -> f32 {
    match x <= 0.04045 {
        true => x / 12.92,
        false => ((x + 0.055) / 1.055).powf(2.4),
    }
}

fn encode(x: f32) -> f32 {
    match x <= 0.003_130_8 {
        true => x * 12.92,
        false => 1.055 * x.powf(1.0 / 2.4) - 0.055,
    }
}

fn number(data: &[u8], at: usize) -> Option<usize> {
    let bytes = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    usize::try_from(u32::from_be_bytes(bytes)).ok()
}

/// A number with 16 bits after the point.
fn fixed(data: &[u8], at: usize) -> Option<f32> {
    let bytes = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_be_bytes(bytes) as f32 / 65536.0)
}

fn tag<'a>(profile: &'a [u8], name: &[u8; 4]) -> Option<&'a [u8]> {
    let count = number(profile, 128)?.min(200);
    let entry = (0..count)
        .map(|i| 132 + i * 12)
        .find(|&at| profile.get(at..at + 4) == Some(name))?;
    let (at, len) = (number(profile, entry + 4)?, number(profile, entry + 8)?);
    profile.get(at..at.checked_add(len)?)
}

fn xyz(tag: &[u8]) -> Option<[f32; 3]> {
    if tag.get(..4)? != b"XYZ " {
        return None;
    }
    Some([fixed(tag, 8)?, fixed(tag, 12)?, fixed(tag, 16)?])
}

fn curve(tag: &[u8]) -> Option<Vec<f32>> {
    let all = |f: &dyn Fn(f32) -> f32| Some((0..256).map(|i| f(i as f32 / 255.0)).collect());
    match tag.get(..4)? {
        b"curv" => {
            let points = tag.get(12..)?;
            match number(tag, 8)? {
                0 => all(&|x| x),
                1 => {
                    let bytes = points.get(..2)?;
                    let gamma = f32::from(u16::from_be_bytes([bytes[0], bytes[1]])) / 256.0;
                    all(&|x| x.powf(gamma))
                }
                count => {
                    let points = points.get(..count.checked_mul(2)?)?.as_chunks::<2>().0;
                    let point = |i: usize| f32::from(u16::from_be_bytes(points[i])) / 65535.0;
                    all(&|x| {
                        let at = x * (count - 1) as f32;
                        let below = (at as usize).min(count - 2);
                        let part = at - below as f32;
                        point(below) * (1.0 - part) + point(below + 1) * part
                    })
                }
            }
        }
        b"para" => {
            let bytes = tag.get(8..10)?;
            let kind = u16::from_be_bytes([bytes[0], bytes[1]]);
            let p = |i: usize| fixed(tag, 12 + i * 4);
            // y = (a*x + b)^g + e from d on, and c*x + f below.
            let (g, a, b, c, d, e, f) = match kind {
                0 => (p(0)?, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                1 => (p(0)?, p(1)?, p(2)?, 0.0, -p(2)? / p(1)?, 0.0, 0.0),
                2 => (p(0)?, p(1)?, p(2)?, 0.0, -p(2)? / p(1)?, p(3)?, p(3)?),
                3 => (p(0)?, p(1)?, p(2)?, p(3)?, p(4)?, 0.0, 0.0),
                4 => (p(0)?, p(1)?, p(2)?, p(3)?, p(4)?, p(5)?, p(6)?),
                _ => return None,
            };
            all(&|x| match x >= d {
                true => (a * x + b).max(0.0).powf(g) + e,
                false => c * x + f,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgb;
    use proptest::prelude::*;

    /// A profile with these primary colors (as columns of XYZ) and the curve of
    /// sRGB, as phones write it.
    fn profile(primaries: [[f32; 3]; 3]) -> Vec<u8> {
        let fixed = |x: f32| ((x * 65536.0).round() as i32).to_be_bytes();
        let mut data = Vec::new();
        let mut tags = Vec::new();
        let start = 132 + 6 * 12;
        for (name, color) in [b"rXYZ", b"gXYZ", b"bXYZ"].into_iter().zip(primaries) {
            tags.push((name, start + data.len(), 20));
            data.extend(b"XYZ \0\0\0\0");
            data.extend(color.into_iter().flat_map(fixed));
        }
        let at = start + data.len();
        data.extend(b"para\0\0\0\0\0\x03\0\0");
        data.extend(
            [2.4, 1.0 / 1.055, 0.055 / 1.055, 1.0 / 12.92, 0.04045]
                .into_iter()
                .flat_map(fixed),
        );
        for name in [b"rTRC", b"gTRC", b"bTRC"] {
            tags.push((name, at, 32));
        }
        let mut out = vec![0; 128];
        out[16..24].copy_from_slice(b"RGB XYZ ");
        out.extend((tags.len() as u32).to_be_bytes());
        for (name, at, len) in tags {
            out.extend(name);
            out.extend((at as u32).to_be_bytes());
            out.extend((len as u32).to_be_bytes());
        }
        out.extend(data);
        out
    }

    const SRGB: [[f32; 3]; 3] = [
        [0.4361, 0.2225, 0.0139],
        [0.3851, 0.7169, 0.0971],
        [0.1431, 0.0606, 0.7139],
    ];

    fn converted(profile: &[u8], pixel: [u8; 3]) -> Option<[u8; 3]> {
        let mut picture = RgbImage::from_pixel(1, 1, Rgb(pixel));
        ToSrgb::from_icc(profile)?.convert(&mut picture);
        Some(picture.get_pixel(0, 0).0)
    }

    #[test]
    fn the_colors_of_a_phone_get_as_strong_as_they_were() {
        let p3 = profile(DISPLAY_P3);
        // Gray stays gray.
        let gray = converted(&p3, [128, 128, 128]).unwrap();
        assert!(gray.iter().all(|c| c.abs_diff(128) <= 1), "{gray:?}");
        // Worked out from the definitions of both color spaces.
        let skin = converted(&p3, [200, 100, 50]).unwrap();
        for (is, should) in skin.iter().zip([215, 93, 31]) {
            assert!(is.abs_diff(should) <= 2, "{skin:?}");
        }
    }

    #[test]
    fn srgb_is_left_alone() {
        assert!(ToSrgb::from_icc(&profile(SRGB)).is_none());
        assert!(ToSrgb::from_icc(b"").is_none());
    }

    proptest! {
        #[test]
        fn a_damaged_profile_does_no_harm(
            changes in prop::collection::vec((0usize..300, any::<u8>()), 1..12),
            len in 0usize..300,
        ) {
            let mut damaged = profile(DISPLAY_P3);
            for (at, value) in changes {
                if let Some(byte) = damaged.get_mut(at) {
                    *byte = value;
                }
            }
            damaged.truncate(len.max(140));
            converted(&damaged, [1, 2, 3]);
        }
    }
}
