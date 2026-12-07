//! Register one installed CJK family after egui's defaults; never download or bundle a font.
use eframe::egui::{self, FontData, FontDefinitions, FontFamily};
use std::{fs, io::Read, path::PathBuf};

const FONT_LIMIT: u64 = 48 * 1024 * 1024;

fn candidates() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let fonts = std::path::Path::new(r"C:\Windows\Fonts");
        return [
            "msyh.ttc",
            "msyh.ttf",
            "simhei.ttf",
            "msjh.ttc",
            "simsun.ttc",
        ]
        .iter()
        .map(|s| fonts.join(s))
        .collect();
    }
    #[cfg(target_os = "macos")]
    {
        return [
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/STHeiti Medium.ttc",
            "/System/Library/Fonts/Supplemental/Songti.ttc",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        [
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }
}
fn first_readable(paths: &[PathBuf]) -> Option<(String, Vec<u8>)> {
    paths.iter().find_map(|p| {
        let meta = fs::metadata(p).ok()?;
        if !meta.is_file() || meta.len() > FONT_LIMIT {
            return None;
        }
        let mut data = Vec::with_capacity(meta.len() as usize);
        fs::File::open(p)
            .ok()?
            .take(FONT_LIMIT + 1)
            .read_to_end(&mut data)
            .ok()?;
        if data.len() as u64 > FONT_LIMIT || face_zero(&data).is_none() {
            return None;
        }
        Some((p.file_name()?.to_string_lossy().into_owned(), data))
    })
}

fn u16_at(s: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes(s.get(pos..)?.get(..2)?.try_into().ok()?))
}
fn u32_at(s: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_be_bytes(s.get(pos..)?.get(..4)?.try_into().ok()?))
}
fn region(data: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    data.get(offset..)?.get(..size)
}

fn sane_head(table: &[u8]) -> Option<()> {
    let em = i32::from(u16_at(table, 18)?);
    if table.len() < 54
        || u32_at(table, 12)? != 0x5f0f3cf5
        || !(16..=16384).contains(&em)
        || u16_at(table, 50)? > 1
    {
        return None;
    }
    let coord = |pos| u16_at(table, pos).map(|v| i32::from(v as i16));
    // A generous eight-em envelope for installed CJK faces. These are declared
    // design-space bounds, not a proof of every outline's rasterized size at
    // every zoom/DPI or against every GPU's texture atlas.
    for (lo, hi) in [(coord(36)?, coord(40)?), (coord(38)?, coord(42)?)] {
        if lo >= hi || lo.abs() > 8 * em || hi.abs() > 8 * em || hi - lo > 8 * em {
            return None;
        }
    }
    Some(())
}

fn table_checksum(tag: &[u8], table: &[u8]) -> u32 {
    let mut sum = 0u32;
    for (i, word) in table.chunks(4).enumerate() {
        if tag == b"head" && i == 2 {
            continue;
        } // checksumAdjustment is treated as zero
        let mut bytes = [0; 4];
        bytes[..word.len()].copy_from_slice(word);
        sum = sum.wrapping_add(u32::from_be_bytes(bytes));
    }
    sum
}

// Return Some(true) only if a non-.notdef glyph actually maps a Unicode scalar.
// Format 4 has at most 65,536 code points across its disjoint BMP segments.
fn cmap4(s: &[u8], glyphs: u16) -> Option<bool> {
    let twice = usize::from(u16_at(s, 6)?);
    let n = twice / 2;
    if n == 0 || twice % 2 != 0 {
        return None;
    }
    let array = 16 + 8 * n;
    region(s, 0, array)?;
    if u16_at(s, 14 + twice)? != 0 || u16_at(s, 14 + twice - 2)? != 0xffff {
        return None;
    }
    let mut last = None;
    let mut usable = false;
    for i in 0..n {
        let end = u16_at(s, 14 + i * 2)?;
        let start = u16_at(s, 16 + twice + i * 2)?;
        if start > end || last.is_some_and(|v| v >= start) {
            return None;
        }
        last = Some(end);
        let delta = u16_at(s, 16 + 2 * twice + i * 2)?;
        let word = 16 + 3 * twice + i * 2;
        let offset = usize::from(u16_at(s, word)?);
        let first = word + offset;
        if offset != 0 {
            if offset % 2 != 0 || first < array {
                return None;
            }
            region(s, first, 2 * (usize::from(end - start) + 1))?;
        }
        for cp in start..=end {
            if cp == 0xffff {
                continue;
            } // mandatory terminal segment, not evidence of coverage
            let id = if offset == 0 {
                cp.wrapping_add(delta)
            } else {
                let raw = u16_at(s, first + 2 * usize::from(cp - start))?;
                if raw == 0 {
                    0
                } else {
                    raw.wrapping_add(delta)
                }
            };
            if id >= glyphs {
                return None;
            }
            usable |= id != 0 && char::from_u32(u32::from(cp)).is_some();
        }
    }
    Some(usable)
}

fn cmap12(s: &[u8], glyphs: u16) -> Option<bool> {
    if u16_at(s, 2)? != 0 {
        return None;
    }
    let groups = region(s, 16, (u32_at(s, 12)? as usize).checked_mul(12)?)?;
    let mut last = None;
    let mut usable = false;
    for g in groups.chunks_exact(12) {
        let (start, end, id) = (u32_at(g, 0)?, u32_at(g, 4)?, u32_at(g, 8)?);
        if start > end
            || end > 0x10ffff
            || last.is_some_and(|v| v >= start)
            || id.checked_add(end - start)? >= u32::from(glyphs)
        {
            return None;
        }
        last = Some(end);
        let first_mapped = start + u32::from(id == 0);
        usable |= first_mapped <= end && (first_mapped < 0xd800 || end > 0xdfff);
    }
    Some(usable)
}

fn usable_cmap(table: &[u8], glyphs: u16) -> Option<()> {
    if u16_at(table, 0)? != 0 {
        return None;
    }
    let count = usize::from(u16_at(table, 2)?);
    if !(1..=64).contains(&count) {
        return None;
    } // bound revalidation of overlapping records
    let records = region(table, 4, count * 8)?;
    let mut usable = false;
    for r in records.chunks_exact(8) {
        let offset = u32_at(r, 4)? as usize;
        if offset < 4 + records.len() {
            return None;
        }
        let sub = table.get(offset..)?;
        let format = u16_at(sub, 0)?;
        let len = match format {
            0 | 2 | 4 | 6 => usize::from(u16_at(sub, 2)?),
            8 | 10 | 12 | 13 => u32_at(sub, 4)? as usize,
            14 => u32_at(sub, 2)? as usize,
            _ => continue,
        };
        if len < 4 {
            return None;
        }
        let sub = region(sub, 0, len)?;
        let unicode = matches!(
            (u16_at(r, 0)?, u16_at(r, 2)?, format),
            (0, 0..=4 | 6, 4 | 12) | (3, 1, 4) | (3, 10, 12)
        );
        if !usable && unicode {
            usable = match format {
                4 => cmap4(sub, glyphs)?,
                12 => cmap12(sub, glyphs)?,
                _ => false,
            };
        }
    }
    usable.then_some(())
}

// epaint aborts if its face constructor fails. Validate *before* set_fonts,
// including the mandatory field constraints used by the locked ttf-parser.
// In a TTC, table offsets are absolute from the start of the collection.
fn face_zero(data: &[u8]) -> Option<()> {
    let face = if data.get(..4)? == b"ttcf" {
        if !matches!(u32_at(data, 4)?, 0x10000 | 0x20000) {
            return None;
        }
        let count = u32_at(data, 8)? as usize;
        let offsets = region(data, 12, count.checked_mul(4)?)?;
        let first = u32_at(offsets, 0)? as usize;
        if first < 12 + offsets.len() {
            return None;
        }
        data.get(first..)?
    } else {
        data
    };
    if !matches!(face.get(..4)?, b"OTTO" | b"true" | b"\x00\x01\x00\x00") {
        return None;
    }
    let n = usize::from(u16_at(face, 4)?);
    if !(4..=4095).contains(&n) {
        return None;
    }
    let directory = region(face, 12, n * 16)?;
    let mut required = 0u8;
    let mut cmap = None;
    let mut glyphs = 0;
    let mut last = None;
    let mut total = 0usize;
    for entry in directory.chunks_exact(16) {
        let tag = entry.get(..4)?;
        if last.is_some_and(|t| t >= tag) {
            return None;
        }
        last = Some(tag);
        let size = u32_at(entry, 12)? as usize;
        total = total.checked_add(size)?;
        // Bound checksum work even for overlapping ranges.
        if total > data.len() {
            return None;
        }
        let table = region(data, u32_at(entry, 8)? as usize, size)?;
        match tag {
            b"head" => {
                sane_head(table)?;
                required |= 1;
            }
            b"hhea" => {
                // epaint scales by height_unscaled / units_per_em and requires
                // a positive scale. Do not pass an unusable zero-height face.
                if size < 36
                    || u16_at(table, 34)? == 0
                    || (u16_at(table, 4)? as i16) <= 0
                    || (u16_at(table, 6)? as i16) >= 0
                {
                    return None;
                }
                required |= 2;
            }
            b"OS/2" => {
                // USE_TYPO_METRICS supersedes hhea for OpenType v4+ fonts.
                if u16_at(table, 0)? >= 4
                    && u16_at(table, 62)? & 0x80 != 0
                    && (u16_at(table, 68)? as i16) <= (u16_at(table, 70)? as i16)
                {
                    return None;
                }
            }
            b"maxp" => {
                glyphs = u16_at(table, 4)?;
                if !matches!(u32_at(table, 0)?, 0x5000 | 0x10000) || glyphs == 0 {
                    return None;
                }
                required |= 4;
            }
            b"cmap" => {
                cmap = Some(table);
                required |= 8;
            }
            _ => {}
        }
        // Reject bit rot in optional glyph tables too. The head table checksum
        // treats its checksumAdjustment word as zero; pad the final word with zeros.
        if table_checksum(tag, table) != u32_at(entry, 4)? {
            return None;
        }
    }
    (required == 15).then_some(())?;
    usable_cmap(cmap?, glyphs)
}
pub fn install(ctx: &egui::Context) -> Option<String> {
    let (name, bytes) = first_readable(&candidates())?;
    let mut fonts = FontDefinitions::default();
    fonts
        .font_data
        .insert(name.clone(), FontData::from_owned(bytes).into());
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        fonts.families.entry(family).or_default().push(name.clone());
    }
    ctx.set_fonts(fonts);
    Some(name)
}
#[cfg(test)]
mod tests {
    use super::*;
    // Keep the directory checksum valid so each corruption test exercises the
    // intended field validator, not the independent bit-rot check.
    fn edit_table(font: &[u8], tag: &[u8; 4], edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut bytes = font.to_vec();
        let dir = (0..usize::from(u16_at(font, 4).unwrap()))
            .map(|i| 12 + i * 16)
            .find(|&p| &font[p..p + 4] == tag)
            .unwrap();
        let offset = u32_at(font, dir + 8).unwrap() as usize;
        let len = u32_at(font, dir + 12).unwrap() as usize;
        let table = &mut bytes[offset..offset + len];
        edit(table);
        let sum = table_checksum(tag, table);
        bytes[dir + 4..dir + 8].copy_from_slice(&sum.to_be_bytes());
        bytes
    }
    #[test]
    fn unusable_unicode_map_and_implausible_head_fall_through_to_next_font() {
        let defs = FontDefinitions::default();
        let font = &defs
            .font_data
            .values()
            .find(|f| face_zero(&f.font).is_some())
            .unwrap()
            .font;
        let temp = tempfile::tempdir().unwrap();
        let good = temp.path().join("next.ttf");
        fs::write(&good, &**font).unwrap();
        let bad = temp.path().join("broken.ttf");
        for bytes in [
            edit_table(font, b"cmap", |t| {
                for i in 0..usize::from(u16_at(t, 2).unwrap()) {
                    let sub = u32_at(t, 8 + i * 8).unwrap() as usize;
                    t[sub..sub + 2].copy_from_slice(&0xffffu16.to_be_bytes());
                }
            }),
            edit_table(font, b"head", |t| {
                t[18..20].copy_from_slice(&15u16.to_be_bytes())
            }),
            edit_table(font, b"head", |t| {
                t[36..38].copy_from_slice(&20i16.to_be_bytes());
                t[40..42].copy_from_slice(&10i16.to_be_bytes()); // backwards
            }),
            edit_table(font, b"head", |t| {
                t[18..20].copy_from_slice(&16u16.to_be_bytes());
                t[38..40].copy_from_slice(&i16::MIN.to_be_bytes());
                t[42..44].copy_from_slice(&i16::MAX.to_be_bytes()); // ordered but enormous per em
            }),
        ] {
            fs::write(&bad, bytes).unwrap();
            assert_eq!(
                first_readable(&[bad.clone(), good.clone()]).unwrap().0,
                "next.ttf"
            );
        }
    }
    #[test]
    fn mappings_need_in_bounds_segments_and_real_glyphs() {
        // Format 4: U+4E00 -> glyph 1, followed by the required sentinel.
        let mut four: Vec<u8> = [
            4u16,
            32,
            0,
            4,
            4,
            1,
            0,
            0x4e00,
            0xffff,
            0,
            0x4e00,
            0xffff,
            1u16.wrapping_sub(0x4e00),
            1,
            0,
            0,
        ]
        .into_iter()
        .flat_map(u16::to_be_bytes)
        .collect();
        assert_eq!(cmap4(&four, 2), Some(true));
        assert_eq!(cmap4(&four, 1), None);
        four[28..30].copy_from_slice(&20u16.to_be_bytes()); // idRangeOffset past glyphIdArray
        assert_eq!(cmap4(&four, 2), None);
        // Format 12: a supplementary-plane scalar mapping, not just a valid header.
        let mut twelve: Vec<u8> = [0x000c0000u32, 28, 0, 1, 0x20000, 0x20000, 1]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect();
        assert_eq!(cmap12(&twelve, 2), Some(true));
        twelve[24..28].fill(0); // glyph 0 is .notdef
        assert_eq!(cmap12(&twelve, 2), Some(false));
        twelve[12..16].fill(255);
        assert_eq!(cmap12(&twelve, 2), None);
    }
    #[test]
    fn skip_unavailable_candidates_and_preserve_order() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("first.ttc");
        fs::write(&p, b"ttcffont").unwrap(); // header magic alone is not a face
        let q = d.path().join("second.ttf");
        let defaults = FontDefinitions::default();
        let font = defaults
            .font_data
            .values()
            .find(|f| face_zero(&f.font).is_some())
            .unwrap();
        fs::write(&q, &*font.font).unwrap();
        let oversized = d.path().join("large.ttf");
        fs::File::create(&oversized)
            .unwrap()
            .set_len(FONT_LIMIT + 1)
            .unwrap();
        assert_eq!(
            first_readable(&[d.path().join("missing"), oversized, p, q])
                .unwrap()
                .0,
            "second.ttf"
        );
        assert!(candidates().iter().all(|p| p.is_absolute()));
    }
    #[test]
    fn reject_truncated_corrupt_or_incomplete_faces() {
        for bytes in [
            &b"OTTO"[..],
            b"ttcf\0\x01\0\0\xff\xff\xff\xff",
            b"ttcf\0\x01\0\0\0\0\0\x01\xff\xff\xff\xff",
        ] {
            assert!(face_zero(bytes).is_none());
        }
        let defs = FontDefinitions::default();
        let mut b = defs
            .font_data
            .values()
            .find(|f| face_zero(&f.font).is_some())
            .unwrap()
            .font
            .to_vec();
        assert!(face_zero(&b[..b.len() / 2]).is_none());
        let count = usize::from(u16_at(&b, 4).unwrap());
        let start = (0..count)
            .map(|i| 12 + i * 16)
            .find(|&i| &b[i..i + 4] == b"head")
            .unwrap();
        let offset = u32_at(&b, start + 8).unwrap() as usize;
        b[offset + 18..offset + 20].fill(0); // invalid units per em
        assert!(face_zero(&b).is_none());
        b[start + 8..start + 12].fill(255); // offset + length outside the buffer
        assert!(face_zero(&b).is_none());
    }

    #[test]
    fn collection_face_zero_uses_absolute_table_offsets() {
        let defs = FontDefinitions::default();
        let font = &defs
            .font_data
            .values()
            .find(|f| face_zero(&f.font).is_some())
            .unwrap()
            .font;
        let mut collection = b"ttcf\0\x01\0\0\0\0\0\x01\0\0\0\x10".to_vec();
        collection.extend_from_slice(font);
        for i in 0..usize::from(u16_at(font, 4).unwrap()) {
            let pos = 12 + i * 16 + 8;
            let offset = 16 + u32_at(font, pos).unwrap();
            collection[16 + pos..20 + pos].copy_from_slice(&offset.to_be_bytes());
        }
        assert!(face_zero(&collection).is_some());
        collection[12..16].fill(0); // points into the collection header
        assert!(face_zero(&collection).is_none());
    }
}
