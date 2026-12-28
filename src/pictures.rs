//! Finds the pictures inside a message that a model can look at.
//!
//! Pictures are not decoded here, only their size is read. Those linked from
//! the web are never fetched: that would tell the sender that the address is in
//! use, and let strangers choose what this server connects to.

use std::cmp::Reverse;

use base64::Engine;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use mail_parser::{MessageRef, PartKind};
use percent_encoding::percent_decode_str;

/// Shown to the model at most.
const MAX_PICTURES: usize = 3;
/// Icons, lines and invisible pictures are smaller.
const MIN_SIDE: u32 = 32;
/// A small file can unpack to gigabytes, which the server of the model would
/// have to hold.
const MAX_AREA: u64 = 25_000_000;
/// Ollama takes 32 MiB per question, and base64 adds a third.
const MAX_BYTES: usize = 7 << 20;
/// Like mail programs, takes base64 that ends carelessly.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true).with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// A picture that a page shows and that is not on the web.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    /// An address starting with "cid:", for a part of the message, or "data:",
    /// for the picture itself.
    pub source: String,
    /// Square pixels, if the page says so.
    pub area: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Picture {
    /// "png", "jpeg" or "webp": what Ollama, LM Studio and llama.cpp all take.
    pub kind: &'static str,
    pub data: Vec<u8>,
    area: u64,
}

impl Picture {
    /// `None` if it is something else, or too small or large to be looked at.
    pub fn read(data: &[u8]) -> Option<Self> {
        if data.len() > MAX_BYTES {
            return None;
        }
        // What the sender says about the type may be wrong.
        let (kind, (width, height)) = if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            ("png", png_size(data)?)
        } else if data.starts_with(b"\xff\xd8\xff") {
            ("jpeg", jpeg_size(data)?)
        } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
            ("webp", webp_size(data)?)
        } else {
            return None;
        };
        let area = u64::from(width) * u64::from(height);
        (width.min(height) >= MIN_SIDE && area <= MAX_AREA).then(|| Self { kind, data: data.to_vec(), area })
    }

    /// Named like a picture, but none.
    pub fn broken() -> Self {
        Self { kind: "png", data: b"This is not a picture.".to_vec(), area: 0 }
    }

    /// Pictures of a message, without those of attached messages: first those
    /// that its text shows, the largest first. Others could be there to
    /// distract from them.
    pub fn find(message: MessageRef<'_>, shown: &[Shown]) -> Vec<Self> {
        let mut found = Found::default();
        let mut names = Vec::new();
        for Shown { source, area } in shown {
            if let Some(name) = after(source, "cid:") {
                names.push((percent_decode_str(name).decode_utf8_lossy().into_owned(), *area));
            } else if let Some(picture) = after(source, "data:").and_then(from_url).and_then(|data| Self::read(&data)) {
                found.add(picture, Some(*area));
            }
        }
        for part in message.parts() {
            // Any type: programs that look at the content show a picture that
            // is said to be text.
            if matches!(part.kind(), PartKind::Multipart | PartKind::Message(_)) || part.decoded_len() > MAX_BYTES {
                continue;
            }
            let Some(picture) = Self::read(&part.decoded()) else { continue };
            let mut uses = names.iter().filter(|(name, _)| part.content_id() == Some(name.as_str())).peekable();
            if uses.peek().is_none() {
                found.add(picture, None);
            } else {
                uses.for_each(|(_, area)| found.add(picture.clone(), Some(*area)));
            }
        }
        found.0.into_iter().map(|(_, picture)| picture).collect()
    }
}

/// The best pictures so far, each with the square pixels it is shown on.
#[derive(Default)]
struct Found(Vec<(u64, Picture)>);

impl Found {
    /// `shown` is `None` if the text does not show the picture, and contains
    /// the area if the page gives one.
    fn add(&mut self, picture: Picture, shown: Option<Option<f64>>) {
        let area = shown.map_or(0, |area| area.map_or(picture.area, |area| area as u64));
        // Too small to be seen is as good as not shown.
        let area = if area < u64::from(MIN_SIDE * MIN_SIDE) { 0 } else { area };
        match self.0.iter_mut().find(|(_, known)| *known == picture) {
            Some((known, _)) => *known = area.max(*known),
            None => self.0.push((area, picture)),
        }
        self.0.sort_by_key(|(area, picture)| Reverse((*area, picture.area)));
        self.0.truncate(MAX_PICTURES);
    }
}

/// The rest of an address that starts like this.
fn after<'a>(address: &'a str, start: &str) -> Option<&'a str> {
    let address = address.trim();
    address.get(..start.len())?.eq_ignore_ascii_case(start).then(|| &address[start.len()..])
}

/// Whether the address leads to something inside the message.
pub fn is_inside(address: &str) -> bool {
    after(address, "cid:").is_some() || after(address, "data:").is_some()
}

/// Content of a "data:" address, given without this word.
fn from_url(address: &str) -> Option<Vec<u8>> {
    let (kind, data) = address.split_once(',')?;
    // Every byte may be written as three.
    if data.len() > 3 * MAX_BYTES {
        return None;
    }
    let mut data: Vec<u8> = percent_decode_str(data).collect();
    if !kind.trim_end().to_ascii_lowercase().ends_with(";base64") {
        return Some(data);
    }
    data.retain(|byte| !byte.is_ascii_whitespace());
    BASE64.decode(data).ok()
}

fn big_endian(data: &[u8], at: usize) -> Option<u32> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?).into())
}

fn little_endian(data: &[u8], at: usize) -> Option<u32> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?).into())
}

fn png_size(data: &[u8]) -> Option<(u32, u32)> {
    let side = |at: usize| Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?));
    (data.get(12..16)? == b"IHDR").then_some((side(16)?, side(20)?))
}

/// The size is in the first "start of frame", after any number of other
/// segments. As in common programs, bytes that do not belong there are skipped.
fn jpeg_size(data: &[u8]) -> Option<(u32, u32)> {
    let mut at = 2;
    loop {
        at += data.get(at..)?.iter().position(|byte| *byte == 0xff)?;
        at += data[at..].iter().position(|byte| *byte != 0xff)?;
        // `at` is now the kind of the segment. Its length follows.
        match data[at] {
            // No segment, or one without content.
            0x00 | 0x01 | 0xd0..=0xd8 => at += 1,
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                return Some((big_endian(data, at + 6)?, big_endian(data, at + 4)?));
            }
            // The picture itself, or its end, without a size.
            0xd9 | 0xda => return None,
            _ => at += 1 + big_endian(data, at + 1)? as usize,
        }
    }
}

fn webp_size(data: &[u8]) -> Option<(u32, u32)> {
    match data.get(12..16)? {
        b"VP8X" => {
            let side = |at: usize| Some((little_endian(data, at)? | u32::from(*data.get(at + 2)?) << 16) + 1);
            Some((side(24)?, side(27)?))
        }
        b"VP8L" => {
            let bits = little_endian(data, 21)? | little_endian(data, 23)? << 16;
            Some(((bits & 0x3fff) + 1, (bits >> 14 & 0x3fff) + 1))
        }
        b"VP8 " => Some((little_endian(data, 26)? & 0x3fff, little_endian(data, 28)? & 0x3fff)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use mail_parser::MessageParser;

    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        [b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", &width.to_be_bytes()[..], &height.to_be_bytes(), b"\x08\x02\0\0\0"].concat()
    }

    fn size(data: &[u8]) -> Option<(&'static str, u64)> {
        Picture::read(data).map(|picture| (picture.kind, picture.area))
    }

    #[test]
    fn sizes_are_read() {
        assert_eq!(size(&png(300, 200)), Some(("png", 60_000)));
        // A comment, padding, then the frame: 200 high, 300 wide.
        let jpeg = b"\xff\xd8\xff\xfe\0\x04hi\xff\xff\xc2\0\x11\x08\0\xc8\x01\x2c\x03";
        assert_eq!(size(jpeg), Some(("jpeg", 60_000)));
        let extended = b"RIFF\0\0\0\0WEBPVP8X\x0a\0\0\0\0\0\0\0\x2b\x01\0\xc7\0\0";
        assert_eq!(size(extended), Some(("webp", 60_000)));
        let bits = (299u32 | 199 << 14).to_le_bytes();
        assert_eq!(size(&[b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2f", &bits[..]].concat()), Some(("webp", 60_000)));
        let lossy = b"RIFF\0\0\0\0WEBPVP8 \0\0\0\0\0\0\0\x9d\x01\x2a\x2c\x01\xc8\0";
        assert_eq!(size(lossy), Some(("webp", 60_000)));
        // Cut off anywhere, nothing breaks.
        for whole in [&png(300, 200)[..24], jpeg, extended, lossy] {
            for end in 0..whole.len() {
                Picture::read(&whole[..end]);
            }
        }
        assert_eq!(size(b"\xff\xd8\xff\xe0\0\0\xff\xe0\0\0"), None, "a segment without a length");
        // Programs show it in spite of the bytes between the segments.
        let careless = b"\xff\xd8\xff\xfe\0\x04hi\0\x07\xff\0\xff\xc2\0\x11\x08\0\xc8\x01\x2c\x03";
        assert_eq!(size(careless), Some(("jpeg", 60_000)));
    }

    #[test]
    fn unsuitable_pictures_are_left_out() {
        assert_eq!(size(b"GIF89a\x2c\x01\xc8\0"), None);
        assert_eq!(size(&png(1, 1)), None, "a counter");
        assert_eq!(size(&png(600, 4)), None, "a line");
        assert_eq!(size(&png(60_000, 60_000)), None, "unpacks to gigabytes");
        assert_eq!(size(&png(u32::MAX, u32::MAX)), None);
        assert_eq!(size(&[png(300, 200), vec![0; MAX_BYTES]].concat()), None);
    }

    /// Sides of the pictures found in a message with these parts.
    fn find(parts: &[(&str, u32)], shown: &[(&str, Option<f64>)]) -> Vec<u64> {
        let mut raw = "From: a@b.example\r\nContent-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\nHi\r\n".to_owned();
        for (head, side) in parts {
            let data = BASE64.encode(png(*side, *side));
            raw += &format!("--b\r\n{head}\r\nContent-Transfer-Encoding: base64\r\n\r\n{data}\r\n");
        }
        raw += "--b--\r\n";
        let message = MessageParser::default().parse(raw.as_bytes()).unwrap();
        let shown: Vec<Shown> = shown.iter().map(|(source, area)| Shown { source: (*source).to_owned(), area: *area }).collect();
        Picture::find(message.root(), &shown).iter().map(|picture| picture.area.isqrt()).collect()
    }

    #[test]
    fn the_largest_pictures_of_a_message_are_found() {
        let parts = [
            ("Content-Type: image/png\r\nContent-ID: <1>", 40),
            ("Content-Type: image/png", 50),
            ("Content-Type: image/png", 50),
            ("Content-Type: image/png\r\nContent-Disposition: attachment; filename=a.png", 90),
            ("Content-Type: application/octet-stream; name=b.png", 80),
        ];
        assert_eq!(find(&parts, &[]), [90, 80, 50]);
        assert_eq!(find(&[("Content-Type: text/plain; name=a.png\r\nContent-ID: <1>", 70)], &[]), [70], "said to be text");
        assert_eq!(find(&[("Content-Type: text/html\r\nContent-Disposition: attachment", 70)], &[]), [70]);
    }

    #[test]
    fn shown_pictures_come_first() {
        let parts = [
            ("Content-Type: image/png\r\nContent-ID: <a+b@c>", 40),
            ("Content-Type: image/png\r\nContent-ID: <2>", 91),
            ("Content-Type: image/png\r\nContent-ID: <3>", 92),
            ("Content-Type: image/png\r\nContent-ID: <4>", 93),
        ];
        assert_eq!(find(&parts, &[("cid:a+b@c", None)]), [40, 93, 92]);
        assert_eq!(find(&parts, &[("CID:a%2Bb%40c", None)]), [40, 93, 92]);
        // Shown too small to be seen, and then also at its full size.
        assert_eq!(find(&parts, &[("cid:4", Some(1.0)), ("cid:a+b@c", None)]), [40, 93, 92]);
        assert_eq!(find(&parts, &[("cid:4", Some(1.0)), ("cid:a+b@c", None), ("cid:4", None)]), [93, 40, 92]);
        assert_eq!(find(&parts, &[("cid:2", Some(5000.0)), ("cid:a+b@c", Some(90_000.0))]), [40, 91, 93]);
    }

    #[test]
    fn pictures_written_into_the_page_are_found() {
        let data = BASE64.encode(png(60, 60));
        let unpadded = data.trim_end_matches('=');
        let (start, end) = data.split_at(20);
        let escaped: String = png(60, 60).iter().map(|byte| format!("%{byte:02x}")).collect();
        for address in [
            format!("data:image/png;base64,{data}"),
            format!(" DATA:image/gif;Base64,{unpadded}"),
            format!("data:;base64,{start}\n {end}"),
            format!("data:image/png;base64,{}", data.replace('+', "%2B").replace('=', "%3D")),
            format!("data:image/png,{escaped}"),
        ] {
            assert_eq!(find(&[("Content-Type: image/png", 90)], &[(&address, None)]), [60, 90], "{address}");
        }
        for address in ["data:", "data:image/png;base64", "data:,", "data:;base64,&&&", "cid:", "é"] {
            assert_eq!(find(&[], &[(address, None)]), [0; 0], "{address}");
        }
    }
}
