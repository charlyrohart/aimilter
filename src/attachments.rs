//! Recognises risky attachments by name and content. This is not a virus scanner.

use std::io::Read;

use flate2::read::{DeflateDecoder, MultiGzDecoder};
use mail_parser::{MessagePart, PartKind};

use crate::html::Page;
use crate::links::Links;

const MAX_NAMES: usize = 10;
/// Archives inside archives are opened this many times.
const MAX_DEPTH: usize = 4;
const MAX_ENTRIES: usize = 100_000;
/// Read at most from archives of one message. Small ones can unpack to
/// gigabytes, and crafted ones contain themselves.
const MAX_UNPACKED: usize = 32 << 20;

/// Files that run code when opened, or that hide such files from warnings.
/// Names in ".com" are missing because web addresses look the same.
const EXECUTABLE: &[&str] = &[
    "exe", "scr", "pif", "bat", "cmd", "cpl", "dll", "msi", "msp", "msix", "appx", "js", "jse", "vb", "vbs", "vbe",
    "wsf", "wsh", "hta", "ps1", "psm1", "jar", "jnlp", "lnk", "url", "reg", "chm", "iso", "img", "vhd", "vhdx", "apk",
    "dmg", "msc", "diagcab", "appref-ms", "application", "library-ms", "search-ms", "settingcontent-ms", "gadget",
    "xll", "wsc", "sct",
];
/// Of these, normal in source code, which developers send as .tar.gz.
const SOURCE: &[&str] = &["bat", "cmd", "js", "vb", "vbs", "ps1", "psm1", "jar", "reg"];
/// Office files that can contain macros.
const MACRO: &[&str] = &["docm", "dotm", "xlsm", "xltm", "xlsb", "xlam", "pptm", "potm", "ppsm", "ppam", "slk"];
/// Archives this program cannot read. Archives such as .tar.xz are left out:
/// they are common among developers.
const ARCHIVE: &[&str] = &["rar", "7z", "ace", "arj", "cab", "lzh", "lha", "z", "zipx"];
/// Pages opened in the browser, a common way to bring a fake login form.
const HTML: &[&str] = &["html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg"];
/// Start of a winmail.dat file.
const TNEF: [u8; 4] = 0x223e_9f78_u32.to_le_bytes();
const ZIP: &[&str] = &["zip"];
const GZIP: &[&str] = &["gz", "tgz"];
/// Files in archives whose content matters, besides archives.
const EXAMINED: &[&str] = &["com", "tar", "doc", "dot", "xls", "xlt", "ppt", "pps", "pot"];

#[derive(Debug, Default, PartialEq)]
pub struct Attachments {
    pub count: usize,
    /// The first few names, as written by the sender.
    pub names: Vec<String>,
    pub executable: bool,
    pub macros: bool,
    /// An encrypted archive cannot be examined by anyone but the recipient.
    pub encrypted: bool,
    /// An archive that cannot be examined here.
    pub archive: bool,
    pub html: bool,
    /// Bytes read from archives so far.
    unpacked: usize,
}

impl Attachments {
    /// Links in attached web pages are added to those of the message.
    pub fn add<'m>(&mut self, parts: impl Iterator<Item = MessagePart<'m>>, links: &mut Links) {
        for part in parts {
            let name = part.attachment_name().unwrap_or("");
            self.count += 1;
            if self.names.len() < MAX_NAMES {
                self.names.push(match name {
                    "" if part.is_message() => "(message)".into(),
                    "" => "(unnamed)".into(),
                    _ => name.to_owned(),
                });
            }
            // Its own attachments are added by the caller.
            if part.is_message() {
                continue;
            }
            let content = part.decoded();
            self.add_name(name);
            self.add_file(name, &content, 0);
            if content.starts_with(&TNEF) {
                for (name, content) in tnef_entries(&content) {
                    self.html |= has_extension(&name, HTML);
                    self.add_name(&name);
                    self.add_file(&name, content, 0);
                }
            }
            if Self::is_page(&part, name) {
                self.html = true;
                links.add_page(&Page::read(&String::from_utf8_lossy(&content)));
            }
        }
    }

    fn is_page(part: &MessagePart<'_>, name: &str) -> bool {
        let types = [("image", "svg+xml"), ("application", "xhtml+xml")];
        matches!(part.kind(), PartKind::Html)
            || has_extension(name, HTML)
            || types.iter().any(|(kind, subtype)| part.is_content_type(kind, subtype))
    }

    /// What a name tells about a file, which people see and open by it.
    fn add_name(&mut self, name: &str) {
        self.executable |= has_extension(name, EXECUTABLE);
        self.macros |= has_extension(name, MACRO);
        self.archive |= has_extension(name, ARCHIVE);
    }

    fn add_file(&mut self, name: &str, content: &[u8], depth: usize) {
        self.executable |= is_program(content);
        self.archive |= [&b"Rar!\x1a\x07"[..], b"7z\xbc\xaf\x27\x1c", b"MSCF"].iter().any(|magic| content.starts_with(magic));
        self.macros |= has_old_macros(content);
        let zip = [&b"PK\x03\x04"[..], b"PK00PK\x03\x04", b"PK\x05\x06"].iter().any(|magic| content.starts_with(magic));
        let gzip = content.starts_with(b"\x1f\x8b");
        let tar = content.get(257..262) == Some(b"ustar");
        if !(zip || gzip || tar || has_extension(name, ZIP)) {
            return;
        }
        if depth == MAX_DEPTH {
            self.archive = true;
        } else if gzip {
            let (unpacked, _) = self.unpack(MultiGzDecoder::new(content));
            let inner = name.rsplit_once('.').map_or("", |(name, _)| name);
            self.add_packed(inner, &unpacked, depth + 1);
        } else if tar {
            for (name, content) in tar_entries(content) {
                self.add_packed(&name, content, depth + 1);
            }
        } else {
            self.add_zip(content, depth);
        }
    }

    /// A file from a kind of archive that is mostly used by developers.
    fn add_packed(&mut self, name: &str, content: &[u8], depth: usize) {
        if !has_extension(name, SOURCE) {
            self.add_name(name);
        }
        self.add_file(name, content, depth);
    }

    fn add_zip(&mut self, content: &[u8], depth: usize) {
        let mut entries = 0;
        for entry in zip_entries(content) {
            entries += 1;
            if entries > MAX_ENTRIES {
                self.archive = true;
                break;
            }
            self.encrypted |= entry.encrypted;
            self.add_name(&entry.name);
            // Office files are ZIP archives; this entry holds their macros.
            self.macros |= entry.name.to_ascii_lowercase().ends_with("vbaproject.bin");
            let archive = has_extension(&entry.name, ZIP) || has_extension(&entry.name, GZIP);
            let Some(data) = entry.data else { continue };
            if entry.encrypted || !(archive || has_extension(&entry.name, EXAMINED)) {
                continue;
            }
            match entry.method {
                // Archives stored like this are also found without opening them.
                0 if data.len() <= MAX_UNPACKED.saturating_sub(self.unpacked) => {
                    self.unpacked += data.len();
                    self.add_file(&entry.name, data, depth + 1);
                }
                0 => {}
                8 => {
                    let mut packed = DeflateDecoder::new(data);
                    let (unpacked, complete) = self.unpack(&mut packed);
                    self.unpacked += packed.total_in() as usize;
                    self.archive |= archive && !complete;
                    self.add_file(&entry.name, &unpacked, depth + 1);
                }
                _ => self.archive |= archive,
            }
        }
        self.archive |= entries == 0;
    }

    /// Unpacks as far as the limit and possible damage allow, and tells
    /// whether that was everything.
    fn unpack(&mut self, packed: impl Read) -> (Vec<u8>, bool) {
        let room = MAX_UNPACKED.saturating_sub(self.unpacked);
        let mut out = Vec::new();
        let complete = packed.take(room as u64).read_to_end(&mut out).is_ok() && out.len() < room;
        self.unpacked += out.len();
        (out, complete)
    }
}

fn has_extension(name: &str, list: &[&str]) -> bool {
    // Windows ignores dots and spaces at the end of a name.
    let name = name.trim_end_matches(|c: char| c == '.' || c.is_whitespace() || c.is_control());
    name.rsplit_once('.').is_some_and(|(_, extension)| list.iter().any(|e| extension.eq_ignore_ascii_case(e)))
}

/// Windows programs, ELF programs, Windows shortcuts and disk images.
fn is_program(content: &[u8]) -> bool {
    (content.starts_with(b"MZ") && content.len() > 64)
        || content.starts_with(b"\x7fELF")
        || content.starts_with(b"\x4c\0\0\0\x01\x14\x02\0")
        || content.get(0x8001..0x8006) == Some(b"CD001")
}

/// Office files up to version 2003 are small file systems. Their directory has
/// entries of 128 bytes that start with a name; this one belongs to macros.
fn has_old_macros(content: &[u8]) -> bool {
    let name: Vec<u8> = "_VBA_PROJECT".encode_utf16().flat_map(u16::to_le_bytes).collect();
    content.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") && content.chunks(128).any(|entry| entry.starts_with(&name))
}

struct ZipEntry<'a> {
    name: String,
    encrypted: bool,
    method: u16,
    /// Packed content, for entries in front of it. It may be followed by more.
    data: Option<&'a [u8]>,
}

/// Every entry is described twice: in front of its content and in a directory
/// at the end. Programs disagree about which one counts in a crafted archive,
/// so this finds all of both kinds, wherever they are.
fn zip_entries(archive: &[u8]) -> impl Iterator<Item = ZipEntry<'_>> {
    let starts = archive.windows(4).enumerate().filter(|(_, w)| w[0] == b'P' && matches!(*w, b"PK\x03\x04" | b"PK\x01\x02"));
    starts.filter_map(|(at, magic)| {
        let entry = &archive[at..];
        let number = |at: usize| Some(u16::from_le_bytes(entry.get(at..at + 2)?.try_into().ok()?));
        let in_front = magic[2] == 3;
        let (fields, names) = if in_front { (6, 26) } else { (8, 28) };
        let start = if in_front { 30 } else { 46 };
        let end = start + number(names)? as usize;
        let data = if in_front {
            let data = entry.get(end + number(28)? as usize..)?;
            let size = u32::from_le_bytes(entry.get(18..22)?.try_into().ok()?) as usize;
            // Zero if it was not known yet when the archive was written.
            Some(data.get(..size).filter(|_| size > 0).unwrap_or(data))
        } else {
            None
        };
        Some(ZipEntry {
            name: String::from_utf8_lossy(entry.get(start..end)?).into_owned(),
            encrypted: number(fields)? & 1 != 0,
            method: number(fields + 2)?,
            data,
        })
    })
}

fn tar_entries(archive: &[u8]) -> Vec<(String, &[u8])> {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes.split(|b| *b == 0).next().unwrap_or(b"")).into_owned();
    let (mut entries, mut at, mut long_name) = (Vec::new(), 0, None);
    while let Some(header) = archive.get(at..at + 512).filter(|header| header[0] != 0 && entries.len() < MAX_ENTRIES) {
        let size = usize::from_str_radix(text(&header[124..136]).trim(), 8).unwrap_or(0);
        let start = at + 512;
        let content = &archive[start..start.saturating_add(size).min(archive.len())];
        // Names over 100 bytes come in an entry of their own.
        if header[156] == b'L' {
            long_name = Some(text(content));
        } else {
            entries.push((long_name.take().unwrap_or_else(|| text(&header[..100])), content));
        }
        at = start + content.len().next_multiple_of(512);
    }
    entries
}

/// Exchange and Outlook sometimes pack all attachments into one winmail.dat.
/// Returns names and contents.
fn tnef_entries(data: &[u8]) -> Vec<(String, &[u8])> {
    const TITLE: u32 = 0x0001_8010;
    const DATA: u32 = 0x0006_800f;
    const START: u32 = 0x0006_9002;
    let number = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
    let mut entries: Vec<(String, &[u8])> = Vec::new();
    let mut at = 6;
    while let (Some(kind), Some(size)) = (number(at + 1), number(at + 5)) {
        let Some(content) = data.get(at + 9..(at + 9).saturating_add(size as usize)) else { break };
        match (kind, entries.last_mut()) {
            (START, _) => entries.push(Default::default()),
            (TITLE, Some(entry)) => entry.0 = String::from_utf8_lossy(content).trim_end_matches('\0').to_owned(),
            (DATA, Some(entry)) => entry.1 = content,
            _ => {}
        }
        at += 9 + content.len() + 2;
    }
    entries
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Minimal archive with empty files.
    pub fn zip(files: &[(&str, bool)]) -> Vec<u8> {
        let (mut out, mut directory) = (Vec::new(), Vec::new());
        for (name, encrypted) in files {
            let offset = out.len() as u32;
            let flags = [*encrypted as u8, 0];
            out.extend(b"PK\x03\x04\x14\0");
            out.extend(flags);
            out.extend([0; 18]);
            out.extend((name.len() as u16).to_le_bytes());
            out.extend([0; 2]);
            out.extend(name.as_bytes());
            directory.extend(b"PK\x01\x02\x14\0\x14\0");
            directory.extend(flags);
            directory.extend([0; 18]);
            directory.extend((name.len() as u16).to_le_bytes());
            directory.extend([0; 12]);
            directory.extend(offset.to_le_bytes());
            directory.extend(name.as_bytes());
        }
        let (offset, size, count) = (out.len() as u32, directory.len() as u32, files.len() as u16);
        out.extend(directory);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend(count.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(offset.to_le_bytes());
        out.extend([0; 2]);
        out
    }

    fn file(name: &str, content: &[u8]) -> Attachments {
        let mut found = Attachments::default();
        found.add_name(name);
        found.add_file(name, content, 0);
        found.unpacked = 0;
        found
    }

    /// Archive with one file.
    fn zip_with(name: &str, content: &[u8], method: u8) -> Vec<u8> {
        use std::io::Write;
        let mut packed = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
        packed.write_all(content).unwrap();
        let data = if method == 0 { content.to_vec() } else { packed.finish().unwrap() };
        let mut out = b"PK\x03\x04\x14\0\0\0".to_vec();
        out.extend([method, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend((data.len() as u32).to_le_bytes());
        out.extend((content.len() as u32).to_le_bytes());
        out.extend((name.len() as u16).to_le_bytes());
        out.extend([0; 2]);
        [out, name.as_bytes().to_vec(), data].concat()
    }

    fn gzip(content: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut out = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        out.write_all(content).unwrap();
        out.finish().unwrap()
    }

    fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, content) in files {
            let mut header = vec![0; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
            header[257..262].copy_from_slice(b"ustar");
            out.extend(header);
            out.extend(*content);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    fn program() -> Vec<u8> {
        let mut program = b"MZ".to_vec();
        program.resize(200, 0);
        program
    }

    #[test]
    fn names_are_recognised() {
        assert!(file("invoice.pdf.EXE", b"").executable);
        assert!(file("invoice.scr . ", b"").executable);
        assert!(file("sheet.xlsm", b"").macros);
        assert!(file("console.msc", b"").executable);
        assert!(file("invoice.7z", b"").archive);
        assert!(!file("source.tar.xz", b"").archive);
        assert_eq!(file("SEO report for www.example.com", b"%PDF-1.7"), Attachments::default());
        assert_eq!(file("photo.jpg", b"\xff\xd8"), Attachments::default());
        assert_eq!(file("", b""), Attachments::default());
    }

    #[test]
    fn content_is_recognised_whatever_the_name() {
        assert!(file("photo.jpg", &program()).executable);
        assert!(file("www.example.com", &program()).executable);
        assert!(!file("notes.txt", b"MZ is my initials").executable);
        let mut old = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec();
        old.resize(1024, 0);
        assert!(!file("letter.doc", &old).macros);
        old.extend("_VBA_PROJECT".encode_utf16().flat_map(u16::to_le_bytes));
        assert!(file("letter.doc", &old).macros);
        assert!(file("photo.jpg", b"Rar!\x1a\x07\x01\0").archive);
    }

    #[test]
    fn archives_are_opened() {
        assert!(file("a.zip", &zip(&[("readme.txt", false), ("x/run.js", false)])).executable);
        assert!(file("a.zip", &zip(&[("doc.pdf", true)])).encrypted);
        assert!(file("a.zip", &zip(&[("b.rar", false)])).archive);
        assert!(file("a.docx", &zip(&[("word/vbaProject.bin", false)])).macros);
        assert_eq!(file("a.docx", &zip(&[("word/document.xml", false)])), Attachments::default());
        // Data in front of the archive.
        let shifted = [b"PK\x03\x04junk".to_vec(), zip(&[("run.exe", false)])].concat();
        assert!(file("a.zip", &shifted).executable);
    }

    #[test]
    fn crafted_archives_hide_nothing() {
        let (bad, good) = (zip(&[("run.exe", false)]), zip(&[("readme.txt", false)]));
        // Anything in front, two archives in one, and a false end in the comment.
        assert!(file("a.zip", &[&b"PK00"[..], &bad].concat()).executable);
        assert!(file("a.zip", &[&b"junk"[..], &bad].concat()).executable);
        assert!(file("a.zip", &[&bad[..], &good].concat()).executable);
        assert!(file("a.zip", &[&bad[..], &good[good.len() - 22..]].concat()).executable);
        // More files than anyone looks at.
        let mut many = vec![("readme.txt", false); 5000];
        many.push(("run.exe", false));
        assert!(file("a.zip", &zip(&many)).executable);
        // Nothing found, so nobody knows what is inside.
        assert!(file("a.zip", b"").archive && file("a.zip", b"junk").archive && file("a", b"PK\x05\x06").archive);
    }

    #[test]
    fn archives_in_archives_are_opened() {
        let bad = zip(&[("run.exe", false)]);
        for method in [0, 8] {
            assert!(file("a.zip", &zip_with("b.zip", &bad, method)).executable);
            let twice = zip_with("c.zip", &zip_with("b.zip", &bad, method), method);
            assert!(file("a.zip", &twice).executable);
            assert!(file("a.zip", &zip_with("www.a.com", &program(), method)).executable);
            assert_eq!(file("a.zip", &zip_with("www.a.com", b"text", method)), Attachments::default());
        }
        assert!(file("a.zip", &zip_with("b.zip", &bad, 9)).archive, "an unknown method");
        let deep = (0..10).fold(bad.clone(), |inner, _| zip_with("b.zip", &inner, 8));
        assert!(file("a.zip", &deep).archive);
        let mut old = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec();
        old.resize(1024, 0);
        old.extend("_VBA_PROJECT".encode_utf16().flat_map(u16::to_le_bytes));
        assert!(file("a.zip", &zip_with("letter.doc", &old, 8)).macros);
    }

    #[test]
    fn gzip_and_tar_are_opened() {
        assert!(file("invoice.exe.gz", &gzip(b"x")).executable);
        assert!(file("report.gz", &gzip(&program())).executable);
        let bad = tar(&[("readme.txt", b"hello"), ("invoice.scr", b"x")]);
        assert!(file("a.tar", &bad).executable && file("a.tgz", &gzip(&bad)).executable);
        assert!(file("a.tar.gz", &gzip(&tar(&[("a", &program())]))).executable);
        assert!(file("a.tar.gz", &gzip(&tar(&[("a.zip", &zip(&[("run.exe", false)]))]))).executable);
        let source = tar(&[("src/index.js", b"let a;"), ("build.bat", b"make"), ("main.rs", b"")]);
        assert_eq!(file("a.tar.gz", &gzip(&source)), Attachments::default());
        assert_eq!(file("mx.example.com!1!2.xml.gz", &gzip(b"<feedback/>")), Attachments::default());
    }

    #[test]
    fn exchange_attachments_are_opened() {
        let attribute = |kind: u32, content: &[u8]| {
            [&[2][..], &kind.to_le_bytes(), &(content.len() as u32).to_le_bytes(), content, &[0; 2]].concat()
        };
        let start = [&TNEF[..], &[1, 0]].concat();
        let first = [attribute(0x69002, b""), attribute(0x18010, b"a.txt\0"), attribute(0x6800f, b"text")].concat();
        let second = [attribute(0x69002, b""), attribute(0x18010, b"run.exe\0"), attribute(0x6800f, b"MZ")].concat();
        let whole = [start, first, second].concat();
        assert_eq!(tnef_entries(&whole), [("a.txt".into(), &b"text"[..]), ("run.exe".into(), b"MZ")]);
        for end in 0..whole.len() {
            tnef_entries(&whole[..end]);
        }
    }

    #[test]
    fn unpacking_is_limited() {
        let started = std::time::Instant::now();
        let bomb = zip_with("b.zip", &vec![0; MAX_UNPACKED + 1], 8);
        assert!(file("a.zip", &bomb).archive);
        file("a.gz", &gzip(&vec![0; MAX_UNPACKED + 1]));
        // Entries without a size, so that each contains all that follow.
        let empty = [zip_with("b.zip", b"", 0), zip_with("b.zip", b"", 8)].concat();
        file("a.zip", &empty.repeat(20_000));
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }

    #[test]
    fn damaged_archives_do_not_panic() {
        let archives = [
            zip(&[("a.txt", false), ("b.txt", false)]),
            zip_with("b.zip", &zip(&[("a.txt", false)]), 8),
            gzip(&tar(&[("a.txt", b"text")])),
            tar(&[("a.txt", b"text")]),
        ];
        for whole in archives {
            for end in 0..whole.len() {
                file("a.zip", &whole[..end]);
            }
            for at in 0..whole.len() {
                let mut bad = whole.clone();
                bad[at] = 0xff;
                file("a.zip", &bad);
            }
        }
    }
}
