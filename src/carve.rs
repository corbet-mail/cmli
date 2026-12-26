// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Finding domains in any binary file, as ASCII and as UTF-16LE, without a mail store to read:
//! a damaged database, a memory image, a disk image. The file is read in overlapping blocks, so
//! a hit on a block border is found once and a file of many gigabytes needs little memory.
//!
//! Each hit becomes one JSON line: the source, the domain as asked for, the encoding it was
//! found in, its offset, a window of 4096 bytes each side (clamped to the file), and the
//! printable fragments of at least six characters that the window holds, in each encoding.
//! The fragments let a reader see the hit in context without opening the binary again.

use crate::error::{Error, Result};
use serde::Serialize;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// How much of the file is held at once. A hit is reported from the block that starts it.
const BLOCK: usize = 1024 * 1024;
/// Bytes each side of a hit that go into its window.
const WINDOW: usize = 4096;
/// The shortest printable run kept as a fragment.
const MIN_FRAGMENT: usize = 6;

#[derive(Debug, Serialize)]
pub struct Hit {
    pub source: PathBuf,
    pub domain: String,
    pub encoding: &'static str,
    pub offset: u64,
    pub window: (u64, u64),
    pub fragments: Fragments,
}

#[derive(Debug, Serialize)]
pub struct Fragments {
    pub ascii: Vec<String>,
    pub utf16: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub source: PathBuf,
    pub out: PathBuf,
    pub domains: Vec<String>,
    pub hits: u64,
    pub bytes: u64,
}

/// Carves `source` for `domains` (at least one, enforced by the caller) into `out`, which must
/// not exist. Returns the count of hits written.
pub fn run(source: &Path, domains: &[String], out: &Path) -> Result<Report> {
    run_in_blocks(source, domains, out, BLOCK)
}

fn run_in_blocks(source: &Path, domains: &[String], out: &Path, block: usize) -> Result<Report> {
    if domains.is_empty() {
        return Err(Error::Config("carve needs at least one --domain".into()));
    }
    // Normalized domains (trimmed, without `@`, lowercase) that are empty are a wrong
    // argument, and domains that are equal after normalization are searched only once.
    let mut wanted: Vec<Domain> = Vec::new();
    for text in domains {
        let domain = Domain::new(text);
        if domain.ascii.is_empty() {
            return Err(Error::Config(format!(
                "carve: the domain {text:?} is empty"
            )));
        }
        if !wanted.iter().any(|d: &Domain| d.ascii == domain.ascii) {
            wanted.push(domain);
        }
    }
    if out.exists() {
        return Err(Error::Refused(format!(
            "{} already exists; carve writes a new file only",
            out.display()
        )));
    }
    let mut file =
        File::open(source).map_err(|e| Error::Io(format!("{}: {e}", source.display())))?;
    let total = file
        .metadata()
        .map_err(|e| Error::Io(format!("{}: {e}", source.display())))?
        .len();
    let normalised: Vec<String> = domains
        .iter()
        .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    // Each window is read back from the file, so only the needles have to fit into the overlap.
    let mut writer = BufWriter::new(
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out)
        {
            Ok(f) => f,
            Err(e) => return Err(Error::Io(format!("{}: {e}", out.display()))),
        },
    );
    let result = carve_loop(source, &mut file, &wanted, total, block, &mut writer, out);
    if let Err(e) = &result {
        drop(writer);
        let _ = std::fs::remove_file(out);
        return Err(Error::Io(format!(
            "{}: failed run removed its partial output: {e}",
            out.display()
        )));
    }
    let hits = result.unwrap();
    Ok(Report {
        source: source.to_path_buf(),
        out: out.to_path_buf(),
        domains: normalised,
        hits,
        bytes: total,
    })
}

fn carve_loop(
    source: &Path,
    file: &mut File,
    wanted: &[Domain],
    total: u64,
    block: usize,
    writer: &mut BufWriter<File>,
    out: &Path,
) -> std::result::Result<u64, String> {
    let mut hits: u64 = 0;
    let mut block_start: u64 = 0;
    // Hits that start before this offset have been written.
    let mut reported_until: u64 = 0;
    let mut previous: Vec<u8> = Vec::new();
    let longest = wanted
        .iter()
        .map(|d| d.pattern_utf16.len())
        .max()
        .unwrap_or(0);
    let mut buf = vec![0u8; block];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        // Search region: the tail of the previous block (for hits that start there but whose
        // bytes run into this one) plus this block. A hit is reported by the first region that
        // is sure to hold it whole: it starts before the region's end minus the longest needle,
        // and not before the point up to which the previous region has reported. The final
        // region reports everything up to the file's end. So each hit is reported once.
        let is_last = block_start + n as u64 >= total;
        let region_start = block_start.saturating_sub(previous.len() as u64);
        let mut region: Vec<u8> = Vec::with_capacity(previous.len() + n);
        region.extend_from_slice(&previous);
        region.extend_from_slice(chunk);
        let keep_before = if is_last {
            total
        } else {
            (block_start + n as u64).saturating_sub(longest as u64)
        };
        for domain in wanted.iter() {
            for (encoding, needles) in [
                ("ascii", domain.ascii.as_bytes()),
                ("utf16", domain.pattern_utf16.as_slice()),
            ] {
                let mut at = 0usize;
                while let Some(found) = find(&region, needles, at) {
                    let offset = region_start + found as u64;
                    at = found + 1;
                    if offset < reported_until || offset >= keep_before {
                        continue;
                    }
                    let hit =
                        make_hit(source, domain, encoding, offset, needles.len(), total, file)
                            .map_err(|e| e.to_string())?;
                    let line = serde_json::to_string(&hit).map_err(|e| e.to_string())?;
                    let _ = source;
                    writer
                        .write_all(line.as_bytes())
                        .map_err(|e| format!("{}: {e}", out.display()))?;
                    writer
                        .write_all(b"\n")
                        .map_err(|e| format!("{}: {e}", out.display()))?;
                    hits += 1;
                }
            }
        }
        reported_until = reported_until.max(keep_before);
        // Keep the end of the region: everything from `reported_until` on is searched again. It
        // comes from the region, not from this block alone, because a read may be very short.
        let tail = longest.min(region.len());
        previous = region[region.len() - tail..].to_vec();
        block_start += n as u64;
    }
    writer
        .flush()
        .map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(hits)
}

impl Report {
    pub fn render(&self) -> String {
        format!(
            "source:  {}\nhits:    {}\nbytes:   {}\noutput:  {}\n",
            self.source.display(),
            self.hits,
            self.bytes,
            self.out.display()
        )
    }
}

/// One domain to look for: the text as asked for, its ASCII bytes, and its UTF-16LE bytes.
#[derive(Debug)]
struct Domain {
    text: String,
    ascii: String,
    pattern_utf16: Vec<u8>,
}

impl Domain {
    fn new(text: &str) -> Domain {
        let ascii = text.trim().trim_start_matches('@').to_ascii_lowercase();
        let pattern_utf16: Vec<u8> = ascii.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        Domain {
            text: text.to_owned(),
            ascii,
            pattern_utf16,
        }
    }
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| eq_ignore_ascii_case(w, needle))
        .map(|p| p + from)
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.iter()
        .zip(b.iter())
        .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Reads the window around one hit from the file and collects its fragments.
fn make_hit(
    source: &Path,
    domain: &Domain,
    encoding: &'static str,
    offset: u64,
    length: usize,
    total: u64,
    file: &mut File,
) -> Result<Hit> {
    let start = offset.saturating_sub(WINDOW as u64);
    let end = (offset + (length + WINDOW) as u64).min(total);
    let here = file
        .stream_position()
        .map_err(|e| Error::Io(format!("{}: {e}", source.display())))?;
    let mut window = vec![0u8; (end - start) as usize];
    file.seek(SeekFrom::Start(start))
        .map_err(|e| Error::Io(format!("{}: {e}", source.display())))?;
    file.read_exact(&mut window)
        .map_err(|e| Error::Io(format!("{}: {e}", source.display())))?;
    file.seek(SeekFrom::Start(here))
        .map_err(|e| Error::Io(format!("{}: {e}", source.display())))?;
    Ok(Hit {
        source: source.to_path_buf(),
        domain: domain.text.clone(),
        encoding,
        offset,
        window: (start, end),
        fragments: Fragments {
            ascii: ascii_fragments(&window),
            utf16: utf16_fragments(&window),
        },
    })
}

/// Runs of printable ASCII (space through `~`, tabs and line ends too) of at least six characters.
fn ascii_fragments(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\r' | b'\n') {
            current.push(b);
        } else {
            if current.len() >= MIN_FRAGMENT {
                out.push(String::from_utf8_lossy(&current).into_owned());
            }
            current.clear();
        }
    }
    if current.len() >= MIN_FRAGMENT {
        out.push(String::from_utf8_lossy(&current).into_owned());
    }
    out
}

/// Runs of printable UTF-16LE characters of at least six, read at both parities so a text that
/// starts on an odd byte is still found. Anything but printable ASCII ends a run.
fn utf16_fragments(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for parity in [0usize, 1] {
        let mut current = String::new();
        let mut i = parity;
        while i + 1 < bytes.len() {
            let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            i += 2;
            match char::from_u32(u32::from(unit)) {
                Some(c) if is_printable(c) => current.push(c),
                _ => {
                    if current.chars().count() >= MIN_FRAGMENT {
                        out.push(std::mem::take(&mut current));
                    } else {
                        current.clear();
                    }
                }
            }
        }
        if current.chars().count() >= MIN_FRAGMENT {
            out.push(current);
        }
    }
    out
}

/// Every printable ASCII character: a message id or an address needs its `<`, `>`, `=` and `+`.
fn is_printable(c: char) -> bool {
    matches!(c, ' '..='~')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_need_six_printable_characters() {
        assert_eq!(
            ascii_fragments(b"\x00short\x00a longer run here"),
            ["a longer run here"]
        );
        assert!(ascii_fragments(b"\x00\x01\x02").is_empty());
        let mut utf16 = Vec::new();
        for unit in "an address".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert!(
            utf16_fragments(&utf16)
                .iter()
                .any(|f| f.contains("address"))
        );
    }

    #[test]
    fn hits_around_every_block_border_are_written_once_and_none_is_lost() {
        let dir = std::env::temp_dir().join(format!("cmli-carve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let needle = b"example.org";
        let wide: Vec<u8> = needle.iter().flat_map(|b| [*b, 0]).collect();
        // One run per shift, so that a hit starts at each byte around the borders.
        let block = 8192;
        for shift in 0..60usize {
            let mut data = vec![0u8; 2 * block + 9000];
            let mut expected = Vec::new();
            for border in [block, 2 * block] {
                for (text, encoding, back) in [
                    (&needle[..], "ascii", 5000),
                    (&wide[..], "utf16", 60),
                    (&needle[..], "ascii", 20),
                ] {
                    let at = border - back + shift;
                    data[at..at + text.len()].copy_from_slice(text);
                    expected.push((at as u64, encoding));
                }
            }
            expected.sort_unstable();
            let source = dir.join("in.bin");
            let out = dir.join(format!("out-{shift}.jsonl"));
            std::fs::write(&source, &data).unwrap();
            run_in_blocks(&source, &["example.org".to_owned()], &out, block).unwrap();
            let mut found: Vec<(u64, String)> = std::fs::read_to_string(&out)
                .unwrap()
                .lines()
                .map(|l| {
                    let v: serde_json::Value = serde_json::from_str(l).unwrap();
                    (
                        v["offset"].as_u64().unwrap(),
                        v["encoding"].as_str().unwrap().to_owned(),
                    )
                })
                .collect();
            found.sort_unstable();
            let found: Vec<(u64, &str)> = found.iter().map(|(o, e)| (*o, e.as_str())).collect();
            assert_eq!(found, expected, "shift {shift}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fragments_keep_the_marks_of_addresses_and_ids() {
        assert_eq!(
            ascii_fragments(b"\x00Message-ID: <a+b=c@example.org>\x00"),
            ["Message-ID: <a+b=c@example.org>"]
        );
    }

    #[test]
    fn a_domain_is_matched_case_blind_in_both_encodings() {
        let d = Domain::new("@Example.ORG");
        assert_eq!(d.ascii, "example.org");
        assert_eq!(find(b"xx@EXAMPLE.orgyy", d.ascii.as_bytes(), 0), Some(3));
        let at = find(b"xx", &d.pattern_utf16, 0);
        assert_eq!(at, None);
    }
}
