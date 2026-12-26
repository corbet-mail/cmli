// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! Apple Mail's `.emlx` files. One file holds one message: a line with the byte count, exactly that many bytes of
//! RFC 822 text, then a property list of Apple's own bookkeeping, which is dropped. A file named
//! `<n>.partial.emlx` holds a message without some of its parts: Apple Mail took them out (each such part keeps the
//! header `X-Apple-Content-Length`) and put what it downloaded into `Attachments/<n>/` beside the message directory.
//! Such a message is written as it is, the files beside it are copied, and what was never downloaded is reported.

use super::{Item, Offered, Sink, note_bad_dirs, relative, safe_name, walk};
use crate::error::Result;
use crate::mime;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The message inside an `.emlx` file, or `None` when the file is not one (no byte count, or fewer bytes than it
/// announces).
pub fn parse_emlx(bytes: &[u8]) -> Option<&[u8]> {
    let nl = bytes.iter().position(|b| *b == b'\n')?;
    let size: usize = std::str::from_utf8(&bytes[..nl])
        .ok()?
        .trim()
        .parse()
        .ok()?;
    bytes.get(nl + 1..nl + 1 + size)
}

/// The mailbox directory (`Something.mbox`, nearest first) that holds the file, relative to the account directory.
fn mailbox_of(root: &Path, file: &Path) -> String {
    let mut dir = file.parent();
    while let Some(d) = dir {
        if d == root {
            break;
        }
        if d.extension().is_some_and(|e| e == "mbox") {
            return relative(root, d);
        }
        dir = d.parent();
    }
    "unknown".to_owned()
}

/// Reads every `.emlx` file under an Apple Mail account directory into the sink.
pub fn run(root: &Path, sink: &mut Sink) -> Result<()> {
    if !root.is_dir() {
        return Err(crate::error::Error::Config(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let (mut files, bad) = walk(root);
    // When duplicates are removed later, the first copy stays: whole messages come first, then the partial ones, the
    // least incomplete text first.
    files.sort_by_cached_key(|f| {
        if !f.to_string_lossy().ends_with(".partial.emlx") {
            return (0, 0);
        }
        let bytes = fs::read(f).unwrap_or_default();
        parse_emlx(&bytes).map_or((3, 0), text_gaps)
    });
    note_bad_dirs(sink, root, &bad);
    let mut stored: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for file in &files {
        if let Some(part) = part_file(root, file) {
            stored.entry(part.dir).or_default().push(file.clone());
        } else if file.extension().is_some_and(|e| e == "emlxpart") && !is_finder_file(file) {
            sink.unreadable(relative(root, file));
        }
    }
    // Directories of parts: those of a message that was read, those already copied, and those beside a kept whole
    // message, which should hold its attachments itself.
    let mut claimed: BTreeSet<PathBuf> = BTreeSet::new();
    let mut copied: BTreeSet<PathBuf> = BTreeSet::new();
    let mut beside_whole: Vec<(PathBuf, String)> = Vec::new();
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Some(stem) = name.strip_suffix(".emlx") else {
            continue;
        };
        let (number, partial) = match stem.strip_suffix(".partial") {
            Some(number) => (number, true),
            None => (stem, false),
        };
        let rel = relative(root, &path);
        if is_finder_file(&path) || attachments_of(root, &path).is_some() {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            sink.unreadable(rel);
            continue;
        };
        let Some(raw) = parse_emlx(&bytes) else {
            sink.unreadable(rel);
            continue;
        };
        let folder = mailbox_of(root, &path);
        let offered = sink.offer(Item {
            folder: folder.clone(),
            name: stem.to_owned(),
            raw: raw.to_vec(),
        })?;
        // Without a number the path would be the directory of all messages.
        let numbered = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
        let beside = path
            .parent()
            .and_then(Path::parent)
            .filter(|_| numbered)
            .map(|dir| dir.join("Attachments").join(number));
        if offered != Offered::NoMessage {
            claimed.extend(beside.clone());
        }
        if !partial && offered == Offered::Kept {
            beside_whole.extend(
                beside
                    .clone()
                    .map(|dir| (dir, format!("{folder}/{number}"))),
            );
        }
        if partial && offered == Offered::Kept {
            copied.extend(beside.clone());
            let own = beside.as_ref().and_then(|dir| stored.get(dir));
            let own = own.map_or(&[][..], Vec::as_slice);
            if !numbered {
                sink.note_attachment_unreadable(format!(
                    "{rel}: no message number, attachments not looked for"
                ));
            }
            let bad = beside.as_ref().map(|dir| (dir.as_path(), bad.as_slice()));
            parts_beside(root, &format!("{folder}/{number}"), raw, own, bad, sink);
        }
    }
    for (dir, name) in beside_whole {
        if let Some(own) = stored.get(&dir)
            && copied.insert(dir)
        {
            copy_parts(root, &name, own, sink);
        }
    }
    // Files whose message is gone or damaged. A filter cannot judge them, so with one they are only named.
    for (dir, own) in &stored {
        if claimed.contains(dir) {
            continue;
        }
        if own.iter().all(|f| is_finder_file(f)) {
            // No attachment, so no error; but what the Finder kept beside a file may be all that is left of it.
            if sink.domains().is_empty() {
                let left: Vec<_> = own
                    .iter()
                    .filter(|f| !f.ends_with(".DS_Store"))
                    .cloned()
                    .collect();
                copy_parts(root, &mailbox_of(root, dir), &left, sink);
            }
            continue;
        }
        let done = if sink.domains().is_empty() {
            let number = dir.file_name().unwrap_or_default().to_string_lossy();
            let name = format!("{}/{number}", mailbox_of(root, dir));
            format!("{} copied", copy_parts(root, &name, own, sink).copied)
        } else {
            "not copied, the filter cannot judge them".to_owned()
        };
        let files: Vec<_> = own.iter().map(|f| relative(root, f)).collect();
        sink.note_attachment_unreadable(format!(
            "{} files belong to no readable message ({done}): {}",
            files.len(),
            files.join(", ")
        ));
    }
    Ok(())
}

/// A file that holds a part of a message.
struct PartFile {
    /// `.../Attachments/<message>`, also for a file that lies beside the message: it names the message.
    dir: PathBuf,
    /// The path below that directory, for the name of the copy.
    inside: String,
    /// The part number; not known for a file right below the directory.
    part: Option<String>,
    /// Still in the transfer encoding of the message.
    encoded: bool,
}

/// Apple Mail stores a part as `Attachments/<message>/<part>/<file>`, or as `Messages/<message>.<part>.emlxpart` with
/// the text as it stood in the message.
fn part_file(root: &Path, file: &Path) -> Option<PartFile> {
    if let Some(dir) = attachments_of(root, file) {
        let inside = relative(&dir, file);
        let part = inside.split_once('/').map(|(part, _)| part.to_owned());
        return Some(PartFile {
            dir,
            inside,
            part,
            encoded: false,
        });
    }
    let name = file.file_name()?.to_str()?.strip_suffix(".emlxpart")?;
    let (message, part) = name.split_once('.')?;
    if !digits(message, "") || !digits(part, ".") {
        return None;
    }
    Some(PartFile {
        dir: file.parent()?.parent()?.join("Attachments").join(message),
        inside: format!("{part}.emlxpart"),
        part: Some(part.to_owned()),
        encoded: true,
    })
}

/// Whether `c` begins with a digit and has nothing but digits and the characters of `extra`.
fn digits(c: &str, extra: &str) -> bool {
    c.starts_with(|c: char| c.is_ascii_digit())
        && c.chars().all(|c| c.is_ascii_digit() || extra.contains(c))
}

/// The directory `.../Attachments/<message>` a file is stored in, if it is one of a message's parts. A mail attached
/// to a mail may be an `.emlx` file too, but it is no message of the mailbox.
fn attachments_of(root: &Path, file: &Path) -> Option<PathBuf> {
    let inside: Vec<_> = file.strip_prefix(root).ok()?.iter().collect();
    let is_dir = |at: usize| {
        let number = inside[at + 1].to_string_lossy();
        if inside[at] != "Attachments" || !digits(&number, "") {
            return false;
        }
        // Everything below a part's directory (`2`, `1.2`) belongs to the part, an attached mailbox included. Without
        // one, a mailbox below means that this is no storage but a mailbox called `Attachments`.
        digits(&inside[at + 2].to_string_lossy(), ".")
            || !inside[at + 2..]
                .iter()
                .any(|c| c.to_string_lossy().ends_with(".mbox"))
    };
    let at = (0..inside.len().saturating_sub(2)).find(|at| is_dir(*at))?;
    Some(root.join(inside[..at + 2].iter().collect::<PathBuf>()))
}

/// What the Mac's Finder leaves in a directory; it is copied, but it is no part of a message. A `._` file is one only
/// with the signature of AppleDouble, for an attachment may have such a name too.
fn is_finder_file(path: &Path) -> bool {
    const APPLE_DOUBLE: [u8; 4] = [0x00, 0x05, 0x16, 0x07];
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if !name.starts_with("._") {
        return name == ".DS_Store";
    }
    let mut start = [0; 4];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut start))
        .is_ok_and(|()| start == APPLE_DOUBLE)
}

/// The header Apple Mail leaves in a part it took out.
const TAKEN_OUT: &str = "X-Apple-Content-Length";

/// How incomplete the text of a partial message is, for sorting: 2 without a proper end, else 1, and how many parts
/// are empty or marked as taken out.
fn text_gaps(raw: &[u8]) -> (u8, usize) {
    let parts = mime::parts(raw);
    let gaps = parts
        .parts
        .iter()
        .filter(|p| p.empty || mime::first_value(&p.header, TAKEN_OUT).is_some())
        .count();
    (if parts.closed { 1 } else { 2 }, gaps.max(marks(raw)))
}

/// How many lines of the message begin with the header Apple Mail leaves in a part it took out.
fn marks(raw: &[u8]) -> usize {
    raw.split(|b| *b == b'\n')
        .filter_map(|line| line.get(..TAKEN_OUT.len()))
        .filter(|start| start.eq_ignore_ascii_case(TAKEN_OUT.as_bytes()))
        .count()
}

/// Whether the header of a part calls it an attachment or gives it a file name.
fn is_named_file(header: &[u8]) -> bool {
    let value = |name| {
        mime::first_value(header, name)
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    let disposition = value("Content-Disposition");
    let has = |text: &str, parameter: &str| {
        text.split(';')
            .skip(1)
            .any(|p| p.trim_start().starts_with(parameter))
    };
    disposition.trim_start().starts_with("attachment")
        || has(&disposition, "filename")
        || has(&value("Content-Type"), "name")
}

/// What the size of a file says beside the length the header gives.
#[derive(Debug, PartialEq, Eq)]
enum Size {
    Fits,
    /// Smaller than a usual encoding of that length holds.
    Doubtful,
    CutShort,
}

/// The length in the header is the encoded one. Only `binary` is stored as it is and can prove a file cut short; the
/// other encodings raise a doubt: base64 holds 0.72 of its length or more in lines of 60 characters and up (shorter
/// ones are allowed), unencoded text can shrink with its line ends or character set, so only half is asked of it.
/// Quoted-printable has no fixed ratio and is not judged.
fn judge_size(size: u64, length: u64, header: &[u8]) -> Size {
    let encoding = mime::first_value(header, "Content-Transfer-Encoding")
        .map_or_else(|| "7bit".to_owned(), |e| e.trim().to_ascii_lowercase());
    // The 4 bytes stand for the padding and the end of the last line.
    let below = |percent: u128| (u128::from(size) + 4) * 100 < u128::from(length) * percent;
    match encoding.as_str() {
        "binary" if size < length => Size::CutShort,
        "base64" if below(72) => Size::Doubtful,
        "7bit" | "8bit" if below(50) => Size::Doubtful,
        _ => Size::Fits,
    }
}

/// What became of the files of one message.
#[derive(Default)]
struct Copies {
    /// For each part number the size of the smallest copy: with several files it is not known which is the part, so
    /// each of them has to pass.
    smallest: BTreeMap<String, u64>,
    /// The same for files still in the transfer encoding, which have the length the header gives.
    encoded: BTreeMap<String, u64>,
    /// The part numbers of files that could not be copied; the files are named in the report.
    failed: BTreeSet<String>,
    copied: usize,
    failures: usize,
}

/// Copies files of one message (see [`part_file`]).
fn copy_parts(root: &Path, message: &str, files: &[PathBuf], sink: &mut Sink) -> Copies {
    let mut out = Copies::default();
    for file in files {
        let rel = relative(root, file);
        let Some(PartFile {
            inside,
            part,
            encoded,
            ..
        }) = part_file(root, file)
        else {
            continue;
        };
        let part = part.filter(|_| !is_finder_file(file));
        let wanted = safe_name(&format!("{message}/{inside}"));
        match sink.offer_attachment(file, &rel, &wanted) {
            Ok(size) => {
                out.copied += 1;
                if let Some(part) = part {
                    let sizes = if encoded {
                        &mut out.encoded
                    } else {
                        &mut out.smallest
                    };
                    let smallest = sizes.entry(part).or_insert(size);
                    *smallest = size.min(*smallest);
                }
            }
            Err(e) => {
                sink.note_attachment_unreadable(format!("{rel}: could not be copied: {e}"));
                out.failures += 1;
                out.failed.extend(part);
            }
        }
    }
    out
}

/// Copies the parts Apple Mail keeps beside a partial message and names each part that is not there. Counting files
/// would not do: two files of one part would hide a missing one. `bad` is the message's directory of parts and all
/// paths of the account that could not be read.
fn parts_beside(
    root: &Path,
    name: &str,
    raw: &[u8],
    files: &[PathBuf],
    bad: Option<(&Path, &[PathBuf])>,
    sink: &mut Sink,
) {
    let on_disk = copy_parts(root, name, files, sink);
    let unread = |place: &Path| {
        bad.is_some_and(|(_, bad)| {
            bad.iter()
                .any(|b| place.starts_with(b) || b.starts_with(place))
        })
    };
    let parts = mime::parts(raw);
    let read = bad.is_some_and(|(dir, _)| !unread(dir)) && on_disk.failures == 0;
    let (mut marked, mut whole) = (0, parts.closed && read);
    for part in &parts.parts {
        let Some(length) = mime::first_value(&part.header, TAKEN_OUT) else {
            // A part need not be marked: one that is empty here may lie in a file all the same.
            let file = on_disk
                .smallest
                .get(&part.number)
                .max(on_disk.encoded.get(&part.number));
            let failed = on_disk.failed.contains(&part.number);
            if part.empty && !failed && file.is_none_or(|size| *size == 0) {
                whole = false;
                if is_named_file(&part.header) {
                    sink.note_attachment_unreadable(format!(
                        "{name}: part {} ({}) is an attachment without content",
                        part.number, part.media_type
                    ));
                } else {
                    // Probably empty from the start: an accepted invitation has no text.
                    sink.note_on_partial(format!(
                        "{name}: part {} ({}) is empty",
                        part.number, part.media_type
                    ));
                }
            }
            continue;
        };
        marked += 1;
        let length = length.trim().parse::<u64>().ok();
        if length.is_none() {
            sink.note_on_partial(format!(
                "{name}: part {} ({}) has no readable length, its size is not checked",
                part.number, part.media_type
            ));
        }
        let encoded = on_disk.encoded.get(&part.number);
        let fault = match on_disk.smallest.get(&part.number).or(encoded) {
            None if on_disk.failed.contains(&part.number) => continue,
            None if bad.is_some_and(|(dir, _)| unread(&dir.join(&part.number))) => {
                "could not be checked, its directory cannot be read"
            }
            None => "is not on the disk",
            Some(0) if length != Some(0) => "is an empty file on the disk",
            Some(size)
                if encoded == Some(size)
                    && length.is_some_and(|l| *size < l)
                    && mime::first_value(&part.header, "Content-Transfer-Encoding")
                        .is_some_and(|e| e.trim().eq_ignore_ascii_case("binary")) =>
            {
                "is cut short on the disk"
            }
            Some(size) if encoded == Some(size) => {
                // The line ends may differ from those that were counted.
                if u128::from(*size) * 100 < u128::from(length.unwrap_or(0)) * 95 {
                    sink.note_on_partial(format!(
                        "{name}: part {} ({}) is smaller than its encoded length",
                        part.number, part.media_type
                    ));
                }
                continue;
            }
            Some(size) => match judge_size(*size, length.unwrap_or(0), &part.header) {
                Size::Fits => continue,
                Size::CutShort => "is cut short on the disk",
                Size::Doubtful => {
                    sink.note_on_partial(format!(
                        "{name}: part {} ({}) is smaller than its encoded length suggests",
                        part.number, part.media_type
                    ));
                    continue;
                }
            },
        };
        sink.note_attachment_unreadable(format!(
            "{name}: part {} ({}) {fault}",
            part.number, part.media_type
        ));
    }
    if !parts.closed {
        sink.note_attachment_unreadable(format!(
            "{name}: the message has no proper end, more may be missing"
        ));
    }
    // The safety net for a message whose structure was read wrongly: every mark has to belong to a part. A text that
    // merely quotes the header ends here too, so this is a note.
    let marks = marks(raw);
    if marks > marked {
        whole = false;
        sink.note_on_partial(format!(
            "{name}: {marks} lines mark a part as taken out, but only {marked} belong to a known part"
        ));
    }
    sink.note_partial(marked == 0 && whole);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_size_of_a_file_is_judged_by_its_encoding() {
        let judge = |size, length, encoding: &str| {
            let header = format!("Content-Transfer-Encoding: {encoding}\n");
            judge_size(size, length, header.as_bytes())
        };
        // 57 bytes a line of 76 characters, with one or two characters of line end
        assert_eq!(judge(57_000, 77000, "Base64"), Size::Fits);
        assert_eq!(judge(57_000, 78000, "base64"), Size::Fits);
        assert_eq!(judge(1, 6, "base64"), Size::Fits);
        // whole, in lines of 24 and of 4 characters
        assert_eq!(judge(24_000, 34668, "base64"), Size::Doubtful);
        assert_eq!(judge(3000, 6000, "base64"), Size::Doubtful);
        assert_eq!(judge(40_000, 78000, "base64"), Size::Doubtful);
        assert_eq!(judge(1, 196, "base64"), Size::Doubtful);
        assert_eq!(judge(1, 64, "binary"), Size::CutShort);
        assert_eq!(judge(1, 9000, "binary (as sent)"), Size::CutShort);
        assert_eq!(judge(64, 64, "binary"), Size::Fits);
        assert_eq!(judge(40_000, 78000, "8bit"), Size::Fits);
        assert_eq!(judge(1, 78000, "8bit"), Size::Doubtful);
        assert_eq!(judge_size(1, 78000, b""), Size::Doubtful);
        assert_eq!(judge(1, 78000, "quoted-printable"), Size::Fits);
    }

    #[test]
    fn the_message_is_the_announced_number_of_bytes() {
        let msg = b"From: a@example.org\nSubject: x\n\nbody\n";
        let mut file = format!("{}\n", msg.len()).into_bytes();
        file.extend_from_slice(msg);
        file.extend_from_slice(b"<?xml version=\"1.0\"?><plist></plist>");
        assert_eq!(parse_emlx(&file), Some(&msg[..]));
    }

    #[test]
    fn a_file_that_is_not_an_emlx_gives_nothing() {
        assert_eq!(parse_emlx(b""), None);
        assert_eq!(parse_emlx(b"hello\nworld"), None);
        assert_eq!(
            parse_emlx(b"100\nshort"),
            None,
            "fewer bytes than announced"
        );
    }
}
