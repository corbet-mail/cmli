// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! An Outlook `.pst` file, read with Microsoft's `outlook-pst` crate (MIT).
//!
//! A PST does not store a message as RFC 822 text. It stores properties: the transport headers as
//! received, the plain and HTML bodies separately, and attachments as their own objects. The MIME
//! structure the stored body once had is gone, so every message is rebuilt: the transport headers
//! without `Content-Type`, `Content-Transfer-Encoding` and `MIME-Version`, then new MIME headers
//! for a plain-text, HTML, or multipart message in UTF-8, then the bodies and the attachments.
//! A message without transport headers (a draft, sent mail) gets its `From`, `To`, `Cc`, `Bcc`,
//! `Subject`, `Date` and `Message-ID` from the properties instead. Every rebuilt message carries
//! `X-Cmli-Rebuilt: pst`.
//!
//! Attachments are read with the crate's own readers (`UnicodeAttachment::read` /
//! `AnsiAttachment::read`), which need the concrete message type, so messages are opened with
//! `UnicodeMessage::read` / `AnsiMessage::read` through a small private trait ([`Kind`]) and the
//! folder walk is written once. An attachment that cannot be read is never written as an empty
//! file: a `text/plain` part says so instead, and the caller names it in the report. A message
//! inside a message is not opened, because outlook-pst 1.2.0 locks the file twice there and waits
//! for ever; it is named instead. (A file damaged so that only the attachment itself, not the
//! attachment table, says it is a message would still make the run hang; nothing is lost by that.)
//!
//! Nothing from a property value can inject a header: every header value loses all control
//! characters, non-ASCII text becomes an encoded word (RFC 2047), and a display name with special
//! characters is written as a quoted string. String8 properties and the HTML body are decoded with
//! the code pages the message names (`PidTagMessageCodepage`, `PidTagInternetCodepage`).
//!
//! The crate works on both Unicode and ANSI files. A damaged message is named by folder and row
//! number and skipped; a panic inside the crate is caught around the open calls, the tables, each
//! message and each attachment, and reported the same way.

use super::{Item, Sink};
use crate::dates;
use crate::error::{Error, Result};
use base64::Engine as _;
use outlook_pst::AnsiPstFile;
use outlook_pst::UnicodePstFile;
use outlook_pst::ltp::prop_context::PropertyValue;
use outlook_pst::ltp::table_context::{TableContext, TableRowColumnValue, TableRowData};
use outlook_pst::messaging::attachment::{
    AnsiAttachment, Attachment, AttachmentData, AttachmentProperties, UnicodeAttachment,
};
use outlook_pst::messaging::folder::Folder;
use outlook_pst::messaging::message::{AnsiMessage, Message, MessageProperties, UnicodeMessage};
use outlook_pst::messaging::store::{AnsiStore, EntryId, Store, UnicodeStore};
use outlook_pst::ndb::node_id::NodeId;
use std::collections::HashSet;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::rc::Rc;

/// One attachment as the rebuild needs it: a name, a MIME type, and the bytes. An attachment that could not be read
/// carries `unreadable = Some(reason)` and no bytes; it is written as a text part saying so, never
/// as an empty file.
#[derive(Debug, Clone, Default)]
pub struct AttachmentPart {
    pub name: String,
    pub mime: String,
    pub content_id: Option<String>,
    pub bytes: Vec<u8>,
    pub unreadable: Option<String>,
}

/// Everything about one message that the rebuild takes from plain values, so the MIME part can be
/// built and tested without a PST file.
#[derive(Debug, Default)]
pub struct RebuildInput {
    /// The transport headers as stored, without their terminating blank line.
    pub transport_headers: Option<String>,
    /// From the properties, used only when there are no transport headers (or to fill gaps).
    pub from: Option<String>,
    pub sender: Option<String>,
    pub bcc: Option<String>,
    /// An Exchange (`/o=...`) address of the sender, kept as a value, not as a mailbox.
    pub exchange_from: Option<String>,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub subject: Option<String>,
    /// Seconds since the Unix epoch (UTC), from the message's delivery or client time.
    pub date_epoch: Option<i64>,
    pub message_id: Option<String>,
    pub plain: Option<String>,
    pub html: Option<String>,
    /// `PidTagRtfCompressed` bytes, kept when a message has neither plain nor HTML body.
    pub rtf: Option<Vec<u8>>,
    pub attachments: Vec<AttachmentPart>,
}

/// PidTag properties the rebuild reads.
const PID_TRANSPORT_HEADERS: u16 = 0x007D;
const PID_BODY: u16 = 0x1000;
const PID_HTML: u16 = 0x1013;
const PID_RTF_COMPRESSED: u16 = 0x1009;
const PID_SUBJECT: u16 = 0x0037;
const PID_CLIENT_SUBMIT_TIME: u16 = 0x0039;
const PID_MESSAGE_DELIVERY_TIME: u16 = 0x0E06;
const PID_MESSAGE_ID: u16 = 0x1035;
const PID_MESSAGE_CODEPAGE: u16 = 0x3FFD;
const PID_INTERNET_CODEPAGE: u16 = 0x3FDE;
const PID_DISPLAY_TO: u16 = 0x0E04;
const PID_DISPLAY_CC: u16 = 0x0E03;
const PID_DISPLAY_BCC: u16 = 0x0E02;
const PID_ENTRY_ID: u16 = 0x0FFF;
// Sender and the person sending in their behalf ("sent representing").
const PID_SENDER_NAME: u16 = 0x0C1A;
const PID_SENDER_SMTP: u16 = 0x5D01;
const PID_SENDER_EMAIL: u16 = 0x0C1F;
const PID_SENDER_TYPE: u16 = 0x0C1E;
const PID_SENT_REP_NAME: u16 = 0x0042;
const PID_SENT_REP_SMTP: u16 = 0x5D02;
const PID_SENT_REP_EMAIL: u16 = 0x0065;
const PID_SENT_REP_TYPE: u16 = 0x0064;
// Recipient table rows.
const PID_RECIPIENT_TYPE: u16 = 0x0C15;
const PID_RECIPIENT_SMTP: u16 = 0x39FE;
const PID_RECIPIENT_DISPLAY: u16 = 0x3001;
const PID_RECIPIENT_EMAIL: u16 = 0x3003;
const PID_RECIPIENT_EMAIL_TYPE: u16 = 0x3002;
// Attachment rows and properties.
const PID_ATTACH_LONG_FILENAME: u16 = 0x3707;
const PID_ATTACH_FILENAME: u16 = 0x3704;
const PID_ATTACH_MIME_TAG: u16 = 0x370E;
const PID_ATTACH_CONTENT_ID: u16 = 0x3712;
const PID_ATTACH_METHOD: u16 = 0x3705;

/// `PidTagAttachMethod` of a message inside a message.
const METHOD_EMBEDDED: i32 = 5;
const EMBEDDED: &str = "it is a message inside this message, which the PST library cannot open";
/// Folders deeper than this are reported, not read: a damaged file can chain them without end.
const MAX_DEPTH: usize = 256;

/// The concrete store and message types of one PST kind. The folder walk is generic over this
/// trait, so it is written once; only opening a message and reading one of its attachments (which
/// need the concrete message) differ between Unicode and ANSI files.
trait Kind: Sized {
    type Store: Store + 'static;
    type Message: Message;
    fn open_message(store: &Rc<Self::Store>, entry: &EntryId) -> io::Result<Rc<Self::Message>>;
    fn read_attachment(message: Rc<Self::Message>, node: NodeId) -> io::Result<Rc<dyn Attachment>>;
}

struct UnicodeKind;
struct AnsiKind;

impl Kind for UnicodeKind {
    type Store = UnicodeStore;
    type Message = UnicodeMessage;
    fn open_message(store: &Rc<UnicodeStore>, entry: &EntryId) -> io::Result<Rc<UnicodeMessage>> {
        UnicodeMessage::read(store.clone(), entry, None)
    }
    fn read_attachment(
        message: Rc<UnicodeMessage>,
        node: NodeId,
    ) -> io::Result<Rc<dyn Attachment>> {
        let att = UnicodeAttachment::read(message, node, None)?;
        Ok(att as Rc<dyn Attachment>)
    }
}

impl Kind for AnsiKind {
    type Store = AnsiStore;
    type Message = AnsiMessage;
    fn open_message(store: &Rc<AnsiStore>, entry: &EntryId) -> io::Result<Rc<AnsiMessage>> {
        AnsiMessage::read(store.clone(), entry, None)
    }
    fn read_attachment(message: Rc<AnsiMessage>, node: NodeId) -> io::Result<Rc<dyn Attachment>> {
        let att = AnsiAttachment::read(message, node, None)?;
        Ok(att as Rc<dyn Attachment>)
    }
}

/// Reads every folder and message of one PST file into the sink. Both Unicode and ANSI files are
/// tried; opening the wrong kind fails on the header, so the order only decides which error is
/// reported when neither works.
pub fn run(path: &Path, sink: &mut Sink) -> Result<()> {
    if !path.is_file() {
        return Err(Error::Config(format!("{} is not a file", path.display())));
    }
    if let Ok(Ok(pst)) = catch_unwind(AssertUnwindSafe(|| UnicodePstFile::open(path))) {
        let store = match catch_unwind(AssertUnwindSafe(|| UnicodeStore::read(Rc::new(pst)))) {
            Ok(Ok(store)) => store,
            Ok(Err(e)) => return Err(open_error(path, &e.to_string())),
            Err(_) => return Err(panic_error(path)),
        };
        return walk_store::<UnicodeKind>(path, store, sink);
    }
    match catch_unwind(AssertUnwindSafe(|| AnsiPstFile::open(path))) {
        Ok(Ok(pst)) => {
            let store = match catch_unwind(AssertUnwindSafe(|| AnsiStore::read(Rc::new(pst)))) {
                Ok(Ok(store)) => store,
                Ok(Err(e)) => return Err(open_error(path, &e.to_string())),
                Err(_) => return Err(panic_error(path)),
            };
            walk_store::<AnsiKind>(path, store, sink)
        }
        Ok(Err(e)) => Err(Error::Io(format!(
            "{} could not be opened as a PST file: {e}",
            path.display()
        ))),
        Err(_) => Err(panic_error(path)),
    }
}

fn open_error(path: &Path, what: &str) -> Error {
    Error::Io(format!(
        "{} could not be opened as a PST file: {what}",
        path.display()
    ))
}

fn panic_error(path: &Path) -> Error {
    Error::Io(format!(
        "{} could not be opened as a PST file (the reader panicked)",
        path.display()
    ))
}

fn walk_store<K: Kind>(path: &Path, store: Rc<K::Store>, sink: &mut Sink) -> Result<()> {
    let root = match catch_unwind(AssertUnwindSafe(|| {
        store.properties().ipm_sub_tree_entry_id()
    })) {
        Ok(Ok(entry)) => entry,
        Ok(Err(e)) => {
            return Err(Error::Io(format!(
                "{} has no message folders: {e}",
                path.display()
            )));
        }
        Err(_) => {
            return Err(Error::Io(format!(
                "{} has no message folders (the reader panicked)",
                path.display()
            )));
        }
    };
    let mut seen: HashSet<u32> = HashSet::new();
    walk_folder::<K>(&store, &root, String::new(), sink, &mut seen, 0)
}

fn dyn_store<K: Kind>(store: &Rc<K::Store>) -> Rc<dyn Store>
where
    K::Store: 'static,
{
    store.clone()
}

fn walk_folder<K: Kind>(
    store: &Rc<K::Store>,
    entry: &EntryId,
    prefix: String,
    sink: &mut Sink,
    seen: &mut HashSet<u32>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_DEPTH {
        sink.unreadable(format!("{prefix}: more than {MAX_DEPTH} folders deep"));
        return Ok(());
    }
    let node = u32::from(entry.node_id());
    if !seen.insert(node) {
        return Ok(()); // a folder that points back at itself: read it once
    }
    let dstore: Rc<dyn Store> = dyn_store::<K>(store);
    let folder = match catch_unwind(AssertUnwindSafe(|| dstore.open_folder(entry))) {
        Ok(Ok(f)) => f,
        Ok(Err(_)) | Err(_) => {
            sink.unreadable(if prefix.is_empty() {
                format!("folder {node}")
            } else {
                prefix.clone()
            });
            return Ok(());
        }
    };
    let folder_name = folder_name(&folder);
    let here = if prefix.is_empty() {
        folder_name
    } else {
        format!("{prefix}/{folder_name}")
    };
    // Subfolders, depth first. Entry ids are collected first (a panic in the table or in a row
    // costs only that folder entry), recursing into a folder while holding this table would only
    // re-read the same file.
    let mut subfolders: Vec<EntryId> = Vec::new();
    let dstore_ref: &dyn Store = dstore.as_ref();
    let hierarchy = match catch_unwind(AssertUnwindSafe(|| folder.hierarchy_table().cloned())) {
        Ok(table) => table,
        Err(_) => {
            sink.unreadable(format!("{here}/folder table"));
            None
        }
    };
    if hierarchy.is_none() && folder.properties().has_sub_folders().unwrap_or(false) {
        sink.unreadable(format!("{here}/folder table"));
    }
    if let Ok(entries) =
        folder_rows::<EntryId>(hierarchy.as_ref(), dstore_ref, &here, sink, |s, t, r| {
            row_entry_id(s, t, r)
        })
    {
        subfolders.extend(entries);
    }
    for child in &subfolders {
        walk_folder::<K>(store, child, here.clone(), sink, seen, depth + 1)?;
    }
    // Messages of this folder, in table order, keeping each row's number even when an earlier
    // row could not be read.
    let contents = match catch_unwind(AssertUnwindSafe(|| folder.contents_table().cloned())) {
        Ok(table) => table,
        Err(_) => {
            sink.unreadable(here.clone());
            None
        }
    };
    let numbered: Vec<(usize, Option<EntryId>)> = match catch_unwind(AssertUnwindSafe(|| {
        collect_numbered(contents.as_deref(), dstore_ref)
    })) {
        Ok(v) => v,
        Err(_) => {
            sink.unreadable(here.clone());
            Vec::new()
        }
    };
    // The library gives no table both when there is none and when it is damaged; the folder's own
    // count tells the two apart.
    let expected = folder.properties().content_count().unwrap_or(0).max(0) as usize;
    if numbered.len() < expected {
        sink.unreadable(format!(
            "{here}: {} of {expected} messages are not in the folder's table",
            expected - numbered.len()
        ));
    }
    for (number, entry) in &numbered {
        match entry {
            Some(entry) => offer_message::<K>(store, entry, &here, *number, sink),
            None => sink.unreadable(format!("{here}/{number}")),
        }
    }
    Ok(())
}

/// The rows of a hierarchy table as entry ids, with a panic in the table costing only this folder.
fn folder_rows<T>(
    table: Option<&Rc<dyn TableContext>>,
    store: &dyn Store,
    here: &str,
    sink: &mut Sink,
    mut make: impl FnMut(&dyn Store, &dyn TableContext, &TableRowData) -> Option<T>,
) -> std::result::Result<Vec<T>, ()>
where
    T: Sized,
{
    let Some(table) = table else {
        return Ok(Vec::new());
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut out: Vec<T> = Vec::new();
        for row in table.rows_matrix() {
            match make(store, table.as_ref(), row) {
                Some(v) => out.push(v),
                None => sink.unreadable(format!("{here}/folder {}", u32::from(row.id()))),
            }
        }
        out
    }));
    // The closure above borrows `sink` mutably, which catch_unwind needs; a panic is reported here.
    match result {
        Ok(v) => Ok(v),
        Err(_) => {
            sink.unreadable(format!("{here}/folder table"));
            Err(())
        }
    }
}

fn collect_numbered(
    table: Option<&dyn TableContext>,
    store: &dyn Store,
) -> Vec<(usize, Option<EntryId>)> {
    let Some(table) = table else {
        return Vec::new();
    };
    table
        .rows_matrix()
        .enumerate()
        .map(|(index, row)| (index + 1, row_entry_id(store, table, row)))
        .collect()
}

fn folder_name(folder: &Rc<dyn Folder>) -> String {
    if let Some(value) = folder.properties().get(PID_RECIPIENT_DISPLAY)
        && let Some(s) = string_value(value, None)
    {
        let s = s.trim().trim_end_matches('\0').trim();
        if !s.is_empty() {
            return s
                .chars()
                .map(|c| if c == '/' || c == '\\' { '_' } else { c })
                .collect();
        }
    }
    folder
        .properties()
        .display_name()
        .unwrap_or_else(|_| "unknown".to_owned())
}

/// The EntryID of one table row: the row's `PidTagEntryId` column when the table carries it,
/// else the row id itself, which in a PST table is the node's id.
fn row_entry_id(
    store: &dyn Store,
    table: &dyn TableContext,
    row: &TableRowData,
) -> Option<EntryId> {
    if let Ok(values) = row.columns(table.context()) {
        for (column, value) in table.context().columns().iter().zip(values.iter()) {
            if column.prop_id() == PID_ENTRY_ID
                && let Some(value) = value
                && let Ok(v) = table.read_column(value, column.prop_type())
            {
                match v {
                    PropertyValue::Binary(buffer) => {
                        if let Ok(entry) = EntryId::try_from(buffer.buffer()) {
                            return Some(entry);
                        }
                    }
                    PropertyValue::Object(object) => {
                        return store.properties().make_entry_id(object.node()).ok();
                    }
                    _ => {}
                }
            }
        }
    }
    store
        .properties()
        .make_entry_id(NodeId::from(u32::from(row.id())))
        .ok()
}

fn offer_message<K: Kind>(
    store: &Rc<K::Store>,
    entry: &EntryId,
    folder: &str,
    number: usize,
    sink: &mut Sink,
) {
    let what = format!("{folder}/{number}");
    let message = match catch_unwind(AssertUnwindSafe(|| K::open_message(store, entry))) {
        Ok(Ok(m)) => m,
        Ok(Err(_)) | Err(_) => {
            sink.unreadable(what);
            return;
        }
    };
    let built = catch_unwind(AssertUnwindSafe(|| rebuild_input_concrete::<K>(&message)));
    let input = match built {
        Ok(Some(input)) => input,
        Ok(None) | Err(_) => {
            sink.unreadable(what);
            return;
        }
    };
    let (raw, unreadable_names) = rebuild_with_notes(&input);
    for name in &unreadable_names {
        sink.note_attachment_unreadable(format!("{what}: {name}"));
    }
    if let Err(e) = sink.offer(Item {
        folder: folder.to_owned(),
        name: number.to_string(),
        raw,
    }) {
        eprintln!("cmli: {what}: {e}");
        sink.unreadable(what);
    }
}

/// The rebuild input of a concrete message, with its attachments read by the crate's own reader.
fn rebuild_input_concrete<K: Kind>(message: &Rc<K::Message>) -> Option<RebuildInput> {
    let props = message.properties();
    let cp = codepage_prop(props, PID_MESSAGE_CODEPAGE);
    let recipients = recipient_lists(table_of(|| message.recipient_table()), cp);
    let attachments = attachments_of_concrete::<K>(message.clone(), cp);
    build_input(props, recipients, attachments)
}

fn table_of<'a, F>(get: F) -> Option<Rc<dyn TableContext>>
where
    F: FnOnce() -> Option<&'a Rc<dyn TableContext>>,
{
    match catch_unwind(AssertUnwindSafe(get)) {
        Ok(Some(table)) => Some(table.clone()),
        _ => None,
    }
}

type Recipients = (Option<String>, Option<String>, Option<String>, bool);

fn build_input(
    props: &MessageProperties,
    recipients: Recipients,
    attachments: Vec<AttachmentPart>,
) -> Option<RebuildInput> {
    let cp = codepage_prop(props, PID_MESSAGE_CODEPAGE);
    let (table_to, table_cc, table_bcc, table_any) = recipients;
    let (to, cc, bcc) = if table_any {
        (table_to, table_cc, table_bcc)
    } else {
        (
            display_prop(props, PID_DISPLAY_TO, cp),
            display_prop(props, PID_DISPLAY_CC, cp),
            display_prop(props, PID_DISPLAY_BCC, cp),
        )
    };
    let (from, sender, exchange_from) = sender_headers(props, cp);
    let input = RebuildInput {
        transport_headers: string_prop(props, PID_TRANSPORT_HEADERS, cp)
            .filter(|s| !s.trim().is_empty()),
        from,
        sender,
        bcc,
        exchange_from,
        to,
        cc,
        subject: string_prop(props, PID_SUBJECT, cp).map(|s| strip_subject_prefix(&s)),
        date_epoch: time_prop(props, PID_CLIENT_SUBMIT_TIME)
            .or_else(|| time_prop(props, PID_MESSAGE_DELIVERY_TIME)),
        message_id: string_prop(props, PID_MESSAGE_ID, cp),
        plain: string_prop(props, PID_BODY, cp).filter(|s| !s.is_empty()),
        html: html_prop(props, cp).filter(|s| !s.is_empty()),
        rtf: binary_prop(props, PID_RTF_COMPRESSED).filter(|b| !b.is_empty()),
        attachments,
    };
    if input.transport_headers.is_none()
        && input.from.is_none()
        && input.to.is_none()
        && input.cc.is_none()
        && input.bcc.is_none()
        && input.subject.is_none()
        && input.plain.is_none()
        && input.html.is_none()
        && input.rtf.is_none()
        && input.attachments.is_empty()
    {
        return None;
    }
    Some(input)
}

/// One person from the sender properties: a display name, an SMTP address when there is one, and
/// an Exchange address when the address is not an SMTP address at all.
#[derive(Clone, Debug, Default)]
struct Person {
    name: Option<String>,
    addr: Option<String>,
    exchange: Option<String>,
}

impl Person {
    fn present(&self) -> bool {
        self.name.is_some() || self.addr.is_some() || self.exchange.is_some()
    }
    fn mailbox(&self) -> Option<String> {
        mailbox_value(self.name.as_deref(), self.addr.as_deref()).or_else(|| self.name.clone())
    }
}

fn person(
    props: &MessageProperties,
    cp: Option<i32>,
    name_pid: u16,
    smtp_pid: u16,
    email_pid: u16,
    type_pid: u16,
) -> Person {
    let name = string_prop(props, name_pid, cp).filter(|s| !s.trim().is_empty());
    let mut out = Person {
        name,
        addr: None,
        exchange: None,
    };
    if let Some(smtp) = string_prop(props, smtp_pid, cp) {
        let smtp = smtp.trim();
        if smtp.starts_with('/') {
            out.exchange = Some(smtp.to_owned());
            return out;
        }
        if smtp.contains('@') && !smtp.chars().any(char::is_whitespace) {
            out.addr = Some(smtp.to_owned());
            return out;
        }
    }
    if let Some(email) = string_prop(props, email_pid, cp) {
        let email = email.trim();
        let kind = string_prop(props, type_pid, cp).unwrap_or_default();
        if kind.eq_ignore_ascii_case("EX") || email.starts_with('/') {
            if !email.is_empty() {
                out.exchange = Some(email.to_owned());
            }
        } else if kind.eq_ignore_ascii_case("SMTP") && email.contains('@') {
            out.addr = Some(email.to_owned());
        }
    }
    out
}

fn sender_headers(
    props: &MessageProperties,
    cp: Option<i32>,
) -> (Option<String>, Option<String>, Option<String>) {
    let representing = person(
        props,
        cp,
        PID_SENT_REP_NAME,
        PID_SENT_REP_SMTP,
        PID_SENT_REP_EMAIL,
        PID_SENT_REP_TYPE,
    );
    let sender = person(
        props,
        cp,
        PID_SENDER_NAME,
        PID_SENDER_SMTP,
        PID_SENDER_EMAIL,
        PID_SENDER_TYPE,
    );
    // From is the person sending in the sender's behalf when that person has an SMTP address,
    // else the sender. A name without an address is used when neither has one.
    let chosen = if representing.addr.is_some() {
        &representing
    } else if sender.addr.is_some() {
        &sender
    } else if representing.present() {
        &representing
    } else {
        &sender
    };
    let from = chosen.mailbox();
    let sender_header = if sender.present()
        && representing.present()
        && sender.mailbox().is_some()
        && !same_mailbox(sender.mailbox().as_deref(), from.as_deref())
    {
        sender.mailbox()
    } else {
        None
    };
    let mut exchanges: Vec<String> = Vec::new();
    for value in [
        chosen.exchange.as_deref(),
        if sender_header.is_some() {
            sender.exchange.as_deref()
        } else {
            None
        },
    ]
    .into_iter()
    .flatten()
    {
        if !exchanges.iter().any(|e| e == value) {
            exchanges.push(value.to_owned());
        }
    }
    let exchange_from = if exchanges.is_empty() {
        None
    } else {
        Some(exchanges.join(", "))
    };
    (from, sender_header, exchange_from)
}

fn same_mailbox(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// `Name <address>`, `address`, or `Name`, from the parts a property pair gives.
fn mailbox_value(name: Option<&str>, addr: Option<&str>) -> Option<String> {
    let name = name.map(str::trim).filter(|s| !s.is_empty());
    let addr = addr.map(str::trim).filter(|s| !s.is_empty());
    match (name, addr) {
        (Some(name), Some(addr)) if name != addr => {
            // Quoted as soon as it could be taken for structure when the list is read again.
            if name.contains([',', ';', '<', '>', '@', '"', '\\']) {
                Some(format!("\"{}\" <{addr}>", escape_quoted(name)))
            } else {
                Some(format!("{name} <{addr}>"))
            }
        }
        (_, Some(addr)) => Some(addr.to_owned()),
        (Some(name), None) => Some(name.to_owned()),
        (None, None) => None,
    }
}

fn display_prop(props: &MessageProperties, pid: u16, cp: Option<i32>) -> Option<String> {
    display_names(&string_prop(props, pid, cp)?)
}

/// The display properties list names, separated by semicolons.
fn display_names(text: &str) -> Option<String> {
    let names: Vec<String> = text
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.contains('@') && !s.contains([' ', ',', '"', '<']) {
                s.to_owned()
            } else {
                format!("\"{}\"", escape_quoted(s))
            }
        })
        .collect();
    (!names.is_empty()).then(|| names.join(", "))
}

/// The recipient table first: one mailbox per row (display name plus SMTP address). The last
/// field of the result says whether the table held anyone at all; only then do the display
/// properties count. Bcc rows (type 3) are kept, because sent mail loses the fact otherwise.
fn recipient_lists(table: Option<Rc<dyn TableContext>>, cp: Option<i32>) -> Recipients {
    let Some(table) = table else {
        return (None, None, None, false);
    };
    let parsed = catch_unwind(AssertUnwindSafe(|| {
        let mut to: Vec<String> = Vec::new();
        let mut cc: Vec<String> = Vec::new();
        let mut bcc: Vec<String> = Vec::new();
        let table_ref: &dyn TableContext = table.as_ref();
        for row in table.rows_matrix() {
            if let Some(label) = recipient_label(table_ref, row, cp) {
                let kind = row_int(table_ref, row, PID_RECIPIENT_TYPE).unwrap_or(1);
                match kind {
                    2 => cc.push(label),
                    3 => bcc.push(label),
                    _ => to.push(label),
                }
            }
        }
        (to, cc, bcc)
    }));
    let (to, cc, bcc) = match parsed {
        Ok(v) => v,
        Err(_) => return (None, None, None, false),
    };
    let any = !to.is_empty() || !cc.is_empty() || !bcc.is_empty();
    let join = |list: Vec<String>| {
        if list.is_empty() {
            None
        } else {
            Some(list.join(", "))
        }
    };
    (join(to), join(cc), join(bcc), any)
}

fn recipient_label(
    table: &dyn TableContext,
    row: &TableRowData,
    cp: Option<i32>,
) -> Option<String> {
    let display = row_string(table, row, PID_RECIPIENT_DISPLAY, cp);
    let smtp = row_string(table, row, PID_RECIPIENT_SMTP, cp)
        .filter(|s| s.contains('@') && !s.starts_with('/'));
    let addr = smtp.or_else(|| {
        let kind = row_string(table, row, PID_RECIPIENT_EMAIL_TYPE, cp).unwrap_or_default();
        let email = row_string(table, row, PID_RECIPIENT_EMAIL, cp)?;
        if kind.eq_ignore_ascii_case("SMTP") && email.contains('@') && !email.starts_with('/') {
            Some(email)
        } else {
            None
        }
    });
    if addr.is_none() {
        // A name alone is quoted: joined with the next person it would become part of that name.
        return display
            .filter(|s| !s.is_empty())
            .map(|s| format!("\"{}\"", escape_quoted(&s)));
    }
    mailbox_value(display.as_deref(), addr.as_deref())
}

fn row_int(table: &dyn TableContext, row: &TableRowData, pid: u16) -> Option<i32> {
    let (value, prop_type) = row_column(table, row, pid)?;
    match table.read_column(&value, prop_type).ok()? {
        PropertyValue::Integer32(v) => Some(v),
        PropertyValue::Integer16(v) => Some(i32::from(v)),
        _ => None,
    }
}

fn row_string(
    table: &dyn TableContext,
    row: &TableRowData,
    pid: u16,
    cp: Option<i32>,
) -> Option<String> {
    let (value, prop_type) = row_column(table, row, pid)?;
    let read = table.read_column(&value, prop_type).ok()?;
    string_value(&read, cp).map(|s| s.trim_end_matches('\0').trim().to_owned())
}

fn row_column(
    table: &dyn TableContext,
    row: &TableRowData,
    pid: u16,
) -> Option<(
    TableRowColumnValue,
    outlook_pst::ltp::prop_type::PropertyType,
)> {
    let values = row.columns(table.context()).ok()?;
    for (column, value) in table.context().columns().iter().zip(values) {
        if column.prop_id() == pid {
            if let Some(value) = value {
                return Some((value, column.prop_type()));
            }
            return None;
        }
    }
    None
}

/// Every attachment of a concrete message, read with the crate's own attachment reader. The
/// attachment table's row id is the attachment node's id. A failure (or a panic) in one
/// attachment costs only that attachment.
fn attachments_of_concrete<K: Kind>(
    message: Rc<K::Message>,
    cp: Option<i32>,
) -> Vec<AttachmentPart> {
    let table = table_of(|| message.attachment_table());
    let Some(table) = table else {
        return Vec::new();
    };
    let rows = match catch_unwind(AssertUnwindSafe(|| {
        table
            .rows_matrix()
            .map(|r| {
                (
                    u32::from(r.id()),
                    row_int(table.as_ref(), r, PID_ATTACH_METHOD),
                    row_string(table.as_ref(), r, PID_ATTACH_LONG_FILENAME, cp)
                        .or_else(|| row_string(table.as_ref(), r, PID_ATTACH_FILENAME, cp))
                        .filter(|s| !s.is_empty()),
                )
            })
            .collect::<Vec<_>>()
    })) {
        Ok(rows) => rows,
        Err(_) => {
            return vec![unreadable_part(
                "attachment",
                "the attachment table could not be read (the reader panicked)",
            )];
        }
    };
    let mut out = Vec::new();
    for (index, (row_id, method, name)) in rows.into_iter().enumerate() {
        let fallback = name.unwrap_or_else(|| format!("attachment-{}", index + 1));
        // Asked before the attachment is opened: outlook-pst 1.2.0 locks the file twice when it
        // opens a message inside a message, and never comes back.
        match method {
            Some(METHOD_EMBEDDED) => {
                out.push(unreadable_part(&fallback, EMBEDDED));
                continue;
            }
            None => {
                out.push(unreadable_part(&fallback, "its kind is not recorded"));
                continue;
            }
            Some(_) => {}
        }
        let msg = message.clone();
        let part = catch_unwind(AssertUnwindSafe(|| {
            attachment_part_concrete::<K>(msg, NodeId::from(row_id), cp, &fallback)
        }));
        out.push(match part {
            Ok(part) => part,
            Err(_) => unreadable_part(&fallback, "the reader panicked"),
        });
    }
    out
}

fn unreadable_part(name: &str, reason: &str) -> AttachmentPart {
    AttachmentPart {
        name: name.to_owned(),
        mime: "text/plain".to_owned(),
        content_id: None,
        bytes: Vec::new(),
        unreadable: Some(reason.to_owned()),
    }
}

fn attachment_part_concrete<K: Kind>(
    message: Rc<K::Message>,
    node: NodeId,
    cp: Option<i32>,
    fallback: &str,
) -> AttachmentPart {
    let att = match catch_unwind(AssertUnwindSafe(|| K::read_attachment(message, node))) {
        Ok(Ok(att)) => att,
        Ok(Err(e)) => return unreadable_part(fallback, &e.to_string()),
        Err(_) => return unreadable_part(fallback, "the reader panicked"),
    };
    let props = att.properties();
    let name = attachment_string(props, PID_ATTACH_LONG_FILENAME, cp)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            attachment_string(props, PID_ATTACH_FILENAME, cp).filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| fallback.to_owned());
    let mime = attachment_string(props, PID_ATTACH_MIME_TAG, cp)
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let content_id =
        attachment_string(props, PID_ATTACH_CONTENT_ID, cp).and_then(|s| content_id_value(&s));
    let method = match props.get(PID_ATTACH_METHOD) {
        Some(PropertyValue::Integer32(v)) => *v,
        _ => 0,
    };
    match att.data() {
        Some(AttachmentData::Binary(value))
            if value.buffer().is_empty()
                && att.properties().attachment_size().unwrap_or(0) > 4096 =>
        {
            unreadable_part(&name, "it is empty although the file records a size for it")
        }
        Some(AttachmentData::Binary(value)) => AttachmentPart {
            name,
            mime,
            content_id,
            bytes: value.buffer().to_vec(),
            unreadable: None,
        },
        Some(AttachmentData::Message(_)) => unreadable_part(&name, EMBEDDED),
        None => unreadable_part(&name, &format!("no data for attachment method {method}")),
    }
}

fn attachment_string(props: &AttachmentProperties, pid: u16, cp: Option<i32>) -> Option<String> {
    let value = props.get(pid)?;
    string_value(value, cp).map(|s| s.trim_end_matches('\0').trim().to_owned())
}

fn content_id_value(value: &str) -> Option<String> {
    let cleaned = remove_encoded_words(&clean_controls(value));
    let inner = cleaned
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    let kept: String = inner
        .chars()
        .filter(|c| ('!'..='~').contains(c) && *c != '<' && *c != '>')
        .collect();
    let kept = kept.trim_matches('@').to_owned();
    (!kept.is_empty()).then_some(kept)
}

fn string_prop(props: &MessageProperties, pid: u16, cp: Option<i32>) -> Option<String> {
    let value = props.get(pid)?;
    string_value(value, cp).map(|s| s.trim_end_matches('\0').to_owned())
}

fn binary_prop(props: &MessageProperties, pid: u16) -> Option<Vec<u8>> {
    match props.get(pid) {
        Some(PropertyValue::Binary(value)) => Some(value.buffer().to_vec()),
        _ => None,
    }
}

fn codepage_prop(props: &MessageProperties, pid: u16) -> Option<i32> {
    match props.get(pid) {
        Some(PropertyValue::Integer32(v)) => Some(*v).filter(|v| *v != 0),
        Some(PropertyValue::Integer16(v)) => Some(i32::from(*v)),
        _ => None,
    }
}

fn time_prop(props: &MessageProperties, pid: u16) -> Option<i64> {
    match props.get(pid) {
        Some(PropertyValue::Time(value)) => filetime_to_epoch(*value),
        _ => None,
    }
}

/// A Windows FILETIME (100-ns intervals since 1601-01-01) as seconds since the Unix epoch.
fn filetime_to_epoch(value: i64) -> Option<i64> {
    if value <= 0 {
        return None;
    }
    let epoch = value / 10_000_000 - 11_644_473_600;
    (epoch >= 0).then_some(epoch)
}

fn string_value(value: &PropertyValue, cp: Option<i32>) -> Option<String> {
    match value {
        PropertyValue::String8(v) => Some(decode_string8(v.buffer(), cp)),
        PropertyValue::Unicode(v) => Some(v.to_string()),
        _ => None,
    }
}

/// `PidTagHtml`: bytes in the internet code page, or a string value in ANSI files.
fn html_prop(props: &MessageProperties, message_cp: Option<i32>) -> Option<String> {
    let internet_cp = codepage_prop(props, PID_INTERNET_CODEPAGE);
    match props.get(PID_HTML) {
        Some(PropertyValue::Binary(value)) => Some(decode_html(value.buffer(), internet_cp)),
        Some(PropertyValue::String8(value)) => {
            Some(decode_string8(value.buffer(), internet_cp.or(message_cp)))
        }
        Some(PropertyValue::Unicode(value)) => Some(value.to_string()),
        _ => None,
    }
}

/// A String8 value decoded with the message code page, else windows-1252.
fn decode_string8(bytes: &[u8], cp: Option<i32>) -> String {
    let text = match cp {
        Some(65001) => String::from_utf8_lossy(bytes).into_owned(),
        Some(code) => encoding_for_codepage(code).map_or_else(
            || decode_windows1252(bytes),
            |enc| enc.decode(bytes).0.into_owned(),
        ),
        None => decode_windows1252(bytes),
    };
    text.trim_end_matches('\0').to_owned()
}

fn decode_windows1252(bytes: &[u8]) -> String {
    encoding_rs::WINDOWS_1252.decode(bytes).0.into_owned()
}

/// `PidTagHtml` bytes: UTF-8 for code page 65001 or valid UTF-8, else the property's code page,
/// else the charset named in the HTML's meta, else windows-1252. When the text was converted out
/// of another encoding, the `charset=` in a meta is corrected to utf-8, because the part that
/// carries it now says utf-8.
fn decode_html(bytes: &[u8], cp: Option<i32>) -> String {
    // UTF-16 and ISO-2022 text can be valid UTF-8 byte by byte, so there the code page decides.
    let named = cp
        .filter(|c| matches!(c, 1200 | 1201 | 50220..=50222))
        .and_then(encoding_for_codepage);
    let (text, converted) = if let Some(code) = named {
        (code.decode(bytes).0.into_owned(), true)
    } else if cp == Some(65001) || std::str::from_utf8(bytes).is_ok() {
        (String::from_utf8_lossy(bytes).into_owned(), false)
    } else if let Some(code) = cp.and_then(encoding_for_codepage) {
        (
            code.decode(bytes).0.into_owned(),
            code != encoding_rs::UTF_8,
        )
    } else if let Some(enc) = meta_charset_encoding(bytes) {
        (enc.decode(bytes).0.into_owned(), enc != encoding_rs::UTF_8)
    } else {
        (decode_windows1252(bytes), true)
    };
    if converted {
        fix_meta_charset(&text)
    } else {
        text
    }
}

fn encoding_for_codepage(cp: i32) -> Option<&'static encoding_rs::Encoding> {
    let label: &[u8] = match cp {
        65001 => encoding_rs::UTF_8.name().as_bytes(),
        20127 => b"us-ascii",
        1200 => b"utf-16le",
        1201 => b"utf-16be",
        874 => b"windows-874",
        932 => b"windows-31j",
        936 => b"gbk",
        949 => b"windows-949",
        950 => b"big5",
        1250 => b"windows-1250",
        1251 => b"windows-1251",
        1252 => b"windows-1252",
        1253 => b"windows-1253",
        1254 => b"windows-1254",
        1255 => b"windows-1255",
        1256 => b"windows-1256",
        1257 => b"windows-1257",
        1258 => b"windows-1258",
        28591 => b"iso-8859-1",
        28592 => b"iso-8859-2",
        28593 => b"iso-8859-3",
        50220..=50222 => b"iso-2022-jp",
        28594 => b"iso-8859-4",
        28595 => b"iso-8859-5",
        28596 => b"iso-8859-6",
        28597 => b"iso-8859-7",
        28598 => b"iso-8859-8",
        28599 => b"iso-8859-9",
        28605 => b"iso-8859-15",
        20866 => b"koi8-r",
        21866 => b"koi8-u",
        51932 => b"euc-jp",
        51949 => b"euc-kr",
        54936 => b"gb18030",
        10000 => b"macintosh",
        _ => return None,
    };
    encoding_rs::Encoding::for_label(label)
}

/// The encoding named by a `charset=` in the first part of an HTML text, if there is one.
fn meta_charset_encoding(bytes: &[u8]) -> Option<&'static encoding_rs::Encoding> {
    let label = meta_charset_label(bytes)?;
    encoding_rs::Encoding::for_label(label.as_bytes())
}

fn meta_charset_label(bytes: &[u8]) -> Option<String> {
    let at = meta_charset_at(bytes)?;
    let mut i = at + b"charset".len();
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'=' {
        return None;
    }
    i += 1;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
        i += 1;
    }
    let start = i;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b'.' | b':'))
    {
        i += 1;
    }
    if i > start {
        Some(String::from_utf8_lossy(&bytes[start..i]).into_owned())
    } else {
        None
    }
}

/// Where the `charset` of a `<meta ...>` element starts: the same word in the text of a mail is
/// content and is left alone.
fn meta_charset_at(bytes: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = find_ascii_case_insensitive(&bytes[from..], b"<meta") {
        let start = from + at + b"<meta".len();
        let end = bytes[start..]
            .iter()
            .position(|b| *b == b'>')
            .map_or(bytes.len(), |e| start + e);
        if let Some(found) = find_ascii_case_insensitive(&bytes[start..end], b"charset") {
            return Some(start + found);
        }
        from = end;
    }
    None
}

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// Replaces the value of the first `charset=` in a meta with `utf-8`.
fn fix_meta_charset(text: &str) -> String {
    let bytes = text.as_bytes();
    let Some(at) = meta_charset_at(bytes) else {
        return text.to_owned();
    };
    let mut i = at + b"charset".len();
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'=' {
        return text.to_owned();
    }
    i += 1;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    let quote = if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
        let q = bytes[i];
        i += 1;
        Some(q)
    } else {
        None
    };
    let start = i;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b'.' | b':'))
    {
        i += 1;
    }
    if i == start {
        return text.to_owned();
    }
    let mut out = text[..start].to_owned();
    out.push_str("utf-8");
    out.push_str(&text[i..]);
    let _ = quote;
    out
}

/// `PidTagSubject` may begin with U+0001 and one length character; strip exactly those two.
fn strip_subject_prefix(text: &str) -> String {
    if let Some(rest) = text.strip_prefix('\u{1}') {
        rest.chars().skip(1).collect()
    } else {
        text.to_owned()
    }
}

/// Builds the rebuilt message from plain values: transport headers (minus the MIME headers that
/// no longer describe the body), or the header values from the properties; then `X-Cmli-Rebuilt:
/// pst`; then new MIME headers and the bodies and attachments.
pub fn rebuild(input: &RebuildInput) -> Vec<u8> {
    rebuild_with_notes(input).0
}

/// As [`rebuild`], and also the names of the attachments that could not be read (they are in the
/// message as text parts saying so).
pub fn rebuild_with_notes(input: &RebuildInput) -> (Vec<u8>, Vec<String>) {
    let notes: Vec<String> = input
        .attachments
        .iter()
        .filter(|a| a.unreadable.is_some())
        .map(|a| clean_controls(&a.name).trim().to_owned())
        .collect();
    let mut headers: Vec<String> = Vec::new();
    if let Some(transport) = &input.transport_headers {
        for line in unfold_lines(transport) {
            let Some(colon) = line.find(':') else {
                continue;
            };
            let name = line[..colon].trim();
            if name.is_empty() || !name.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "content-type" | "content-transfer-encoding" | "mime-version" | "x-cmli-rebuilt"
            ) {
                continue;
            }
            let value = &line[colon + 1..];
            if lower == "message-id" {
                if let Some(id) = message_id_value(value) {
                    headers.push(format!("{name}: {id}"));
                }
                continue;
            }
            let cleaned = clean_controls(value);
            let cleaned = cleaned.trim();
            headers.push(format!("{name}: {cleaned}"));
        }
        let subject = input.subject.as_deref().map(strip_subject_prefix);
        for (want, value, address) in [
            ("From", input.from.as_deref(), true),
            ("To", input.to.as_deref(), true),
            ("Cc", input.cc.as_deref(), true),
            ("Bcc", input.bcc.as_deref(), true),
            ("Sender", input.sender.as_deref(), true),
            (
                "X-Cmli-Exchange-From",
                input.exchange_from.as_deref(),
                false,
            ),
            ("Subject", subject.as_deref(), false),
        ] {
            if let Some(value) = value
                && !header_present(&headers, want)
            {
                headers.push(format!("{want}: {}", header_value(value, address)));
            }
        }
        if let Some(epoch) = input.date_epoch
            && !header_present(&headers, "Date")
        {
            headers.push(format!("Date: {}", dates::rfc2822(epoch)));
        }
        if let Some(value) = &input.message_id
            && !header_present(&headers, "Message-ID")
            && let Some(id) = message_id_value(value)
        {
            headers.push(format!("Message-ID: {id}"));
        }
    } else {
        if let Some(v) = &input.from {
            headers.push(format!("From: {}", header_value(v, true)));
        }
        if let Some(v) = &input.to {
            headers.push(format!("To: {}", header_value(v, true)));
        }
        if let Some(v) = &input.cc {
            headers.push(format!("Cc: {}", header_value(v, true)));
        }
        if let Some(v) = &input.bcc {
            headers.push(format!("Bcc: {}", header_value(v, true)));
        }
        if let Some(v) = &input.sender {
            headers.push(format!("Sender: {}", header_value(v, true)));
        }
        if let Some(v) = &input.exchange_from {
            headers.push(format!("X-Cmli-Exchange-From: {}", header_value(v, false)));
        }
        if let Some(v) = &input.subject {
            headers.push(format!(
                "Subject: {}",
                header_value(&strip_subject_prefix(v), false)
            ));
        }
        if let Some(epoch) = input.date_epoch {
            headers.push(format!("Date: {}", dates::rfc2822(epoch)));
        }
        if let Some(v) = &input.message_id
            && let Some(id) = message_id_value(v)
        {
            headers.push(format!("Message-ID: {id}"));
        }
        if headers.is_empty() {
            headers.push("Subject: (no subject)".to_owned());
        }
    }
    headers.retain(|h| !h.trim().is_empty());
    headers.retain(|h| !header_name_is(h, "x-cmli-rebuilt"));
    headers.push("X-Cmli-Rebuilt: pst".to_owned());
    headers.push("MIME-Version: 1.0".to_owned());

    let plain = input.plain.as_deref().filter(|s| !s.is_empty());
    let html = input.html.as_deref().filter(|s| !s.is_empty());
    let rtf_only =
        plain.is_none() && html.is_none() && input.rtf.as_ref().is_some_and(|b| !b.is_empty());
    let extra = if rtf_only {
        vec![AttachmentPart {
            name: "body.rtf.compressed".to_owned(),
            mime: "application/octet-stream".to_owned(),
            content_id: None,
            bytes: input.rtf.clone().unwrap_or_default(),
            unreadable: None,
        }]
    } else {
        Vec::new()
    };
    let attachments: Vec<&AttachmentPart> = input.attachments.iter().chain(extra.iter()).collect();

    // The boundary is derived from a hash over all parts, and chosen so that it occurs in none
    // of them (two messages of one folder must not share a boundary that a part contains).
    let mut payloads: Vec<Vec<u8>> = Vec::new();
    for h in &headers {
        payloads.push(h.as_bytes().to_vec());
    }
    if let Some(text) = plain {
        payloads.push(text.as_bytes().to_vec());
    }
    if let Some(text) = html {
        payloads.push(text.as_bytes().to_vec());
    }
    for att in &attachments {
        // Not the bytes: they are written as base64, which holds no `-`.
        payloads.push(att.name.as_bytes().to_vec());
        if let Some(reason) = &att.unreadable {
            payloads.push(reason.as_bytes().to_vec());
        }
    }
    let boundary = choose_boundary(&payloads, "");
    let inner_alt = choose_boundary(&payloads, &format!("alt:{boundary}"));

    let mut out: Vec<u8> = Vec::new();
    let push = |out: &mut Vec<u8>, text: &str| out.extend_from_slice(text.as_bytes());
    for h in &headers {
        push(&mut out, h);
        push(&mut out, "\n");
    }
    match (plain, html) {
        (Some(text), Some(markup)) if attachments.is_empty() => {
            push(
                &mut out,
                &format!("Content-Type: multipart/alternative; boundary=\"{boundary}\"\n\n"),
            );
            push(&mut out, &format!("--{boundary}\n"));
            text_part(&mut out, "text/plain", text);
            push(&mut out, &format!("--{boundary}\n"));
            text_part(&mut out, "text/html", markup);
            push(&mut out, &format!("--{boundary}--\n"));
        }
        (Some(text), None) if attachments.is_empty() => {
            text_part(&mut out, "text/plain", text);
        }
        (None, Some(markup)) if attachments.is_empty() => {
            text_part(&mut out, "text/html", markup);
        }
        _ => {
            push(
                &mut out,
                &format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\n\n"),
            );
            push(&mut out, &format!("--{boundary}\n"));
            match (plain, html) {
                (Some(text), Some(markup)) => {
                    push(
                        &mut out,
                        &format!(
                            "Content-Type: multipart/alternative; boundary=\"{inner_alt}\"\n\n"
                        ),
                    );
                    push(&mut out, &format!("--{inner_alt}\n"));
                    text_part(&mut out, "text/plain", text);
                    push(&mut out, &format!("--{inner_alt}\n"));
                    text_part(&mut out, "text/html", markup);
                    push(&mut out, &format!("--{inner_alt}--\n"));
                }
                (Some(text), None) => text_part(&mut out, "text/plain", text),
                (None, Some(markup)) => text_part(&mut out, "text/html", markup),
                (None, None) if rtf_only => {
                    text_part(
                        &mut out,
                        "text/plain",
                        "(the body exists only as RTF and was not converted)",
                    );
                }
                (None, None) => text_part(&mut out, "text/plain", "(body unavailable)"),
            }
            for att in &attachments {
                push(&mut out, &format!("--{boundary}\n"));
                attachment_part(&mut out, att);
            }
            push(&mut out, &format!("--{boundary}--\n"));
        }
    }
    (out, notes)
}

/// A boundary derived from a hash over all the parts, that occurs in none of them.
fn choose_boundary(payloads: &[Vec<u8>], salt: &str) -> String {
    for n in 0..1000u32 {
        let mut seed: Vec<u8> = Vec::new();
        seed.extend_from_slice(salt.as_bytes());
        seed.push(0);
        seed.extend_from_slice(n.to_string().as_bytes());
        for part in payloads {
            seed.push(0);
            seed.extend_from_slice(part);
        }
        let candidate = format!("cmli-{}", &crate::stage::sha256(&seed)[..24]);
        if !payloads
            .iter()
            .any(|p| contains_bytes(p, candidate.as_bytes()))
        {
            return candidate;
        }
    }
    "cmli-000000000000000000000000".to_owned()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

/// One text body part in UTF-8. ASCII text is quoted-printable (which keeps it readable and is
/// always safe to send); non-ASCII text is base64, so no byte can be mangled by a transport that
/// assumes 7-bit text. Either way the decoding is the standard one for the declared encoding.
fn text_part(out: &mut Vec<u8>, mime: &str, text: &str) {
    let push = |out: &mut Vec<u8>, s: &str| out.extend_from_slice(s.as_bytes());
    if text.is_ascii() {
        push(
            out,
            &format!(
                "Content-Type: {mime}; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\n"
            ),
        );
        push(out, &quoted_printable(text.as_bytes()));
        if !text.ends_with('\n') {
            push(out, "\n");
        }
    } else {
        push(
            out,
            &format!("Content-Type: {mime}; charset=utf-8\nContent-Transfer-Encoding: base64\n\n"),
        );
        push(out, &base64_block(text.as_bytes()));
        push(out, "\n");
    }
}

fn attachment_part(out: &mut Vec<u8>, att: &AttachmentPart) {
    let push = |out: &mut Vec<u8>, s: &str| out.extend_from_slice(s.as_bytes());
    let name = {
        let n = clean_controls(att.name.trim());
        let n = n.trim().to_owned();
        if n.is_empty() {
            "attachment".to_owned()
        } else {
            n
        }
    };
    if let Some(reason) = &att.unreadable {
        let note = format!(
            "attachment {} could not be read: {}",
            clean_controls(&name).trim(),
            clean_controls(reason).trim()
        );
        text_part(out, "text/plain", &note);
        return;
    }
    let mime = valid_mime(&att.mime);
    let cid = att.content_id.clone().and_then(|s| content_id_value(&s));
    let disposition = if cid.is_some() {
        "inline"
    } else {
        "attachment"
    };
    push(
        out,
        &format!("Content-Type: {}\n", content_type_param(&mime, &name)),
    );
    push(out, "Content-Transfer-Encoding: base64\n");
    push(
        out,
        &format!(
            "Content-Disposition: {}\n",
            disposition_param(disposition, &name)
        ),
    );
    if let Some(cid) = &cid {
        push(out, &format!("Content-ID: <{cid}>\n"));
    }
    push(out, "\n");
    push(out, &base64_block(&att.bytes));
    push(out, "\n");
}

/// `type/subtype` in printable ASCII tokens only, else `application/octet-stream`. Nothing else
/// may reach a header.
fn valid_mime(mime: &str) -> String {
    let mime = mime.trim();
    if !mime.is_ascii() || mime.chars().any(char::is_control) {
        return "application/octet-stream".to_owned();
    }
    let mut parts = mime.split('/');
    let (Some(top), Some(sub), None) = (parts.next(), parts.next(), parts.next()) else {
        return "application/octet-stream".to_owned();
    };
    // `multipart/*` and `message/*` describe a structure that base64 bytes do not have.
    let structural = ["multipart", "message"]
        .iter()
        .any(|t| top.eq_ignore_ascii_case(t));
    if is_token(top) && is_token(sub) && !structural {
        format!("{top}/{sub}")
    } else {
        "application/octet-stream".to_owned()
    }
}

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// `name="..."` for the Content-Type, with an RFC 2231 `name*=` beside it for non-ASCII names.
fn content_type_param(mime: &str, name: &str) -> String {
    format!("{mime}; {}", name_params("name", name))
}

/// `filename="..."` for the Content-Disposition, with an RFC 2231 `filename*=` for non-ASCII.
fn disposition_param(kind: &str, name: &str) -> String {
    format!("{kind}; {}", name_params("filename", name))
}

fn name_params(key: &str, name: &str) -> String {
    let fallback = ascii_fallback(name);
    if name.is_ascii() {
        format!("{key}=\"{}\"", escape_quoted(&fallback))
    } else {
        format!(
            "{key}=\"{}\"; {key}*=utf-8''{}",
            escape_quoted(&fallback),
            rfc2231_encode(name)
        )
    }
}

/// The ASCII fallback of a name: control characters go, non-ASCII characters become `_`, and a
/// name with no ASCII letter or digit at all falls back to `attachment`.
fn ascii_fallback(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c.is_ascii() { c } else { '_' })
        .collect();
    if cleaned.chars().any(|c| c.is_ascii_alphanumeric()) {
        cleaned
    } else {
        "attachment".to_owned()
    }
}

fn escape_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// RFC 2231/5987 encoding: UTF-8 bytes, percent-encoded except for the attribute characters.
fn rfc2231_encode(name: &str) -> String {
    let mut out = String::new();
    for &b in name.as_bytes() {
        let ok = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            );
        if ok {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A quoted-printable body: `=` and non-printable bytes escaped, lines wrapped at 75 characters
/// with a soft break, trailing space and tab escaped so nothing is lost at a line end.
fn quoted_printable(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut line_len = 0usize;
    let normalized: Vec<u8> = normalize_newlines(bytes);
    let mut i = 0;
    while i < normalized.len() {
        let b = normalized[i];
        i += 1;
        if b == b'\n' {
            out.push('\n');
            line_len = 0;
            continue;
        }
        let token: String = match b {
            b'=' => "=3D".to_owned(),
            0x21..=0x7e => (b as char).to_string(),
            b' ' | b'\t' => {
                if i >= normalized.len() || normalized[i] == b'\n' {
                    if b == b' ' {
                        "=20".to_owned()
                    } else {
                        "=09".to_owned()
                    }
                } else {
                    (b as char).to_string()
                }
            }
            _ => format!("={b:02X}"),
        };
        if line_len + token.len() > 75 {
            out.push_str("=\n");
            line_len = 0;
        }
        out.push_str(&token);
        line_len += token.len();
    }
    out
}

fn normalize_newlines(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 1;
            }
            out.push(b'\n');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    out
}

fn base64_block(bytes: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = String::new();
    let mut idx = 0;
    while idx < encoded.len() {
        let end = (idx + 76).min(encoded.len());
        out.push_str(&encoded[idx..end]);
        out.push('\n');
        idx = end;
    }
    out
}

/// Splits a stored header block into one unfolded line per header, dropping the body after the
/// blank line.
fn unfold_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.replace("\r\n", "\n").replace('\r', "\n").lines() {
        if raw.is_empty() {
            break;
        }
        if matches!(raw.as_bytes().first(), Some(b' ') | Some(b'\t'))
            && let Some(last) = out.last_mut()
        {
            last.push(' ');
            last.push_str(raw.trim());
        } else {
            out.push(raw.to_owned());
        }
    }
    out
}

/// Whether a header block already holds `want`, the name compared trimmed and case-blind.
fn header_present(headers: &[String], want: &str) -> bool {
    headers.iter().any(|h| header_name_is(h, want))
}

fn header_name_is(line: &str, want: &str) -> bool {
    let name = line.split(':').next().unwrap_or("").trim();
    name.eq_ignore_ascii_case(want.trim())
}

/// Every control character goes from a header value; line breaks and tabs become a space, so a
/// value can never inject a further header.
fn clean_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// A header value on one line; non-ASCII text becomes an encoded word (RFC 2047). In an address
/// value only the display part is encoded or quoted, never the `<address>`. All control
/// characters are removed, so a value can never inject a further header.
fn header_value(value: &str, address: bool) -> String {
    let cleaned = clean_controls(value);
    let cleaned = cleaned.trim();
    if !address {
        if cleaned.is_ascii() {
            return cleaned.to_owned();
        }
        return encoded_word(cleaned);
    }
    format_addresses(cleaned)
}

/// The mailboxes of an address value, each display name quoted when it needs it (a comma in it
/// must not split the mailbox) and encoded when it is not ASCII. The address itself is untouched.
fn format_addresses(value: &str) -> String {
    let segments = split_mailboxes(value);
    let many = segments.len() > 1;
    let mut out: Vec<String> = Vec::new();
    for segment in segments {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        out.push(format_segment(segment, many));
    }
    out.join(", ")
}

fn format_segment(segment: &str, in_list: bool) -> String {
    if let Some(open) = segment.rfind('<')
        && let Some(close) = segment[open..].find('>')
    {
        let close = open + close;
        let display = unquote(segment[..open].trim());
        let addr = segment[open..=close].trim();
        if display.is_empty() {
            return addr.to_owned();
        }
        if display.is_ascii() {
            if needs_quoting(&display) {
                return format!("\"{}\" {addr}", escape_quoted(&display));
            }
            return format!("{display} {addr}");
        }
        return format!("{} {addr}", encoded_word(&display));
    }
    if segment.is_ascii() && is_bare_address(segment) {
        return segment.to_owned();
    }
    // A name without an address. Beside other people it is always quoted, so that a reader does
    // not take it for the beginning of the next name.
    let name = unquote(segment);
    if !name.is_ascii() {
        encoded_word(&name)
    } else if in_list || needs_quoting(&name) {
        format!("\"{}\"", escape_quoted(&name))
    } else {
        name
    }
}

/// Splits an address value at the commas that separate mailboxes: a comma inside a quoted name,
/// inside `<...>`, or in the display name of the mailbox that follows it does not split.
fn split_mailboxes(value: &str) -> Vec<String> {
    let chars: Vec<char> = value.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut angle = 0i32;
    for c in chars {
        if escaped {
            escaped = false;
            current.push(c);
            continue;
        }
        if c == '\\' && quoted {
            escaped = true;
            current.push(c);
            continue;
        }
        if quoted {
            if c == '"' {
                quoted = false;
            }
            current.push(c);
            continue;
        }
        match c {
            '"' => {
                quoted = true;
                current.push(c);
            }
            '<' => {
                angle += 1;
                current.push(c);
            }
            '>' => {
                angle -= 1;
                current.push(c);
            }
            ',' if angle <= 0 => {
                // A separator when this segment already holds a finished mailbox (`>` seen)
                // or a bare address (`@` seen) or a quoted name that has just ended; a comma in a
                // display name before its `<...>`
                // belongs to that name.
                if current.contains('>')
                    || current.contains('@')
                    || current.trim_end().ends_with('"')
                {
                    out.push(std::mem::take(&mut current));
                } else {
                    current.push(c);
                }
            }
            _ => current.push(c),
        }
    }
    if !current.trim().is_empty() || out.is_empty() {
        out.push(current);
    }
    out
}

/// An `@` outside quotes and no space outside them: `a@example.org`, `"first last"@example.org`.
fn is_bare_address(text: &str) -> bool {
    let (mut quoted, mut escaped, mut at) = (false, false, false);
    for c in text.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ' ' if !quoted => return false,
            '@' if !quoted => at = true,
            _ => {}
        }
    }
    at
}

fn needs_quoting(display: &str) -> bool {
    display.chars().any(|c| {
        !(c.is_ascii_alphanumeric()
            || matches!(
                c,
                ' ' | '!'
                    | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '.'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
            ))
    })
}

fn unquote(text: &str) -> String {
    let text = text.trim();
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        let inner = &text[1..text.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for c in inner.chars() {
            if escaped {
                out.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else {
                out.push(c);
            }
        }
        out
    } else {
        text.to_owned()
    }
}

fn encoded_word(text: &str) -> String {
    format!(
        "=?UTF-8?B?{}?=",
        base64::engine::general_purpose::STANDARD.encode(text.as_bytes())
    )
}

fn remove_encoded_words(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("=?") {
        out.push_str(&rest[..at]);
        match rest[at..].find("?=") {
            Some(end) => rest = &rest[at + end + 2..],
            None => {
                out.push_str(&rest[at..]);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A Message-ID of printable ASCII only, in angle brackets, never an encoded word inside them.
/// `None` when nothing printable remains.
fn message_id_value(value: &str) -> Option<String> {
    let cleaned = clean_controls(value);
    let cleaned = cleaned.trim();
    let candidate = match (cleaned.find('<'), cleaned.rfind('>')) {
        (Some(open), Some(close)) if open < close => &cleaned[open + 1..close],
        _ => cleaned.split_whitespace().next().unwrap_or(""),
    };
    let candidate = remove_encoded_words(candidate);
    let kept: String = candidate
        .chars()
        .filter(|c| ('!'..='~').contains(c) && *c != '<' && *c != '>')
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(format!("<{kept}>"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(raw: Vec<u8>) -> String {
        String::from_utf8(raw).unwrap()
    }

    #[test]
    fn plain_and_html_bodies_become_a_multipart_alternative() {
        let input = RebuildInput {
            transport_headers: Some(
                "From: a@example.org\nTo: b@example.org\nSubject: hi\nContent-Type: text/plain\nMIME-Version: 1.0\nContent-Transfer-Encoding: 7bit\n".into(),
            ),
            subject: Some("from props".into()),
            plain: Some("words here".into()),
            html: Some("<p>words here</p>".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("From: a@example.org\n"), "{m}");
        assert!(m.contains("To: b@example.org\n"));
        assert!(
            m.contains("Subject: hi\n"),
            "the transport subject wins: {m}"
        );
        assert!(m.contains("X-Cmli-Rebuilt: pst\n"), "{m}");
        assert_eq!(m.matches("Content-Transfer-Encoding:").count(), 2, "{m}"); // one per part
        assert!(m.contains("multipart/alternative"));
        assert!(m.contains("words here"));
        assert!(m.contains("<p>words here</p>"));
        assert!(super::super::looks_like_message(m.as_bytes()));
    }

    #[test]
    fn property_headers_are_used_when_there_are_no_transport_headers() {
        let epoch = dates::days_from_civil(2024, 3, 18) * 86_400 + 12 * 3600;
        let input = RebuildInput {
            from: Some("Ann Example <ann@example.org>".into()),
            to: Some("b@example.org".into()),
            subject: Some("draft".into()),
            date_epoch: Some(epoch),
            message_id: Some("abc@example.org".into()),
            plain: Some("draft body".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("From: Ann Example <ann@example.org>\n"), "{m}");
        assert!(m.contains("Date: Mon, 18 Mar 2024 12:00:00 +0000\n"));
        assert!(m.contains("Message-ID: <abc@example.org>\n"));
        assert!(m.contains("Content-Type: text/plain; charset=utf-8\n"));
        assert!(m.contains("draft body"), "{m}");
    }

    #[test]
    fn an_attachment_makes_a_mixed_message_and_keeps_its_bytes() {
        let bytes = b"hello attachment bytes".to_vec();
        let input = RebuildInput {
            subject: Some("with files".into()),
            plain: Some("see attached".into()),
            attachments: vec![AttachmentPart {
                name: "note.txt".into(),
                mime: "text/plain".into(),
                content_id: None,
                bytes: bytes.clone(),
                unreadable: None,
            }],
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("multipart/mixed"), "{m}");
        assert!(m.contains("filename=\"note.txt\""));
        let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
        assert!(m.contains(&encoded), "{m}");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .unwrap();
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn a_value_with_line_breaks_cannot_inject_a_header() {
        let input = RebuildInput {
            subject: Some("hello\nBcc: victim@example.org".into()),
            from: Some("a@example.org\r\nX-Injected: yes".into()),
            plain: Some("body".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(!m.contains("\nBcc:"), "{m}");
        assert!(!m.contains("\nX-Injected:"), "{m}");
        assert!(
            m.contains("Subject: hello Bcc: victim@example.org\n"),
            "{m}"
        );
        assert!(super::super::looks_like_message(m.as_bytes()));
    }

    #[test]
    fn non_ascii_text_is_encoded_and_plain_ascii_stays_readable() {
        let input = RebuildInput {
            subject: Some("Grüße".into()),
            plain: Some("Grüße aus Beispiel".into()),
            attachments: vec![],
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("Subject: =?UTF-8?B?"), "{m}");
        assert!(m.contains("Content-Transfer-Encoding: base64"), "{m}");
        let ascii = RebuildInput {
            plain: Some("plain ascii body".into()),
            ..Default::default()
        };
        let m2 = text(rebuild(&ascii));
        assert!(m2.contains("plain ascii body"), "{m2}");
        assert!(m2.contains("quoted-printable"), "{m2}");
    }

    #[test]
    fn an_html_only_message_is_html() {
        let input = RebuildInput {
            html: Some("<p>only html</p>".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(
            m.contains("Content-Type: text/html; charset=utf-8\n"),
            "{m}"
        );
        assert!(m.contains("<p>only html</p>"), "{m}");
    }

    #[test]
    fn filetimes_become_epoch_seconds() {
        let epoch = dates::days_from_civil(2024, 3, 18) * 86_400 + 12 * 3600;
        let filetime = (epoch + 11_644_473_600) * 10_000_000;
        assert_eq!(filetime_to_epoch(filetime), Some(epoch));
        assert_eq!(filetime_to_epoch(0), None);
        assert_eq!(filetime_to_epoch(-5), None);
    }

    // --- the repairs of REPAIR.md, from plain values ---

    #[test]
    fn an_unreadable_attachment_is_a_text_part_and_is_named() {
        let input = RebuildInput {
            subject: Some("broken file".into()),
            plain: Some("see attached".into()),
            attachments: vec![AttachmentPart {
                name: "broken.pdf".into(),
                mime: "application/pdf".into(),
                unreadable: Some("the reader panicked".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let (raw, notes) = rebuild_with_notes(&input);
        let m = text(raw);
        assert!(m.contains("multipart/mixed"), "{m}");
        assert!(
            m.contains("attachment broken.pdf could not be read: the reader panicked"),
            "{m}"
        );
        assert!(!m.contains("filename=\"broken.pdf\""), "{m}");
        assert_eq!(notes, ["broken.pdf"]);
    }

    #[test]
    fn a_structural_mime_type_of_an_attachment_becomes_octet_stream_and_keeps_its_bytes() {
        for mime in ["message/rfc822", "Multipart/Mixed"] {
            let bytes = b"\xff\x00From: x\n".to_vec();
            let input = RebuildInput {
                plain: Some("words".into()),
                attachments: vec![AttachmentPart {
                    name: "forwarded.eml".into(),
                    mime: mime.into(),
                    bytes: bytes.clone(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let m = text(rebuild(&input));
            assert!(
                m.contains("Content-Type: application/octet-stream; name=\"forwarded.eml\""),
                "{m}"
            );
            assert!(m.contains(base64_block(&bytes).trim()), "{m}");
        }
    }

    #[test]
    fn an_address_with_a_quoted_local_part_stays_as_it_is() {
        for list in [
            "\"first last\"@example.org",
            "\"first last\"@example.org, \"Anna a@example.net\"",
        ] {
            assert_eq!(header_value(list, true), list);
        }
    }

    #[test]
    fn a_display_name_cannot_replace_the_address() {
        let value = mailbox_value(
            Some("Alice <other@example.org>"),
            Some("actual@example.net"),
        );
        assert_eq!(
            header_value(&value.unwrap(), true),
            "\"Alice <other@example.org>\" <actual@example.net>"
        );
    }

    #[test]
    fn a_malformed_field_name_is_left_out_and_the_rest_is_kept() {
        let input = RebuildInput {
            transport_headers: Some(
                "From: a@example.org\nBad Name: value\n: empty\nSubject: retained".into(),
            ),
            plain: Some("words".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(!m.contains("Bad Name") && !m.contains("\n:"), "{m}");
        assert!(m.contains("\nSubject: retained\n"), "{m}");
    }

    #[test]
    fn utf16_html_follows_its_code_page_although_its_bytes_are_valid_utf8() {
        let bytes: Vec<u8> = "<p>Hello</p>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_html(&bytes, Some(1200)), "<p>Hello</p>");
    }

    #[test]
    fn the_word_charset_in_the_text_of_a_mail_is_not_changed() {
        let bytes =
            b"<META content='text/html; charset=windows-1252'><p>charset=ISO-8859-1 caf\xe9</p>";
        assert_eq!(
            decode_html(bytes, None),
            "<META content='text/html; charset=utf-8'><p>charset=ISO-8859-1 caf\u{e9}</p>"
        );
        let plain = b"<p>charset=koi8-r caf\xe9</p>";
        assert_eq!(decode_html(plain, None), "<p>charset=koi8-r caf\u{e9}</p>");
    }

    #[test]
    fn a_content_id_makes_the_attachment_inline_with_a_content_id_header() {
        let input = RebuildInput {
            plain: Some("picture below".into()),
            attachments: vec![AttachmentPart {
                name: "logo.png".into(),
                mime: "image/png".into(),
                content_id: Some("logo1@example.org".into()),
                bytes: vec![1, 2, 3],
                ..Default::default()
            }],
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("Content-ID: <logo1@example.org>\n"), "{m}");
        assert!(m.contains("Content-Disposition: inline;"), "{m}");
    }

    #[test]
    fn only_a_token_slash_token_mime_type_is_kept() {
        assert_eq!(valid_mime("text/plain"), "text/plain");
        assert_eq!(valid_mime("application/pdf"), "application/pdf");
        assert_eq!(
            valid_mime("text/plain\r\nX-Injected: yes"),
            "application/octet-stream"
        );
        assert_eq!(valid_mime("not a mime"), "application/octet-stream");
        assert_eq!(
            valid_mime("text/plain; charset=utf-8"),
            "application/octet-stream"
        );
        assert_eq!(valid_mime(""), "application/octet-stream");
        assert_eq!(valid_mime("Grüße/plain"), "application/octet-stream");
        assert_eq!(valid_mime("a/b/c"), "application/octet-stream");
    }

    #[test]
    fn a_non_ascii_attachment_name_is_kept_as_rfc2231_beside_an_ascii_fallback() {
        let input = RebuildInput {
            plain: Some("see attached".into()),
            attachments: vec![AttachmentPart {
                name: "Grüße aus München.txt".into(),
                mime: "text/plain".into(),
                bytes: b"note".to_vec(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("filename*=utf-8''Gr%C3%BC%C3%9Fe"), "{m}");
        assert!(m.contains("name*=utf-8''Gr%C3%BC%C3%9Fe"), "{m}");
        assert!(m.contains("filename=\"Gr__e aus M_nchen.txt\""), "{m}");
        assert!(m.contains("name=\"Gr__e aus M_nchen.txt\""), "{m}");
    }

    #[test]
    fn control_characters_go_from_attachment_names() {
        let params = name_params("filename", "a\u{1}b\u{7f}c.txt");
        assert!(!params.contains('\u{1}'), "{params}");
        assert!(!params.contains('\u{7f}'), "{params}");
        assert_eq!(params, "filename=\"abc.txt\"");
    }

    #[test]
    fn the_sender_is_written_when_the_representing_person_differs() {
        let input = RebuildInput {
            from: Some("Assistant Example <assistant@example.org>".into()),
            sender: Some("Boss Example <boss@example.org>".into()),
            subject: Some("on behalf".into()),
            plain: Some("words".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(
            m.contains("From: Assistant Example <assistant@example.org>\n"),
            "{m}"
        );
        assert!(
            m.contains("Sender: Boss Example <boss@example.org>\n"),
            "{m}"
        );
    }

    #[test]
    fn an_exchange_from_is_a_name_with_an_x_header_not_an_address() {
        assert_eq!(
            mailbox_value(Some("Anna Example"), None),
            Some("Anna Example".into())
        );
        assert_eq!(
            mailbox_value(Some("Anna Example"), Some("anna@example.org")),
            Some("Anna Example <anna@example.org>".into())
        );
        let input = RebuildInput {
            from: Some("Anna Example".into()),
            exchange_from: Some("/o=Org/ou=people/anna".into()),
            subject: Some("exchange".into()),
            plain: Some("words".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("From: Anna Example\n"), "{m}");
        assert!(
            m.contains("X-Cmli-Exchange-From: /o=Org/ou=people/anna\n"),
            "{m}"
        );
        assert!(
            crate::headers::addresses("Anna Example").is_empty(),
            "no address is invented: {m}"
        );
    }

    #[test]
    fn a_subject_prefix_of_control_and_length_characters_is_stripped() {
        assert_eq!(strip_subject_prefix("\u{1}\u{5}hello"), "hello");
        assert_eq!(strip_subject_prefix("hello"), "hello");
        assert_eq!(strip_subject_prefix("\u{1}"), "");
        let input = RebuildInput {
            subject: Some("\u{1}\u{5}prefixed".into()),
            plain: Some("body".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("Subject: prefixed\n"), "{m}");
    }

    #[test]
    fn every_control_character_is_removed_from_header_values() {
        let input = RebuildInput {
            subject: Some("a\u{1}b\u{7f}c\u{b}d".into()),
            from: Some("x\u{2}@example.org".into()),
            plain: Some("body".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("Subject: abcd\n"), "{m}");
        assert!(m.contains("From: x@example.org\n"), "{m}");
    }

    #[test]
    fn html_in_a_windows_code_page_is_decoded_and_its_meta_corrected() {
        // "Grüße" in windows-1252: ü = 0xFC, ß = 0xDF.
        let bytes: Vec<u8> = b"<meta charset=\"windows-1252\"><p>Gr\xfc\xdfe</p>".to_vec();
        let decoded = decode_html(&bytes, Some(1252));
        assert!(decoded.contains("Grüße"), "{decoded}");
        assert!(decoded.contains("charset=\"utf-8\""), "{decoded}");
        assert!(!decoded.contains('\u{fffd}'), "{decoded}");
    }

    #[test]
    fn html_falls_back_to_meta_then_windows1252() {
        let bytes: Vec<u8> = b"<meta charset=windows-1252><p>\xfc</p>".to_vec();
        let decoded = decode_html(&bytes, None);
        assert!(decoded.contains('ü'), "{decoded}");
        assert!(decoded.contains("charset=utf-8"), "{decoded}");
        let plain: Vec<u8> = b"<p>Gr\xfc\xdfe</p>".to_vec();
        assert!(decode_html(&plain, None).contains("Grüße"));
        // valid UTF-8 stays UTF-8 even with a code page property
        assert_eq!(decode_html("Grüße".as_bytes(), Some(1252)), "Grüße");
        // code page 65001 is UTF-8
        assert_eq!(decode_html("Grüße".as_bytes(), Some(65001)), "Grüße");
    }

    #[test]
    fn string8_bytes_are_decoded_with_the_message_code_page_else_1252() {
        let bytes: Vec<u8> = b"Gr\xfc\xdfe".to_vec();
        assert_eq!(decode_string8(&bytes, Some(1252)), "Grüße");
        assert_eq!(decode_string8(&bytes, None), "Grüße");
        assert_eq!(decode_string8("Grüße".as_bytes(), Some(65001)), "Grüße");
    }

    #[test]
    fn a_person_without_an_address_is_not_merged_with_the_next_one() {
        let list = [
            "\"Muster, Anna\"".to_owned(),
            mailbox_value(Some("Berta Beispiel"), Some("berta@example.org")).unwrap(),
            "\"Chris\"".to_owned(),
            mailbox_value(Some("Dora (d@example.net), x"), Some("dora@example.org")).unwrap(),
            "\"Zoë, Émile\"".to_owned(),
            mailbox_value(Some("e@example.org"), Some("e@example.org")).unwrap(),
        ]
        .join(", ");
        assert_eq!(
            header_value(&list, true),
            format!(
                "\"Muster, Anna\", Berta Beispiel <berta@example.org>, \"Chris\", \
                 \"Dora (d@example.net), x\" <dora@example.org>, {}, e@example.org",
                encoded_word("Zoë, Émile")
            )
        );
        assert_eq!(
            display_names("Muster, Anna; b@example.org ;").as_deref(),
            Some("\"Muster, Anna\", b@example.org")
        );
        assert_eq!(display_names(" ; "), None);
    }

    #[test]
    fn a_name_with_a_comma_stays_one_mailbox() {
        let input = RebuildInput {
            from: Some("Muster, Anna <anna@example.org>".into()),
            to: Some("Doe, John <john@example.org>, plain@example.org".into()),
            subject: Some("names".into()),
            plain: Some("body".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(
            m.contains("From: \"Muster, Anna\" <anna@example.org>\n"),
            "{m}"
        );
        // and the header parser this repository uses reads back exactly those addresses
        let from_line = m.lines().find(|l| l.starts_with("From:")).unwrap();
        assert_eq!(
            crate::headers::addresses(from_line.strip_prefix("From:").unwrap()),
            ["anna@example.org"]
        );
        let to_line = m.lines().find(|l| l.starts_with("To:")).unwrap();
        assert_eq!(
            crate::headers::addresses(to_line.strip_prefix("To:").unwrap()),
            ["john@example.org", "plain@example.org"]
        );
    }

    #[test]
    fn an_rtf_only_message_says_so_and_carries_the_rtf_bytes() {
        let input = RebuildInput {
            subject: Some("rtf only".into()),
            rtf: Some(b"{\\rtf1 compressed bytes}".to_vec()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(
            m.contains("(the body exists only as RTF and was not converted)"),
            "{m}"
        );
        assert!(m.contains("filename=\"body.rtf.compressed\""), "{m}");
        assert!(m.contains("application/octet-stream"), "{m}");
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(b"{\\rtf1 compressed bytes}");
        assert!(m.contains(&encoded), "{m}");
    }

    #[test]
    fn two_messages_with_the_same_seed_get_different_boundaries() {
        let make = |word: &str| {
            let input = RebuildInput {
                subject: Some("same".into()),
                plain: Some(format!("{word} body of the same length xx")),
                attachments: vec![AttachmentPart {
                    name: "a.txt".into(),
                    mime: "text/plain".into(),
                    bytes: word.as_bytes().to_vec(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            text(rebuild(&input))
        };
        let a = make("alpha");
        let b = make("bravo");
        let boundary = |m: &str| {
            m.lines()
                .find_map(|l| l.strip_prefix("Content-Type: multipart/mixed; boundary=\""))
                .map(|rest| rest.trim_end_matches('"').to_owned())
                .unwrap()
        };
        assert_ne!(boundary(&a), boundary(&b), "{a}\n---\n{b}");
        // and the boundary occurs in no part of its own message
        for m in [&a, &b] {
            let bnd = boundary(m);
            let body = m.split("\n\n").nth(1).unwrap_or("");
            assert!(!body.replace(&format!("--{bnd}"), "").contains(&bnd), "{m}");
        }
    }

    #[test]
    fn header_names_are_matched_trimmed_and_case_blind_and_an_old_rebuilt_header_goes() {
        let input = RebuildInput {
            transport_headers: Some(
                "from : a@example.org\nX-CMLI-REBUILT: olm\n\tfolded junk\nSubject: kept\n".into(),
            ),
            from: Some("other@example.org".into()),
            plain: Some("body".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert_eq!(m.matches("X-Cmli-Rebuilt:").count(), 1, "{m}");
        assert!(m.contains("X-Cmli-Rebuilt: pst\n"), "{m}");
        assert!(!m.contains("other@example.org"), "{m}");
        assert!(m.contains("from: a@example.org\n"), "{m}");
    }

    #[test]
    fn a_message_id_keeps_printable_ascii_and_never_an_encoded_word() {
        assert_eq!(
            message_id_value("abc@example.org").as_deref(),
            Some("<abc@example.org>")
        );
        assert_eq!(
            message_id_value("<abc@example.org>").as_deref(),
            Some("<abc@example.org>")
        );
        assert_eq!(
            message_id_value("<=?UTF-8?B?abc?=x@example.org>").as_deref(),
            Some("<x@example.org>")
        );
        assert_eq!(
            message_id_value("<Grüße@example.org>").as_deref(),
            Some("<Gre@example.org>")
        );
        assert_eq!(message_id_value("\u{1}\u{2}"), None);
        let input = RebuildInput {
            message_id: Some("<Grüße@example.org>".into()),
            plain: Some("body".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(!m.contains("=?UTF-8?B?"), "{m}");
        assert!(m.contains("Message-ID: <Gre@example.org>\n"), "{m}");
    }

    #[test]
    fn a_bcc_from_the_properties_is_written() {
        let input = RebuildInput {
            from: Some("a@example.org".into()),
            bcc: Some("hidden@example.org".into()),
            plain: Some("body".into()),
            ..Default::default()
        };
        let m = text(rebuild(&input));
        assert!(m.contains("Bcc: hidden@example.org\n"), "{m}");
    }
}
