# cmli

Mail import. cmli brings a person's old mail from another provider into a
JMAP mail server, checks that every message arrived, and only then offers to
empty the source. It is a tool for any old mailbox, driven by a small job file;
nothing about one particular account is built into it.

cmli does not copy messages itself. The copy is done by
[Vandelay](https://github.com/stalwartlabs/vandelay), the JMAP counterpart of
`imapsync`, which cmli runs unmodified as a separate program. cmli is the part
around it that makes a mailbox move safe to run once and safe to repeat:

| Piece | What it does | Status |
|---|---|---|
| `survey` | Reads the source without touching it and reports what an import would bring: messages, bytes, unread, folders or labels, messages without a `Message-ID`, repeated ids, messages over the target's size limit. Headers and sizes only, no bodies, no writes. What it learns about every message goes into a local inventory file. It continues where an interrupted run stopped. | available |
| `report` | Reads the inventory file (no network) and prints tables: who writes, to which addresses (plus parts included), how much is mail from lists or machines, whom the owner ever wrote to, per year and per label. | available |
| `sort` | Shows what the owner's sorting table would do with the inventory (no network): where every message goes, an address of the target account (its plus part is a folder), a special folder, left where it is, or review. Writes nothing: `run` and `place` sort by themselves right before they act. | available |
| `run` | Without a `[sorting]` table: the import (source into a local archive) and the export (archive into the target account). With one: survey, sort, and import each kept message straight into its account and folder. A rerun converges instead of duplicating; `--dry-run` writes nothing to the target. | available |
| `extract` | Gets the messages out of what a mail program left on disk (Apple Mail's `.emlx` files, an Outlook for Mac `.olm` archive, a tree of `.eml` files, the newer Outlook for Mac's cache, a `.pst` file) into one `.eml` file per message, one mbox and a checksum manifest. Reads local files only. | available |
| `carve` | Finds each domain in any binary file, as ASCII and as UTF-16LE, and writes one JSON line per hit with its offset and context. Reads and writes local files only. | available |
| `dedupe` | Merges mbox files into one without repeated messages. Reads and writes local files only. | available |
| `verify` | Compares the source listing, the engine's archive and the target, message by message, and writes a receipt when everything is proven. | available |
| `place` | Carries the outcomes of `sort` out on a JMAP account: creates the folders, moves the messages, keeps a journal, can undo. Changes nothing without the confirmation phrase it prints. | available |
| `empty` | Removes from an IMAP source (Gmail included) exactly the messages the receipt proves are in the target. Never part of any default flow; changes nothing unless given the confirmation phrase it prints. | available |

## Moving one mailbox, step by step

The names are made up: an old mailbox `person@example.org`, a new account `person` on your own server, a job
file `job.toml` with a `[sorting]` table (both described below).

```
cmli survey --job job.toml            # read headers and sizes; nothing changes anywhere
cmli report --job job.toml            # who writes, to which addresses, how much
cmli sort   --job job.toml            # where the table would put each message
cmli run    --job job.toml --dry-run  # what would arrive in which account and folder, and the limits
cmli run    --job job.toml --limit 50 # a first try: the 50 oldest, the same 50 every time
cmli run    --job job.toml            # all of it; run it again whenever it stops or new mail has come
cmli verify --job job.toml            # ask the target for everything, write the receipt
cmli empty  --job job.toml --mode trash --limit 1   # shows the plan and a phrase, changes nothing
cmli empty  --job job.toml --mode trash --limit 1 --confirm "..."   # the phrase it printed
cmli empty  --job job.toml --mode trash --confirm "..."
```

A run that the old provider stops for the day (Gmail allows about 2,500 MB of download a day) ends with status
75; the same command the next day goes on.

`verify` tells every message the source lists apart, and the numbers add up:

```
the source lists 1204: 1197 proven, 7 stay at the source
  1: arrived before 1970 at the source, a date the target does not keep
  1: larger than the target takes
  2: left at the source by the table
  1: no arrival date at the source
  2: only in the trash or spam folder, which empties itself
```

The other reasons it can name: not at the target; not delivered by the source, though it lists them; refused by
the target (with the target's word); arrived otherwise than they were sent; delivered with less than the size
the source lists; keywords changed at the source since they were brought over (run again); waiting in review;
in a folder the job leaves out, deleted, or no longer at the source. None of these is in the receipt, so `empty`
never touches them, and it prints the same list. With such exceptions the first line of the output says
`PARTIAL receipt` and how many of how many messages are proven, also after `run --limit N`.

What does stop `verify`: a folder that lists messages the source does not deliver even when asked for by uid
(folder and uids are named; `run` still brings everything else and ends with an error), a message that was
brought, has left the source and is no longer at the target, or a journal of `empty` that is missing. Every
survey holds each folder against the source's own list (`UID SEARCH`), so also what an earlier run missed is
found.

To sort mail that is at the target already, `cmli place --job account.toml` shows a plan and a phrase,
`--confirm "..."` carries it out, and `--undo <journal>` shows the way back.

What is never done:

* a message leaves the source only by `empty`, only with a typed phrase, and only when the target was asked for
  its copy, with that content, right before;
* at Gmail nothing is removed for good: only moved to the Trash;
* mail at the target that somebody else put there is never removed. It is changed in two cases: `place` moves
  whatever the table sorts, also mail `cmli` did not bring (where the table names the trash or spam folder, the
  server later empties that by itself); and when the answer to an import was lost, `run` can take an identical
  message with the same date that is there already for the one it sent, and add the keywords that one lacks;
* the one thing `run` removes is a copy it made itself with a wrong date, only while the right copy is seen at
  the target outside trash and junk, and only while the wrong one is where and as it was sent. Otherwise it is
  kept and named;
* what the table leaves or holds for review is not downloaded;
* no message is dated with the day of the import: without an arrival date it stays where it is.

## Sources

| Kind | Reads | Notes |
|---|---|---|
| `imap` | Any IMAP server | Gmail is recognised by its `X-GM-EXT-1` extension: every message is read once through All Mail and its labels are kept, not one copy per label. All Mail must be shown to IMAP (Settings, Labels, "Show in IMAP"), else nothing is read; Spam or Trash that are not shown are named as not read. |
| `takeout` | A Google Takeout tree, or any tree of `.mbox` files | Labels come from `X-Gmail-Labels`. |
| `maildir` | A local Maildir++ tree | |
| `jmap` | An account of a JMAP server: mail that is at the target already | Read to be sorted in place (`sort`, then `place`). |

## The job file

One TOML file holds everything private about one import. Secrets are never
written into it; a secret is a reference, `env:NAME` or `file:/path`, and a
value written in place of a reference is refused (and never echoed).

```toml
[source]
kind = "imap"
url = "imaps://imap.example.org"
user = "person@example.org"
password = "env:SOURCE_PASSWORD"
skip_roles = ["junk", "trash"]   # folder roles left out of the import

[target]
url = "https://mail.example.net"
user = "admin%person"            # a master-user login, or an app password's user
password = "file:/run/secrets/target-password"
account = "person"

[archive]
path = "/var/tmp/cmli/person.sqlite"

[inventory]                       # where the survey keeps what it learns about every message
path = "/var/tmp/cmli/person.inventory.sqlite"

[sorting]                         # optional for `run` and `verify`; needed by `sort` and `place`
table = "/etc/cmli/sorting.toml"
addresses = ["person@example.net"]  # the addresses that name the target account (aliases, no plus part)
max_mailboxes = 250                 # optional: warn above this many folders; default [limits] max_mailboxes

[limits]                          # copied from the target server's declaration
max_message_size = 26214400       # optional; the target's own `maxSizeUpload` is asked as well
max_mailboxes = 250
```

`[target]` is needed by `run`, `verify` and `empty` only, `[archive]` by those three on a job without `[sorting]`; a job that is used for the survey
and the report needs `[source]` and `[inventory]`; `sort` needs `[inventory]` and `[sorting]`.

## The sorting table and `sort`

The table is declared data: a TOML file with rows, tried from the top, and the first row whose conditions all
hold takes the message. There is no learning and no model in it; the same table and the same inventory give the
same outcomes. `sort` works on the inventory file alone.

```toml
version = 1
unmatched = "review"           # what no row takes: "review" (the default), "leave" or an address

[[row]]
name = "mail he sent himself"
role = "sent"
when = { sent = true }

[[row]]
name = "spam and trash stay where they are"
leave = true
when = { folder = ["[Gmail]/Spam", "[Gmail]/Trash"] }

[[row]]
name = "the shop"
to = "person+shop@example.net"      # the plus part is the folder
when = { from_domain = "shop.example.com" }

[[row]]
name = "people he wrote to"
to = "person@example.net"           # no plus part: the inbox
when = { he_wrote = true }
```

Every row names exactly one destination:

| Key | Meaning |
|---|---|
| `to = "base+tag@domain"` | An address of the target account. The base must be one of `[sorting] addresses`. The plus part (ASCII, none of `, ; : ( < [ \ "`) becomes a folder named exactly as written (the target's own delivery rule files `base+tag` mail the same way); without a plus part the mail goes to the inbox. |
| `to = "base+a+b+c@domain"` | A folder path: folder `a`, in it `b`, in it `c`. Parents are created. At most 10 levels, none empty. |
| `role = "sent"`, `"drafts"`, `"archive"`, `"trash"`, `"junk"` | The target's special folder of that role. With several accounts, `account = "name"` on the row says whose; without it, the account the message is in (`place`), and `run` and `verify` refuse the table, since mail they bring is in none yet. |
| `leave = true` | Not kept: nothing is downloaded and nothing is written; the message stays at the source. |
| `review = true` | Undecided: nothing is imported until the table is changed. |

### `complete = true`

A table that says `complete = true` promises a folder for every message. Every row then needs `to` or `role`
(`leave` and `review` are errors), `unmatched` must be an address, without `{service}`, and `run` and `place`
refuse while any message of the inventory has no outcome.

```toml
version = 1
complete = true
unmatched = "person+rest@example.net"
```

### `{service}`

A level of a plus address can be `{service}`: the folder is named after the service the sender belongs to.

```toml
[services]
shop = ["example.com", "example.net"]   # these domains and everything below them; the longest match wins

[[row]]
name = "shops"
to = "person+shops+{service}@example.net"
when = { list_unsubscribe = true }
```

Without an entry the name is the first label of the sender's registrable domain (public suffix list), in lower
case. A message without a usable sender domain (none, a bare host name, an address literal) is not taken by such
a row, and neither is one whose service name would be a top folder the target keeps for itself. The dry run lists
every derived folder with its count and the sender domains that share it, so that a wrong merge is visible; a
derived name that differs only by case from another folder is refused.

### Groups of services and rare senders

```toml
[groups]
shop = ["shop", "market"]           # service names, listed in [services] or derived from the sender domain

[[row]]
name = "shops"
to = "order+{service}@example.net"
when = { group = "shop" }
```

A service belongs to one group at most. When a table has groups, the dry run lists the services that are in
none, most messages first. In the job file,

```toml
[sorting]
rare = { below = 5, name = "various" }
```

gives every derived service with fewer than five messages in the inventory the shared name. Services that
`[services]` or `[groups]` name keep their own. The count is taken once over the whole inventory and shown.

A name once given stays. A service whose folder is there in an account, or that `place` made a folder for,
keeps that folder however few of its messages are left, also when the folder is renamed or removed later.
Whom the owner wrote to and which conversations they took part in stay known when the sent mail has left.

Conditions (`when`) all have to hold; a list holds when any entry matches. Text is matched case-blind, `*` stands
for any run of characters and `?` for one. When a row has several ways to qualify, `when` can also be a list of
condition tables: the row takes a message that meets all conditions of at least one of them.

```toml
[[row]]
name = "the old address, by recipient or by label"
to = "person+old@example.net"
when = [{ recipient = "old@example.org" }, { label = "old@example.org" }]
```

| Condition | Matches on |
|---|---|
| `from`, `from_domain` | The sender address, or its domain or registrable domain |
| `subject` | The decoded subject, matched as a whole (write `*invoice*` for a word in it); a message without one has an empty subject |
| `recipient`, `plus` | Any recipient address of the message (To, Cc, Bcc, Delivered-To and the like), or its plus part |
| `folder`, `label` | The source folder, a Gmail label |
| `list_id`, `list`, `list_unsubscribe`, `bulk`, `auto` | The list header, whether one is there, an unsubscribe link, bulk mailing, an automatic sender |
| `sent`, `seen` | Written by the owner, read |
| `he_wrote` | The sender is an address the owner wrote to |
| `in_his_conversation` | The message belongs to a conversation the owner took part in |
| `before`, `after` | The date the mail arrived (`YYYY-MM-DD`; `after` is inclusive, `before` exclusive) |
| `larger_than` | The size in bytes |
| `group` | The sender's service is in this group of `[groups]` |
| `not` | A table of conditions (or a list of tables): the row passes over a message that meets all conditions of one of them, as in `not = { from = ["info@*", "noreply@*"] }` |

The table is checked when it is read, before anything else: a `to` base that is not an address of the target
account, a plus part with a level that cannot be a folder name (empty, `/`, a control character, over 255
characters) or with more than 10 levels, a top folder that is the name of a folder the target keeps for itself
(`inbox`, `sent`, `trash` and the like), two folders at any level that differ only by case, a date that is not `YYYY-MM-DD`, an unknown key. An error names the line and never quotes the
text.

`sort` prints one table with a row per table row (messages, size, first and last date, where it goes),
the folders the kept mail needs, the senders behind each row and warnings: rows that match nothing, rows hidden
behind an earlier row, the target's folder and size limits, and the messages waiting in review. It writes nothing; `run` and `place` record their own decision, one outcome per message together with the hash of the table, right before they act.

Mail in a folder the job leaves out (`skip_roles`, `include`, `exclude`) and mail flagged `\Deleted` is not
brought, whatever the table says.

## Mail that is only on a disk: `extract` and `dedupe`

`survey`, `sort` and `run` read a mail server or a mailbox tree. When the only copy of old mail is what a mail
program left on a disk, `extract` turns it into plain files first:

```
cmli extract apple-mail  <account-dir> --out <dir> [--domain example.org]...
cmli extract olm         <archive.olm> --out <dir> [--domain example.org]...
cmli extract eml         <tree>        --out <dir> [--domain example.org]...
cmli extract outlook-mac <profile>     --out <dir> [--domain example.org]... [--no-attachments]
cmli extract pst         <file.pst>    --out <dir> [--domain example.org]...
cmli dedupe --out merged.mbox first.mbox second.mbox ...
cmli carve <file> --domain example.org... --out hits.jsonl
```

| Kind | Reads | Notes |
|---|---|---|
| `apple-mail` | Every `.emlx` file below an Apple Mail account directory | The byte count line and the trailing property list are dropped; the message is written as it is. A `*.partial.emlx` file (some parts kept beside it or never downloaded) is written as it is too; the files Apple Mail keeps beside a message are copied to `attachments/` (those whose message is gone or damaged only without `--domain`, and they are reported; a `.emlxpart` file is copied as it is, still in the encoding of the message), the report counts such messages (`partial`; `partial_looks_whole` of them have nothing marked or seen as missing; a part that is empty without being marked, a mark that belongs to no known part, or a file smaller than its encoded length suggests, is listed in `partial_notes`), and each part that is not on the disk, or only as a file that is empty or provably cut off (a part counts when it is marked as taken out, or is empty and has a file name), is named in `attachments_unreadable` with its number and ends the run with exit 1. The folder is the nearest `*.mbox` directory. |
| `olm` | An Outlook for Mac `.olm` archive (a ZIP of one XML file per message) | When the XML holds the complete RFC 822 text it is taken as it is. Otherwise the message is rebuilt from the XML fields and carries the header `X-Cmli-Rebuilt: olm`, so a rebuilt message is never mistaken for an original. The field names are the ones the earlier script used; not checked against a real archive. |
| `eml` | Every `*.eml` file below a directory | For a cache that keeps complete messages among other files (forwarded mail inside an attachment store, an export folder). |
| `outlook-mac` | The newer Outlook for Mac's local cache: complete `.eml` messages below `Files/S0/<n>/Attachments/`, HTML bodies below `Files/S0/<n>/EFMData/` as `*.dat`, and every other file below an `Attachments/` directory | The message store itself (`HxStore.hxd`) is an undocumented format and is not read. Messages go through the sink like `eml`, with the path relative to the profile as folder. Bodies are copied byte for byte to `bodies/S0-<n>__<stem>.html`; with `--domain`, only bodies containing `@domain` or `.domain` (case-blind) are kept. Attachments are copied byte for byte to `attachments/` (the path inside `Attachments/`, `/` as `__`, safe names, no overwriting) unless `--no-attachments` is given. **The domain filter cannot be applied to attachments**: which message one belongs to is recorded only in the closed store, so every attachment is copied whether or not its message was kept. |
| `pst` | An Outlook `.pst` file (Unicode and ANSI), read with Microsoft's `outlook-pst` crate | A PST stores properties, not RFC 822 text: the transport headers, plain and HTML bodies separately, and attachments as objects. Every message is therefore **rebuilt**: the transport headers without `Content-Type`, `Content-Transfer-Encoding` and `MIME-Version`, then new MIME headers (plain text, HTML or both, UTF-8, quoted-printable or base64) and the attachments read with the crate's own attachment readers. The recipient table gives `To`/`Cc`/`Bcc`; the display properties only when the table is missing or empty. `From` is the person sending in the sender's behalf when that person has an SMTP address, else the sender, with a `Sender:` header when both differ; an Exchange address is no address and goes into `X-Cmli-Exchange-From:`. A message attached inside a message is **not** read: the library locks up on it (outlook-pst 1.2.0), so it is named in its place and in the report. A message with neither plain nor HTML body but with compressed RTF says so and carries the RTF bytes as `body.rtf.compressed`. An attachment that cannot be read is never written as an empty file: a text part in its place says so, the report gets an `attachments_unreadable` line and the run exits 1. Attachment MIME types are kept only as `token/token` in printable ASCII, and non-ASCII attachment names survive as RFC 2231 `filename*=` beside an ASCII fallback. HTML and String8 text are decoded with the code pages the message names. Every rebuilt message carries `X-Cmli-Rebuilt: pst`. A damaged message is named by folder and row number and skipped; a panic inside the reader is caught around the tables, each message and each attachment and reported the same way, and the run exits 1. |

The output directory must be new or empty (a rerun into a used directory is refused), must not lie inside the input (the
source is never written to), and receives:

| Path | Content |
|---|---|
| `eml/<folder>__<name>.eml` | One file per kept message, the bytes exactly as found (never parsed and written again). Names hold letters, digits, `.`, `_`, `-`; equal names get `-2`, `-3`. |
| `extracted.mbox` (`--mbox-name`) | The same messages in one mbox (`mboxrd` quoting), in the order found. It is a valid `takeout` source for a job. |
| `manifest.sha256` | `sha256sum`-format lines for every `.eml` file, body and attachment; `sha256sum -c manifest.sha256` inside the directory checks it. |
| `bodies/` (`outlook-mac` only) | One `<store>__<stem>.html` per kept body, the bytes exactly as found. |
| `attachments/` (`outlook-mac`, and `apple-mail` for partly downloaded messages) | The copied attachment files, streamed so no whole attachment is held in memory. |
| `attachments.jsonl` (when any attachment was copied) | One JSON object per attachment: `source`, `stored_as`, `sha256`, `size`, `suffix`. |

* `--domain` (repeatable, `@` optional, case-blind) keeps only messages that have an address of exactly that
  domain in `From`, `To`, `Cc`, `Bcc`, `Reply-To`, `Sender` or `Return-Path`. Subdomains do not match.
* An input that is not a message (a damaged file, a half-downloaded one) is named in the report, never
  quoted; everything else is still written and the exit status is 1. A PST attachment that cannot be
  read is named the same way (`Folder/3: name`, in the report and in the `attachments_unreadable`
  JSON field) and also ends the run with exit 1. `--json` prints the report as data. The text report
  prints `bodies:` and `attachments:` only when there are any.
* The inputs are never changed, and nothing is sent anywhere.

`dedupe` reads the mbox files in the order given and writes the first copy of every message. Two messages are
the same when their Message-ID is the same; without a Message-ID, when sender, date, subject and the first
2000 bytes of the body (as stored, line endings ignored) are the same. It writes a new file only (an existing
output is refused, a failed run leaves nothing behind) and reports how many messages each input added.

`carve` searches any binary file for domains — a damaged database, a memory or disk image, a store whose
format is not understood — as ASCII and as UTF-16LE, case-blind. At least one `--domain` is required; an
empty or `@`-only domain is refused with exit 2, and domains that are equal after normalization are
searched once. An existing output file is refused, and a failed run removes its partial output. The file is read in overlapping 1 MiB blocks, so a hit on a block border is
found once and a file of many gigabytes needs little memory. Each hit is one JSON line: `source`, `domain`
(as asked for), `encoding` (`ascii` or `utf16`), `offset`, `window` (the 4096 bytes each side, clamped to
the file) and `fragments` with the printable runs of at least six characters in that window, per encoding.
It proves only that the bytes are there; it does not reconstruct the message they came from.

Limits that apply to `extract`'s newer kinds: the Outlook for Mac store `HxStore.hxd` is not read at all
(bodies without headers and loose attachment files are what can be saved), and a PST message's original
MIME structure is gone, so what is written is a correct rebuilt message carrying the header
`X-Cmli-Rebuilt: pst`, not the message as it was sent. A folder whose table holds fewer messages than the
folder itself records is reported.

A message file that begins like a message counts as one: `extract` does not check that a multipart message is
complete to its end. A message, and one attachment of a `.pst` file, is held in memory as a whole.

## What `survey` keeps and `report` shows

The survey reads, for every message, the size, the flags, the date the mail arrived and a fixed set of header
lines: `Message-ID`, `In-Reply-To`, `Date`, `From`, `To`, `Cc`, `Bcc`, `Delivered-To`, `X-Original-To`,
`Envelope-To`, `List-Id`, `List-Unsubscribe`, `Precedence`, `Auto-Submitted` and `Subject`. Gmail adds its conversation id
and its labels. A survey never asks for the body of a message. Over IMAP the headers are fetched with `BODY.PEEK`,
in chunks of 500 messages, one connection, and every chunk is stored before the next is asked for.

The subject is kept decoded (RFC 2047 encoded words, folded lines joined), at most 500 characters. Subjects are
private: they stay in the inventory and never appear in a log, a report or an error text.

What is stored is the sender, the recipients with their plus parts split off, their display names, the
subjects, the dates, the sizes, the labels, whether the message names a list, an unsubscribe link, bulk mailing or an automatic sender, and the
conversation it belongs to. The file also records which messages the owner wrote (a sent folder, or Gmail's
sent label) and from that, which addresses the owner wrote to and which conversations the owner took part in.
The file holds the addresses of the owner's correspondents: it is private data and stays on the machine.

* A survey that stops (the provider's bandwidth wall ends it with status 75) continues where it stopped on the
  next run: a folder is resumed after the highest uid already stored, found by a short bisection, and a folder
  whose UIDVALIDITY changed is read again from the start. Flags and labels of messages read before are asked
  for again, since they change at the source; a server that numbers its changes (CONDSTORE) is asked for
  the changed ones only. Gmail's are read whole, with its labels.
* An inventory file belongs to one source. A job that names another account or tree is refused.
* The file has a form, and one written by an older form of this tool is never read: what it says of mail that
  arrived or left may be wrong. `survey` and `run` keep it beside the new one (`.form1`) and make a new one;
  `verify` and `empty` refuse it until then. The next `run` of a sorted job first reads every message it has no
  record of and takes a copy at the target with the same bytes and arrival date for it, so nothing is there
  twice. What was deleted or changed at the target since cannot be told from what never arrived, and is brought
  again. Where `empty` has already taken mail by an older inventory, nothing is done with it at all.
* `report --job job.toml` (or `report --store file`) prints the tables from the file alone; `--top N` sets
  the length of the top tables (200 by default) and `--json` prints the same as data.
* The survey prints what the run cost the source: bytes read, commands sent, seconds.

## Mail that is at the target already: a `jmap` source

```toml
[source]
kind = "jmap"
url = "https://mail.example.net"
user = "admin%person"            # the same login forms as [target]
password = "file:/run/secrets/target-password"
account = "person"               # the account's name in the JMAP session

[inventory]
path = "/var/tmp/cmli/person.account.sqlite"
```

`survey` asks for ids, folders, keywords, sizes, dates and the header lines listed above, never for a body, and
changes nothing, no flag either. The inventory holds each message once, with its JMAP id and every folder it is
in: `label` and `folder` in a sorting table both match any of them (folder paths as `a/b`). A later survey reads
the headers of new messages only, updates the folders of the known ones and drops what the account no longer
holds; an interrupted survey goes on the same way. Mail that arrives or gets another id while it reads is asked
for before it ends, and mail in no folder is listed as such. `sort` works on such an inventory as on any other. `run`,
`verify` and `empty` do not apply.

## `place`: sorting mail where it is

```toml
[sorting]
table = "/etc/cmli/sorting.toml"
addresses = ["person@example.net"]

[place]
from = ["Imported", "INBOX"]      # only messages in or below these folders are moved
# journal = "/var/tmp/cmli/person.place.journal"   (default: the inventory path with .place.journal)
```

```
cmli place  --job account.toml      # shows the plan and the phrase, moves nothing
cmli place  --job account.toml --confirm "place mail of person (1f0c9a2b7d4e)"
```

* Each kept message goes to the folder of its outcome: a plus part is a folder path, no plus part the inbox, a
  role the account's folder of that role. Missing folders are created, parents first. A folder of the account
  that differs only by case from a wanted one stops the run.
* Every `place` reads what is new in the account and sorts it before it plans, so nothing decided earlier is
  carried out. The phrase belongs to the job and the table (its text, `rare`, the accounts, `[place] from` and
  the version of the rules), not to the list of messages: new mail and a restart need no new phrase, a changed
  table does.
* Only messages that are in or below a folder of `from`, or in no folder at all, are touched. They are taken out of those
  folders and put into the new one; folders outside `from` that they are also in stay.
* Within the account a message is moved by setting its folders (`Email/set`): nothing is destroyed, no flag changes, and folders
  left empty stay.
* The server can give a message another id (when a reply joins two conversations); it is found again by the
  id of its content. A message whose folders are no longer what was read is left alone and counted. Each change carries the
  state it was read at (`ifInState`), and every moved message is read back.
* A message that `place` moved and the owner took back by hand stays where they put it and is counted, also
  one that had gone to another account. The journal notes each batch as done once it was read back; a batch cut
  off before that is settled at the next run by where the messages lie. `--undo` ends this for what it moves.
* At the end every message handled is looked for again: the run fails when one is in no folder.
* Before anything moves, the journal holds every move (id, folders before, folders after), readable by its owner
  only. A run that was interrupted is finished by the same command with the same phrase.
* `cmli place --job account.toml --undo <journal>` shows the way back and its phrase; with `--confirm` every
  message that is still where `place` put it goes back into the folders it was in before (before the first move,
  when `place` moved it more than once in a row). Folders that `place` created stay. Journal lines that cannot be read
  are counted in the plan and in the summary (one cut line per interrupted run is normal). A renamed folder is
  still the same folder; one that was removed is made again under its old name.

### Filing into other accounts of the same server

```toml
[sorting]
table = "/etc/cmli/sorting.toml"
max_mailboxes = 250

[[sorting.account]]                  # instead of `addresses`
account = "person"                   # its name in the JMAP session
addresses = ["person@example.net"]

[[sorting.account]]
account = "order@example.net"
addresses = ["order@example.net"]
# max_mailboxes = 500
```

The address of a `to` picks the account. An address listed for two accounts or for none is refused when the
table is read.

A message that goes to another account is copied there (`Email/copy`, the original is not destroyed by it),
the copy is read back and compared in size, SHA-256, keywords, received date and folder, and only then is the
original removed, and only while its folders and keywords are still the ones journaled. At every moment the
message has a verified copy. The journal holds the intention before the copy and the new id after it, so that
the same command finishes an interrupted run and finds a copy that was made and not yet written down. When the
other account holds the same message already in the target folder, that one is taken as the copy; anywhere else
the original stays and is counted. `--undo` brings the message back the same way and removes the copy last.

The plan shows per account the folders that exist, those to be created against the account's limit, messages
and bytes. Nothing moves when an account is missing from the session or read only, or when the login may not
add mail or create the folders there. A message that is also in a folder outside `from` is not taken to another
account. A server that asks to slow down (429, `rateLimit`, `overQuota`) is waited for, up to 75 minutes.

## A sorted run

A job with a `[sorting]` table needs no archive and no engine. `run` surveys what is new at the source, sorts,
and then imports each kept message straight into the account and folder the table names (JMAP upload and
`Email/import`, through the `cmll` library). Nothing is written at the source, which is read with `BODY.PEEK`
from folders opened read-only.

* A message is proven when the server's SHA-256 of what arrived equals that of the bytes read, and it has the
  source's arrival date and the keywords sent. It is recorded by its blob id, which stays when it is moved or
  joins a conversation. Missing keywords are set; a wrongly dated copy is brought once more.
* Servers differ in line ends. Stalwart 1.2 stores the bytes it is given. Stalwart 1.4 writes a CR before every
  LF that has none, in whatever is imported or appended (not in a message with a NUL byte or a `binary` part).
  Such a copy is not the message that was sent, so it never counts as arrived: `run` and `verify` say that the
  server changes its line ends and for how many, the message stays at the source and `empty` does not take it.
  Mail read over IMAP normally has CRLF already; files on disk often do not. Should the answer to its import be
  lost, the copy is still found and it is not brought again. Without a `[sorting]` table
  `verify` names the reason too, and one such message keeps the receipt from being written at all, like any other
  that is not proven.
* A message without an arrival date stays at the source. One from before 1970 that the target dates
  otherwise stays too. A delivery shorter than the listed size arrives as delivered and stays at the source.
  `run` counts each of these.
* Two messages with the same bytes and date are two messages and need two copies. A message the source has
  under a new place (moved or renamed there, or the folder renumbered) was brought already: the same content and
  arrival date, and the recorded place gone from the source and never seen there beside the new one, or at Gmail
  the same message id. What `empty` took from a source without Gmail's ids and the owner has put back is brought
  again.
* Outside Gmail nothing tells a message that moved from an exact double of it. The two are told apart only when
  a `run` or `verify` has seen them at the source at the same time. When one goes and the other appears between
  two such runs, or the folder is renumbered in that moment, the new one is taken for the moved one: one copy is
  then at the target for the two, and it holds all that either held. The other way round, a message that is moved
  while the folders are being read can be seen in both places and is then brought a second time.
* The same command goes on where it was stopped, at any step. An upload or import whose answer was lost is
  looked up by content, date and size among what the account names as changed, after ten seconds without a
  change there, and in the whole account before anything is sent again. Only an import the server carries out
  later than that arrives a second time: nothing is lost, and `verify` counts it as a further copy. A
  provider's limit at the source ends the run with status 75.
* A message that the target was asked to take stays open in the record until it has been read back there as it
  was sent, whatever else happens to it: not found, refused on the next try, thrown away. Should the source
  lose it while it is open, `verify` names it and gives no receipt, since nothing says that it is anywhere. The
  same holds for one that arrived otherwise than it was sent (line ends included) or with another date.
* Keywords are taken when the body is read. A later change of read, answered, flagged, draft or forwarded at
  the source is carried over by the next run as a difference, so the owner's own changes at the target stay.
* `run` brings only what no earlier run has brought. A message that was read back at the target as it was sent,
  and is deleted there since, stays deleted, also when the trash has emptied itself: `run` counts it, `verify`
  names it as not at the target, and it stays at the source. Once a run has seen that, deleting it at the source
  too does not hold up the receipt. Nor does a mail that a broken-off `empty` had announced and that is still at
  the source, except one marked `\Deleted` there: that may be `empty`'s own mark, which cannot be told from yours,
  so its copy is asked for and there is no receipt until the copy is back or the mark is taken off the mail. One moved at the target, into the trash too, is where the owner put it.
* Only such a message is ever taken for deleted. One that was never read back as it was sent, because the run was
  cut off first or because it arrived otherwise, and that is no longer in its account, is brought again, whoever
  took it: rather twice than never.
* What was brought is on record in the inventory file. Without that file everything is brought again, also
  what is still at the target.
* A message the table now sends elsewhere is not moved by `run`; it says how many, and `place` moves them. Until
  then each is checked where it lies.
* A message larger than the target takes stays at the source and is counted.

`run --limit N` brings at most the N oldest messages (by arrival date), the same ones every time; a run without
the limit goes on after them.

`run --dry-run` surveys and sorts, then shows per account what is still to bring: messages, bytes, the largest
one, how many go into which folder, folders there and to be made against the account's limit. It writes nothing to the target. A sorted run
reads an IMAP source; Takeout and Maildir sources are not supported by it yet.

## What `run` does and does not do

* The copy keeps each message's original date, read/unread state, flags and folder (or labels: one message
  with several labels is one message in several mailboxes).
* It exports mailboxes and emails only, never prunes and never rewrites the flags of mail the target already
  holds, so a repeated or resumed run adds only what is missing.
* Without a `[sorting]` table a repeated run also adds again what the owner has deleted at the target since:
  the engine compares the archive with what the target holds now. Only a sorted run keeps a record of what it
  has brought.
* Mail without a label lands in the folder named after the Takeout file it came from; renaming that
  folder is a decision for the person whose mail it is.
* A message too big for the target is not an error of the run: it stays at the source. The limit is the smaller
  of the JMAP session's `maxSizeUpload` and the job's `limits.max_message_size`. A run names the messages that
  stay.
  * A sorted run does not fetch them.
  * An unsorted run cannot tell the engine to leave messages out by size. The engine itself skips what is above
    the target's `maxSizeUpload`; a message above only the job's limit is still imported, but is named, is not
    listed in the receipt and is never emptied. `run --dry-run` names how many source messages are above the
    limit (an IMAP source is listed for this, headers and sizes only).
  * Should the engine end as partly failed, the archived messages the target does not hold are looked up. The
    run goes on only if they are exactly the ones above the limit; anything else ends it with an error.
* A dry run still lets the engine create an empty archive file; it copies no mail into it and writes nothing to the target.
* The archive is a full local copy of the source mail, kept until the owner removes it. It is not a backup.

## What `verify` proves

Three independent readings are compared. The source is listed again and its messages are read once more. The
archive is read and every stored message is hashed by cmli itself, not taken from the engine's bookkeeping. The target is asked for the SHA-256 of each message that could match (the server
computes it: JMAP Blob Management, RFC 9404; no message is downloaded).

A source message counts as proven when

* the archive holds a copy for exactly that folder, UIDVALIDITY and UID, with the size, the Message-ID and
  the bytes the source gives now, and
* the target holds a message with the archived copy's SHA-256, in as many copies as the busiest single
  mailbox needs (two identical messages in one folder need two at the target).

One copy at the target proves one source message. Where the target holds one email for two identical messages
in two folders, one of the two is proven; the other is counted on a line of its own, is not in the receipt and
stays at the source. A copy that proved a message `empty` has since taken stays that message's: one that is
missing now stops the receipt.

A copy that lies in the target's trash or junk, or below them, proves nothing, since it goes by itself. A
message that the source itself holds in trash or junk is then counted and left out of the receipt; any other
whose only copy is there is not proven.

A message larger than the job or the target allows (see above), or refused by the engine for its size and not
at the target, is counted on a line of its own. It is not expected, does not block the receipt, is not listed
in it, and so is never emptied.

A message at the target in another mailbox than the archive names is still proven (its content is safe) and
is reported as a placement difference. Mail flagged `\Deleted` at the source is not imported and not expected.
Anything not proven is listed, the command exits with status 3, and any older receipt is removed. On success
an IMAP source gets a receipt: the proven UIDs of each folder with their sizes, and for Gmail their message
ids (`X-GM-MSGID`). A Takeout or Maildir source
is verified by Message-ID and count and gets no receipt, because it is never emptied.

`verify` reads every message of an IMAP source once more, which counts against a provider's daily limit.
`target.tls_pin` is for the engine only; verification needs a target with an ordinary certificate.

### After a sorted run

`verify` on a job with a `[sorting]` table surveys and sorts again, then asks every target account anew; what
the import remembers is not enough. A message is listed in the receipt only when the target holds its content
now, one copy for each source message, with the source's arrival date, in the folder the table names or
another one that lasts (reported, not blocking). One that an earlier run put into another account than the table
names now is looked for there first, and reported the same way. A copy only in trash or spam does not count. What is not
proven is an exception: named with its number, left out of the receipt, never emptied. Keywords the owner
changes at the target are theirs and no fault.

* Every message any run of this job ever brought is asked for, also one the source no longer lists (because
  `empty` moved it to the trash, for instance). One that the target no longer holds blocks, and is named by
  number. Not so one that had arrived as sent and that a run found deleted at the target while the source still
  had it. Only a copy outside trash and spam counts for it, in whichever of the job's accounts it lies now,
  also when that is where the table had put it. A copy given to one message does not count again for one that
  `empty` took, and what `empty` took is asked for by its content: the same Gmail id with other bytes is not it.
* A message whose keywords at the source differ from what was carried over is an exception: run again.
* The receipt is rebuilt whole by every check, or removed. It lists each source folder once, under one
  UIDVALIDITY, with the size the source states, and for Gmail the `X-GM-MSGID` of every message.
* A sorted job whose source is to be emptied into its Trash names that role in `source.skip_roles`, as any job does.

## What `empty` does

`cmli empty --job job.toml --mode trash|delete [--limit N]` is the only command that changes the source. The
way the mail leaves is chosen on every call; there is no default. Without `--confirm` it only shows the plan and
prints the phrase that carries it out. The phrase names the count, the way, the login, the limit, the receipt
and a digest of the messages in the order they would leave, so a confirmation cannot be reused for another plan,
and a source that changed since the plan was shown is refused.

A message leaves only when, right before it does, the source still gives exactly the proven bytes and the target
still holds exactly these bytes as a lasting copy. So every message is read from the source once more. One that
the source no longer delivers whole, or delivers otherwise, stays; the run takes the others, then names it by
folder and uid and exits with status 3.

* it needs the receipt from `verify`: not older than a day (`receipt.max_age_hours`), made for this very job,
  and every folder in it must still have the UIDVALIDITY it recorded (a renumbered folder means the UIDs name
  other messages, so nothing at all is done);
  The receipt holds a fingerprint of the job, the sorting table and every filter: after a change of any of them,
  and for a receipt of an older version or one dated in the future, `verify` has to run again;
* source and target must not be one mailbox. A job that names the same host and account twice is refused. Since
  one mailbox can have two names, an empty folder with a name nobody has (`cmli-is-this-one-mailbox-...`) is made
  at the target before anything leaves; if the source shows it, the run is refused. The folder goes again at once.
  A target that makes no folder for the login is refused too;
* right before each portion leaves, the sizes of its messages are compared with the plan once more; other sizes
  under the same uids (a login that now reaches another mailbox) stop the run before anything of it moves;
* the first portion is a single message, and the target is asked again after it left; if anything went there with
  it, the run stops. With `delete`, too, that message goes to the Trash folder where there is one, and stays
  there. Do not empty a mailbox that another program keeps in step with the target;
* only the receipt's UIDs are touched;
* `--limit N` takes the next N proven messages that can still be moved, for a supervised first trial or for
  equal portions;
* the receipt and the journal belong to one source, login and `act_as`; another one is refused;
* before each portion the target is asked again for the copy that proves each message of it: the email must
  be there and its content must have the proven SHA-256. One missing stops the run before the portion moves.
  Each message has a copy of its own in the receipt, so of two identical messages neither leaves on the other's.
  Between the question and the removal lies a moment in which nobody else should clear the target: do not empty two
  mailboxes into each other at the same time;
* every portion is written to a journal beside the receipt (`<receipt>.journal`) before it moves: place at
  the source, size, SHA-256, target server and account. A damaged journal stops the tool; only an unfinished
  last line is dropped. Keep it with your own files;
* `trash` moves into the source's Trash folder with `UID MOVE` where the server offers it. Without it, it
  copies first and removes from the folder only after the copy was accepted; a run stopped between those two
  steps leaves a second copy in Trash when it is run again. `delete` removes at once. Gmail knows `trash`
  only (see below);
* where mail is removed and not moved, that is `UID STORE` plus `UID EXPUNGE` on exact UIDs. A plain `EXPUNGE`
  is never sent. A server without UIDPLUS is refused;
* afterwards the folder is read again and must no longer hold those UIDs;
* a run that was stopped is finished by running the command again. Where mail is marked deleted and then
  expunged (a server without `MOVE`, or `delete`), a run stopped between the two leaves those messages marked;
  they are proven at the target, later runs set them aside, and the owner's mail program expunges them;
* a Takeout or Maildir tree is never touched.

Forwarding of new mail from the old address is a setting of the old provider, not of this tool.

### Gmail

Gmail shows labels as folders: one message is in "All Mail" and in one folder per label. Removing a message from
a folder therefore need not delete it, and what it does depends on settings of the account. `empty` does not
rely on them:

* nothing is ever removed for good by this tool. `--mode delete` is refused. The one change `empty` makes is a
  `UID MOVE` from All Mail into the Trash folder. Google deletes what is in the Trash after 30 days by itself,
  or the owner empties the Trash with one click;
* a message is the one that was proven only when its UID in All Mail, its `X-GM-MSGID`, its size and its bytes
  all agree.
  A mismatch leaves it alone and is counted. Only All Mail is emptied; a message moved to Trash leaves its
  label folders with it;
* a message the owner takes back out of the Trash is left alone by later runs, also after another `verify`.
  It is known from the journal: without the journal such a message is moved again. This also holds when the
  moving run was cut off: the message is then recognised by its new UID;
* a session in which the server does not offer `X-GM-EXT-1`, but which is Gmail by its host name, its
  `[Gmail]` or `[Google Mail]` folders or the ids in the receipt, is refused in both modes;
* the job must skip the trash role, and the server must offer `MOVE` and `UIDPLUS` and declare the All Mail and
  Trash folders (whatever their localized names; a name alone is not trusted);
* the first batch is one message, the following ones are 100. After each, both folders are read back: the moved
  messages must have left All Mail and arrived in Trash, and nothing else may have gone or appeared but new
  mail. The first surprise stops the run;
* Gmail limits IMAP traffic per day (published: 2500 MB down, 500 MB up). `empty` reads every message it takes
  once more, so emptying a large mailbox takes several days; a refusal for bandwidth ends the run with status 75
  and a later run goes on.

Google does not document what `MOVE` does to a message in All Mail, which is why the folders are read back
rather than assumed. Try a new account with `--limit` first and look at it in the web interface.

## Safety properties

* The source is read-only except in `empty`, and `empty` is a separate command
  that needs a fresh receipt and a typed confirmation. It touches exact UIDs
  only; a bare `EXPUNGE` is never sent.
* cmli sets no rate limit and no thread cap of its own. A provider that cuts a
  session off (Gmail does, once a daily bandwidth budget is spent) ends the
  run with exit status 75; the run is resumed later and continues where it
  stopped.
* Passwords travel in the environment of the child process, never on a command
  line, and are never printed: what a server or the engine says is searched for every password this command
  has sent, as it went over the line, and that is blanked out, however short it is (a password of one or two
  letters leaves a text hard to read). A job file that cannot be parsed is reported by line number and
  message only.
* An `imap://` source is upgraded with STARTTLS; with `allow_cleartext` it stays in the clear, exactly as the
  engine does, so a survey and a run reach the source the same way.
* cmli keeps every message. It deletes nothing at the source unless `empty` is run, and nothing at the target
  but a wrongly dated copy it made itself, once the right one is proven.
* Within one account `place` changes which folders a message is in, and nothing else. Between accounts it
  removes a message only after its copy has been read back and compared.

## Exit status

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | failed |
| 2 | the job file or the command line is wrong |
| 3 | verification found a difference |
| 75 | the provider asked to stop for now; run again later |

## Building and testing

```
cargo test
```

Most tests run against a throwaway IMAP server that the suite starts on a loopback port, and against a
stand-in for the engine. No network and no real mailbox is involved.

The tests of a whole run use the real engine and a throwaway Stalwart server that the suite sets up in a
temporary directory (no privilege, loopback ports only). They need three programs, named in the
environment, and say so and pass without running when one is missing:

| Variable | Program |
|---|---|
| `CMLI_TEST_VANDELAY` | the Vandelay engine |
| `CMLI_TEST_STALWART` | the Stalwart server |
| `CMLI_TEST_STALWART_CLI` | the Stalwart command line tool |

`cargo test --release --test it scale -- --ignored --nocapture` times `sort` and the plan of `place` on an
inventory of 146,265 messages.

They show that an IMAP source and a Takeout tree arrive whole, that the target's own filing rules do not
touch imported mail, that a rerun adds nothing, and that new mail at the source arrives in the next run.

## Licence

LGPL-3.0-only WITH LGPL-3.0-linking-exception. See `LICENSE` and `LICENSES/`.
