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
| `survey` | Reads the source without touching it and reports what an import would bring: messages, bytes, unread, folders or labels, messages without a `Message-ID`, repeated ids, messages over the target's size limit. Headers and sizes only, no bodies, no writes. | available |
| `run` | Drives the import and the export for one job. A rerun converges instead of duplicating. | planned |
| `verify` | Compares the source listing, the engine's archive and the target, message by message, and writes a receipt. | planned |
| `empty` | Removes from the source exactly the messages the receipt proves are in the target. Never part of any default flow. | planned |

## Sources

| Kind | Reads | Notes |
|---|---|---|
| `imap` | Any IMAP server | Gmail is recognised by its `X-GM-EXT-1` extension: every message is read once through All Mail and its labels are kept, not one copy per label. |
| `takeout` | A Google Takeout tree, or any tree of `.mbox` files | Labels come from `X-Gmail-Labels`. |
| `maildir` | A local Maildir++ tree | |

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

[limits]                          # copied from the target server's declaration
max_message_size = 26214400
max_mailboxes = 250
```

## Safety properties

* The source is read-only except in `empty`, and `empty` is a separate command
  that needs a fresh receipt and a typed confirmation. It deletes exact UIDs
  only; a bare `EXPUNGE` is never sent.
* cmli sets no rate limit and no thread cap of its own. A provider that cuts a
  session off (Gmail does, once a daily bandwidth budget is spent) ends the
  run with exit status 75; the run is resumed later and continues where it
  stopped.
* Passwords travel in the environment of the child process, never on a command
  line, and are never printed. A job file that cannot be parsed is reported by
  line number and message only.
* cmli keeps every message. It deletes nothing at the source unless `empty` is
  run, and nothing at the target, ever.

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

The tests run against a throwaway IMAP server that cmli's own test suite
starts on a loopback port. No network and no real mailbox is involved.

## Licence

LGPL-3.0-only WITH LGPL-3.0-linking-exception. See `LICENSE` and `LICENSES/`.
