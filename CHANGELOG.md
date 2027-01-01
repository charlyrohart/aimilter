# Changes

## Unreleased

- A package repository for `dnf` and `apt`: updates of aimilter now come with
  those of your system. See the [installation guide](docs/installation.md#2-install-the-package).
- A database, `/var/lib/aimilter/db.sqlite`, keeps what aimilter knows about
  senders. Addresses are stored as hashes, no text is stored, and everything is
  deleted after six months at most. Set `db_file` in `aimilter.conf` to use it:
  after an update, add `db_file = "/var/lib/aimilter/db.sqlite"` above the first
  section. Without it, the same is kept in memory until the service stops.
- The log is now `/var/log/aimilter/aimilter.log`, and the service may write
  only in the folders `/var/log/aimilter` and `/var/lib/aimilter`. After an
  update, change `log_file` in `aimilter.conf`: with the old path, the log goes
  to the systemd journal.
- Mail from trusted networks and authenticated users is still not checked, but
  aimilter now notes whom it goes to.
- New findings in `scores/history.conf`, all taking points off: the message
  answers one of your users, the recipient has written to the sender, or the
  sender has written before.
- The model is told what is known about the sender, and how far the records go
  back if something is missing from them.
- The model is told which domain the sender checks prove, such as
  `microsoft.com` for mail from `accountprotection.microsoft.com`, and whether
  the links go to that domain or to others. If it knows the domain as the
  organisation's own, an invoice or a security warning from it is not a
  forgery. Genuine mail of well-known companies is less easily taken for a scam.
- The model is asked what the sender wants, not how the message is written.
  Mail that tries to sell or promote something the recipient did not ask for is
  spam, however polite it is, and whether or not it has a way to unsubscribe or
  "Re:" in the subject. Newsletters that advertise now count as spam too: if
  that marks mail you want, lower `spam` in `scores/model.conf`.
- The model is not asked again about a message that comes back after greylisting.
- Models that read pictures, such as `clef-flash:9b`, get the pictures inside
  messages that have hardly any text. There is nothing to set: aimilter finds out
  by itself whether the model reads them, and `aimilter check` shows it. The
  recommended model reads text only.
- Categories: the header `X-AIMilter-Category` names the kind of a message, so
  that mail programs can sort mail into folders. Newsletters, advertising,
  automatic notices, receipts and notices of social networks each have a file in
  the new directory `/etc/aimilter/categories/`, and you can add your own. All
  are off by default. With one or more switched on, the model gets one more
  question in the same request. A header of this name that comes with mail from
  outside is removed.
- The directories `scores`, `blocklists` and `categories` each have a `README.md`
  that explains the files in them and how to use them.
- The model gets 15 seconds for an answer by default instead of 10. An
  `aimilter.conf` that sets `timeout` keeps its value.
- When it stops, the service gives messages being checked 35 seconds instead of 20.
- Senders that passed greylisting are remembered across restarts, for 30 days
  instead of 35.

## 1.0.0

First release.

- Milter for Postfix and Sendmail, on a TCP port or a Unix socket
- Sender checks: SPF, DKIM, DMARC, ARC, reverse DNS, HELO name
- Content checks: links, headers and attachments, including files in ZIP, gzip
  and tar archives
- A decision model through Ollama, LM Studio, vLLM or SGLang
- Marks, delays (greylisting) or rejects mail by score, or only logs with
  `dry_run`
- 11 DNS blocklists, all off by default
- `aimilter check`, `scan` and `calibrate`
- RPM and DEB packages for x86_64 and arm64
