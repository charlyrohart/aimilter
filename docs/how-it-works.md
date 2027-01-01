# How aimilter works

## What happens to a message

1. **Connection.** Mail from trusted networks and authenticated users is
   accepted without a check. It counts as mail of your users, and aimilter notes
   whom it goes to, see [below](#what-aimilter-remembers).
2. **Sender.** SPF, DKIM, DMARC, ARC, reverse DNS and the HELO name are checked.
3. **Blocklists.** If you enabled any, the client's address and the domains in
   the message are looked up.
4. **Content.** Headers, links and attachments are examined, including files in
   ZIP, gzip and tar archives and in `winmail.dat`, links in attached web pages,
   and attached messages.
5. **History.** aimilter looks up whether the message answers one of your users,
   whether the recipient has written to the sender, and what earlier mail of the
   sender was like.
6. **Model.** The model answers two questions, or three if you use
   [categories](#categories), see below. It is not asked if the findings so far
   lead to the most severe action whatever it says.
7. **Decision.** All points are added up, and the action with the highest
   threshold reached is applied. From the `greylist` threshold, unknown senders
   are first asked to try again later.

Mail that only goes to `postmaster` or `abuse` is marked at most, never delayed or
refused, so that people can always report a problem.

The message is held in memory only. aimilter never stores it. The log has one line
per message with the sender, the client's address, the findings and the category if
there is one, but no subject, text or recipients. It is deleted after about five weeks.

## What aimilter remembers

A message alone does not show whether the sender is a stranger. So aimilter
keeps a few facts in the database `/var/lib/aimilter/db.sqlite`:

| What | Learned from | Kept |
|---|---|---|
| Whom your users write to | Mail from trusted networks and authenticated users that a user wrote, see below | 6 months after the last message |
| Which messages your users sent, to recognise the answers | The same | 6 months |
| Who has written to whom, and how often that mail was accepted or taken for spam | Mail that was checked | 5 to 6 months |
| Senders that passed greylisting | Mail that was delayed | 30 days after the last message |
| Answers of the model, so that it is not asked twice about the same message | Mail that was checked | 3 days |

- **No readable data.** Addresses and message IDs are stored as hashes, and no
  subject or text is stored at all. Nobody can read from the database who
  writes to whom. Somebody who has the file and guesses two addresses can test
  whether they exchanged mail.
- **Nothing is kept for longer.** Every entry has a date after which it is
  ignored, and it is deleted within the hour. Nothing is older than six months.
- **Only proven addresses count.** A sender is recognised only if DMARC, a DKIM
  signature or SPF proves the address in the From header. Anybody can write
  any address there.
- **An answer must fit the message.** A message counts as an answer only if it
  goes to the user who wrote the message it names, and comes from a domain that
  message went to. The ID alone proves nothing: that of a message to a mailing
  list is public.
- **A program does not choose whom to write to.** An absence note to a stranger
  does not make the stranger known. Automatic mail of your users is left out:
  absence notes, read receipts, mailings, mail of mailing lists, and mail to
  more than 20 recipients.
- **Only what the user wrote counts.** Mail of a user is noted only if the
  address in its From header is the address it was sent from. A mailbox that
  forwards its mail sends what strangers wrote, and a From header alone could
  name a colleague.
- **What one recipient knows does not help with the others.** A message to
  several recipients gets points off only for what holds for each of them.
  Incoming mail to more than 20 recipients is not counted at all.
- **It never delays mail.** If the database is damaged, full or slow, mail is
  checked without it. A damaged file is put aside as `db.sqlite.broken` and a new
  one is started.
- **It cannot fill the disk.** The file cannot grow beyond 4 GB. When it is
  full, the entries that would expire first are dropped: first what mail from
  outside left behind, then what your users' mail showed.

To make aimilter forget everything, stop the service and delete the files
`/var/lib/aimilter/db.sqlite*`. Without `db_file` in the configuration, the same
facts are kept in memory until the service stops.

The database belongs to one server. Two mail servers do not share what they know.
`aimilter scan` and `aimilter calibrate` do not use it.

## What the model is asked

- **What kind of mail is this?** Legitimate, newsletter, spam, phishing or scam,
  with a probability for each. The model judges what the sender wants, not how
  the message is written: mail that tries to sell or promote something the
  recipient did not ask for is spam, however polite and personal it is. A way to
  unsubscribe, a real company as sender or "Re:" in the subject do not count. A
  newsletter is bulk mail that informs and does not sell.
- **Does the message try to influence an automated filter?** A probability.
- **Which category is it?** Only if you switched on at least one, see
  [categories](#categories).

It sees the results of SPF, DKIM and DMARC, what aimilter remembers about the
sender, the From, Reply-To and Subject headers, names of attachments, the sites
that links open, and the text. This is the text people see: the HTML version if
there is one. Text that is not displayed and the text of attached messages follow
separately and are marked as such. Invisible characters are removed, and long texts
are shortened in the middle.

It is also told which domain these checks prove and where the links go, for
example "github.com; all links in the email go to it" or "microsoft.com; links in
the email also go to live.com, aka.ms". aimilter works out the registered part of
each name, because a model gets that wrong: `microsoft.com.evil.net` is `evil.net`.
Which domains belong to which company is left to the model. If it knows a proven
domain as the organisation's own, that organisation is writing, and its invoice or
security warning is not a forgery. This takes no points off by itself. Anybody can
prove a domain of their own, and well-known services pass on what strangers write,
such as comments, shared files and payment requests: the model still judges what
the message wants.

About the sender it is told, for example, "the recipient has written to this
sender" or "no record that the recipient has written to this sender; no record of
an earlier message from this sender to the recipient; records go back 90 days".
Only this can show that mail was asked for: a message that claims to follow up on
a talk proves nothing. A request for money reads differently from a stranger than
from somebody the recipient writes to every week.

A missing record is not proof. The database may be new, and users may send mail
through another server. So the model is told that there is no record, and how far
the records go back. For mail to more than 20 recipients nothing is looked up, and
the model is told that instead.

A decision model returns only numbers. It cannot be talked into doing anything
else, but the sender controls the text and can try to look harmless. For that
reason a favourable answer takes off few points, and none if there is strong
evidence. With the default settings, the kind of mail alone can mark a message but
not reject it.

### Categories

For every category that is switched on in `/etc/aimilter/categories/`, the model
is told what that kind of mail is, and it returns a probability for each of them
and for "other". The most probable category is named in the header
`X-AIMilter-Category` if the model is as sure of it as the file asks for. Mail
programs can sort such mail into folders, see
[installation](installation.md#sorting-mail-into-folders).

- **It is one more question in the same request.** The model is not asked a
  second time. The question is as long as your descriptions, and that room is
  taken from the text of long messages. With all categories off, the model is
  asked exactly what it was asked before.
- **It does not change the score.** Marking and refusing do not depend on it.
- **It names a kind of mail, not a verdict.** The sender writes the text the
  model reads, so a sender can make a message look like a receipt. A folder does
  not make mail genuine.
- **Doubtful mail gets none.** There is no header if the message is marked as
  spam, or if the model gives 20 % or more to phishing and scam together, or to an
  attempt to influence a filter. Nor is there one if DMARC failed, a blocklist
  lists the message, or `sender.from_invalid`,
  `links.disguised_by_at_sign`, `links.lookalike_letters` or `files.executable`
  was found.
- **A sender outside cannot set it.** A header of this name that comes with a
  message is removed, also while all categories are off. Mail of your users and
  from `trusted_networks` is not checked and keeps its headers, this one too.
- **What must be read soon stays in the inbox.** The model is told that mail of a
  person, login codes, password resets and security warnings are "other".
- **It is the same for all recipients.** Each user decides with their own rules
  what to do with it.
- **It never costs the spam check.** If the model gives no usable answer to this
  question, its other answers count as always, the message has no header, and
  the log has a warning. `aimilter check` shows it.

In dry-run mode the header is not added, like `X-Spam-Flag`: rules of mail
programs act on both. The log shows `category=newsletter` instead.

None of this has been tried with a real model yet: neither the descriptions nor
the probability of 0.7, and not what the third question costs in time.

### Pictures

If a message has hardly any text and the model reads pictures, it is asked a second
time, with the pictures inside the message, and that answer counts. It gets at most
three PNG, JPEG or WebP pictures: first those that the text shows, the largest
first. If the server refuses them, each is tried alone, and the most suspicious
answer counts. The text is always judged alone first, so pictures never take time
from it: each question has the full `timeout`.

Servers do not say whether a model reads pictures. aimilter finds out with a small
picture of its own when the first message with one arrives, and writes the result
to the log. If the model reads none, only text is judged, and aimilter tries again
after a day. `sudo aimilter check` shows the result at once.

What the model does not see:

- Pictures linked from the web. They are never fetched, because that would tell the
  sender that the address is in use.
- Icons, files above 7 MB, pictures above 25 megapixels, GIF pictures, and pictures
  in PDF files, `winmail.dat` or attached messages.
- The address in a QR code. It is not decoded, so it is not compared with
  blocklists either.
- A picture cut into many thin strips. Parts less than 32 pixels high or wide count
  as icons.
- Writing that only the transparency of a picture shows. Some servers drop it, and
  the model then sees an even area.
- Pictures that need more room than the model has. A larger context helps, see
  [installation](installation.md#1-prepare-the-model).

## Findings

These are the default points. To change them, edit the files in
`/etc/aimilter/scores/`. A blocklist has its points in its own file and appears
under its own name.

In the log and in headers, a finding has the name of its file and setting:
`files.executable=12.0` comes from `executable` in `files.conf`.

### sender.conf

| Setting | Points | Meaning |
|---|---|---|
| `spf_fail` | 2.0 | SPF says the client may not send for this domain. |
| `spf_softfail` | 1.0 | SPF says the client probably may not send for this domain. |
| `spf_missing` | 0.5 | The domain has no usable SPF record. |
| `dmarc_fail_policy_none` | 1.0 | DMARC failed and the domain only wants reports. |
| `dmarc_fail_policy_quarantine` | 4.0 | DMARC failed and the domain asks for quarantine. |
| `dmarc_fail_policy_reject` | 8.0 | DMARC failed and the domain asks for rejection. |
| `reverse_dns_missing` | 1.5 | The client's address has no matching name in DNS. |
| `from_invalid` | 8.0 | The From header is missing, malformed or names senders in several domains. DMARC cannot check such mail, so forgers use this to avoid it. |
| `helo_invalid` | 1.5 | The client gave no full name in HELO, or gave ours. |
| `other_address_in_name` | 2.0 | The sender's display name shows an address of another domain. |

The SPF findings do not count if DMARC passes or a DKIM signature of the domain in
the From header is valid: forwarding breaks SPF, but the sender is known. A mailing
list may show the author's address in the name ("joe@example.org via Group").

### message.conf

| Setting | Points | Meaning |
|---|---|---|
| `date_invalid` | 1.0 | The Date header is missing, unreadable or more than 2 hours in the future. |
| `id_invalid` | 1.0 | The Message-ID header is missing or malformed. |
| `image_without_text` | 2.0 | A large picture from the web and hardly any text, so the model has little to judge. |

### links.conf

| Setting | Points | Meaning |
|---|---|---|
| `disguised_by_at_sign` | 4.0 | A link has a site name before an @ sign, which browsers ignore. |
| `ip_address` | 2.5 | A link opens a public IP address. |
| `lookalike_letters` | 4.0 | A link uses foreign letters that look like Latin ones. |

### files.conf

| Setting | Points | Meaning |
|---|---|---|
| `executable` | 12.0 | An attachment, or a file in an attached ZIP, gzip or tar archive, is a program, script, shortcut or disk image. Enough to reject the message. |
| `office_macros` | 3.0 | An Office file with macros, or of a type made for them, such as .xlsm. |
| `encrypted_zip` | 2.5 | A ZIP attachment is encrypted. |
| `unreadable_archive` | 2.0 | An archive that aimilter cannot look into, such as RAR, 7z and damaged ones. |
| `web_page` | 2.0 | An attachment is a web page or SVG image. |

### model.conf

These points are multiplied by the probability the model returns.

| Setting | Points | Meaning |
|---|---|---|
| `spam` | 10.0 | The model considers it spam. |
| `phishing` | 10.0 | The model considers it phishing. |
| `scam` | 10.0 | The model considers it a scam. |
| `filter_manipulation` | 2.0 | The text tries to influence an automated filter. |
| `legitimate_credit` | 1.5 | Taken off if the model considers it legitimate, unless DMARC failed, a blocklist lists it, or `sender.from_invalid`, `links.disguised_by_at_sign`, `links.lookalike_letters` or `files.executable` was found. |

### history.conf

These points are taken off. See [what aimilter remembers](#what-aimilter-remembers).

| Setting | Points | Meaning |
|---|---|---|
| `reply` | 2.0 | The message answers one that the recipient sent to the sender's domain. |
| `correspondent` | 2.0 | The recipient has written to the sender. |
| `known_sender` | 1.0 | The sender has written to the recipient for at least a week: three accepted messages or more, and at most one in six taken for spam. |

Nothing is taken off if DMARC failed, a blocklist lists the message, or
`sender.from_invalid`, `links.disguised_by_at_sign`, `links.lookalike_letters` or
`files.executable` was found. Nothing is taken off either if the model gives
phishing and scam together a probability of 50 % or more: the account of a known
sender may have been taken over, and such mail comes as an answer to a real
message.

A sender that is not known loses nothing: most first messages are honest.

Temporary DNS errors never cost points.

## What leaves your server

- **To the model:** the text and pictures described above, to the address you
  configured.
- **To DNS:** lookups for SPF, DKIM, DMARC, ARC and reverse DNS, as any mail
  server makes them.
- **To blocklists you enabled:** the address of each client, or the domains in
  each message.

Nothing else is sent anywhere.

## When something fails

| Problem | What happens |
|---|---|
| Model does not answer | Decision without the model, or temporary refusal if you set `on_failure = "tempfail"`. After five failures in a row, the model is left alone for 30 seconds. |
| Model has no room for a long text | It is asked again with a shorter one. `aimilter check` shows this. |
| Model refuses a picture or does not answer in time | The text of this message has already been judged, and that counts. With `log_level = "debug"` the log shows the reason. If the model does not take a picture of aimilter either, pictures are left out for 5 minutes. |
| Model gives no usable answer about categories | The message is judged as always and has no category. The log has a warning. |
| DNS does not answer | The check is skipped after 8 seconds; the others still count |
| Database fails or does not answer within 2 seconds | Mail is checked without it, with a warning in the log at most once a minute. After a missing answer it is left alone for a minute. |
| Database is full | The entries that would expire first are dropped, with a warning in the log. The message that found it full is checked without it. |
| Blocklist refuses queries or lists everything | It is ignored, with a warning in the log at most once an hour |
| aimilter is not running | Your mail server decides, see [installation](installation.md) |
| aimilter is stopped | Messages being checked get up to 35 seconds to finish |

## Limits

- It is not a virus scanner.
- It does not look inside RAR and 7z archives. Scripts in gzip and tar archives do
  not count, because developers send their source code like this.
- It unpacks at most 32 MB for each message.
- Hidden text is recognised by the styles in the elements themselves, not by those
  in a style sheet. Such text counts as visible.
- The result of ARC is noted but does not change the score.
- It does not limit how much mail a client may send.
- It knows whom your users write to only if their mail passes through the same
  mail server, and only from the day the database was created.
