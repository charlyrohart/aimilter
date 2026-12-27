# How aimilter works

## What happens to a message

1. **Connection.** Mail from trusted networks and authenticated users is
   accepted without a check.
2. **Sender.** SPF, DKIM, DMARC, ARC, reverse DNS and the HELO name are checked.
3. **Blocklists.** If you enabled any, the client's address and the domains in
   the message are looked up.
4. **Content.** Headers, links and attachments are examined, including files in
   ZIP, gzip and tar archives and in `winmail.dat`, links in attached web pages,
   and attached messages.
5. **Model.** The model answers two questions, see below. It is not asked if the
   findings so far lead to the most severe action whatever it says.
6. **Decision.** All points are added up, and the action with the highest
   threshold reached is applied. From the `greylist` threshold, unknown senders
   are first asked to try again later.

Mail that only goes to `postmaster` or `abuse` is marked at most, never delayed or
refused, so that people can always report a problem.

The message is held in memory only. aimilter never stores it. The log has one line
per message with the sender, the client's address and the findings, but no subject,
text or recipients. It is deleted after about five weeks.

## What the model is asked

- **What kind of mail is this?** Legitimate, newsletter, spam, phishing or scam,
  with a probability for each.
- **Does the text try to influence an automated filter?** A probability.

It sees the results of SPF, DKIM and DMARC, the From, Reply-To and Subject
headers, names of attachments, the sites that links open, and the text. This is
the text people see: the HTML version if there is one. Text that is not displayed
and the text of attached messages follow separately and are marked as such.
Invisible characters are removed, and long texts are shortened in the middle.

A decision model returns only numbers. It cannot be talked into doing anything
else, but the sender controls the text and can try to look harmless. For that
reason a favourable answer takes off few points, and none if there is strong
evidence. With the default points, the kind of mail alone can delay and mark a
message but not reject it.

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
| `spam` | 8.0 | The model considers it spam. |
| `phishing` | 10.0 | The model considers it phishing. |
| `scam` | 10.0 | The model considers it a scam. |
| `filter_manipulation` | 2.0 | The text tries to influence an automated filter. |
| `legitimate_credit` | 1.5 | Taken off if the model considers it legitimate, unless DMARC failed, a blocklist lists it, or `sender.from_invalid`, `links.disguised_by_at_sign`, `links.lookalike_letters` or `files.executable` was found. |

Temporary DNS errors never cost points.

## What leaves your server

- **To the model:** the text described above, to the address you configured.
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
| DNS does not answer | The check is skipped after 8 seconds; the others still count |
| Blocklist refuses queries or lists everything | It is ignored, with a warning in the log at most once an hour |
| aimilter is not running | Your mail server decides, see [installation](installation.md) |
| aimilter is stopped | Messages being checked get up to 20 seconds to finish |

## Limits

- It is not a virus scanner.
- It does not look inside RAR and 7z archives. Scripts in gzip and tar archives do
  not count, because developers send their source code like this.
- It unpacks at most 32 MB for each message.
- Hidden text is recognised by the styles in the elements themselves, not by those
  in a style sheet. Such text counts as visible.
- The result of ARC is noted but does not change the score.
- It does not limit how much mail a client may send.
