# Tuning

The default points and thresholds are a starting point. They have not been
proven on your mail.

## Find the right thresholds

1. Run aimilter for a while, if you like with `dry_run = true`.
2. Sort recent mail into two folders, good mail and spam. Aim for several hundred
   messages of each kind; 50 is the minimum.
3. Run:

       aimilter calibrate --ham ~/Maildir/.Good --spam ~/Maildir/.Junk

Folders can be Maildirs, directories of message files or mbox files. Your user
needs to be able to read `/etc/aimilter/aimilter.conf`, so you may need `sudo`.

The report has four parts:

- **Current thresholds:** how much good mail each action would have hit, and how
  much spam it would have caught.
- **Suggestion:** thresholds to copy into `[actions]`. A threshold is raised if it
  hits too much good mail. It is lowered only if that catches more spam and there
  is enough good mail to judge the risk.
- **Findings:** how often each finding appears in good mail and in spam, and with
  how many points on average. A finding that is as common in both, with the same
  points, does not help; lower its points in `/etc/aimilter/scores/`. The `model.`
  findings appear in nearly every message, so look at their points.
- **Mistakes:** the messages judged wrongly. Check first that they are in the
  right folder.

Nothing is changed. Edit the configuration yourself, then restart the service.

Use recent mail. Senders replace their DKIM keys and blocklist entries expire, so
old mail looks worse or better than it did on arrival. With `--recorded`,
aimilter uses the results stored in the messages when they arrived. That avoids
the problem and does not ask the model again, but it ignores later changes to the
points.

Mail that is checked again is judged without what aimilter
[remembers](how-it-works.md#what-aimilter-remembers) about its sender: `calibrate`
does not use the database, and the people your users wrote to back then may be
forgotten by now. Only `--recorded` includes the `history.` findings.

## Change the points

The files in `/etc/aimilter/scores/` set how much each finding counts:

| File | Findings about |
|---|---|
| `sender.conf` | SPF, DMARC, reverse DNS, HELO, From |
| `message.conf` | Date, Message-ID, pictures without text |
| `links.conf` | Web links |
| `files.conf` | Attached files |
| `model.conf` | Answers of the model |
| `history.conf` | What earlier mail shows about the sender; these points are taken off |

Change a number, or set it to `0.0` to switch the finding off, then restart the
service. A missing line means the default.

## Blocklists

Every list has its own file in `/etc/aimilter/blocklists/`. All are off, because
each lookup tells the operator who sends you mail, and because many have
conditions. Read the comment in the file, then set `enabled = true` and run
`sudo aimilter check`.

- Two or three lists are enough. Their points add up, so a sender on several
  lists is quickly rejected.
- Many lists refuse queries from public or shared DNS servers. `check` shows
  that. Run a resolver of your own, such as Unbound, on the mail server and set
  `dns_server = "127.0.0.1:53"`. It must not forward to a public DNS server.
- To add another list, create a file with the same settings. Its name appears in
  logs and headers.

## Categories

Every category has its own file in `/etc/aimilter/categories/`, and all are off.
With `enabled = true`, mail of that kind gets the header `X-AIMilter-Category`
with the name of the file, see
[installation](installation.md#sorting-mail-into-folders).

| File | Kind of mail |
|---|---|
| `newsletter.conf` | News and articles that go to many readers at once |
| `promotion.conf` | Advertising of companies and shops that is not taken for spam |
| `notification.conf` | Automatic notices that only report something |
| `receipt.conf` | Invoices, receipts and confirmations of orders, bookings and deliveries |
| `social.conf` | Notices of social networks and forums |

- `description` is what the model is told about this kind of mail. Say what it is
  and, if it gets mixed up with another, what it is not.
- `probability` is how sure the model must be, from 0.5 to 1.0. Raise it if mail
  lands in the wrong folder: mail in a wrong folder is mail nobody reads. Below
  it, the message has no header and stays in the inbox.
- Switch on only what people will sort. The model is asked about all of them
  with every message, and at most 10 can be on.
- To add a category, create a file with the same settings. Its name is the value
  of the header and may contain small letters, digits, "-" and "_", 32 at most.
  The name `other` is taken: it stands for mail of no category.
- Start with `dry_run = true` or without rules in the mail programs, and look for
  `category=` in the log.
- Watch `model_ms` in the log when you switch the first one on: the model has one
  more question to answer.

See [how it works](how-it-works.md#categories) for what gets no category.

## Greylisting

Mail from unknown senders that reaches the `greylist` threshold is refused with
"try again later". Mail servers keep such a message and try again by themselves,
usually within minutes. Many spam programs do not, and blocklists get time to
notice the others. After five minutes the retry is accepted, and the sender is
known to these recipients for 30 days.

Known senders are kept in the database. Without `db_file`, they are asked to wait
once more after a restart of the service.

The model is not asked again about a message that comes back unchanged.

- Greylisting does not stop spam sent through real mail servers. It arrives a few
  minutes later, marked if it reaches `mark_as_spam`.
- A lower threshold stops more spam but delays more good mail. Newsletters and
  login codes suffer most.
- To switch it off, remove `greylist` from `[actions]`.

## Speed

- `model_ms` in the log is the time the model needed. If it is often close to
  `timeout`, the model is too slow or `max_concurrent` is too high for it.
- With Ollama, set `keep_alive`, so that the model stays loaded.
- A smaller `max_text` makes answers faster but shows the model less.
- If `aimilter check` says that the model has too little room, every long message
  takes several questions. Load the model with a longer context or a larger batch size, see
  [installation](installation.md#1-prepare-the-model).
- Pictures take longer than text. If the model needs more than `timeout` for them,
  only the text is judged. Try it with `aimilter scan` and a message that is just a
  picture, and raise `timeout` if it says `no answer within`.

## Changing the model

Set `name` in `[model]`, run `sudo aimilter check`, and calibrate again. Models differ in how
sure they are of their answers, so thresholds that suit one may not suit another.

If the new model reads pictures, include messages that are just a picture in both
folders: scams, and photos that people send each other.
