# Blocklists

DNS blocklists are public lists of addresses and domains that send spam. aimilter
can ask them about every message and add points if they know the sender or a link.

Every file ending in `.conf` in this directory is one list. All are off until you
switch them on, because each lookup tells the operator of the list who sends you
mail, and because many have conditions.

## The files

| File | Type | Points | Lists |
|---|---|---|---|
| `0spam.conf` | ip | 2.0 | Addresses that send spam |
| `blocklist-de.conf` | ip | 3.0 | Addresses that attacked a server in the last 48 hours |
| `nordspam.conf` | ip | 4.0 | Addresses that send spam |
| `nordspam-domain.conf` | domain | 4.0 | Domains used in spam |
| `psbl.conf` | ip | 3.0 | Addresses that sent mail to spam traps |
| `spamcop.conf` | ip | 4.0 | Addresses recently reported for spam |
| `spamhaus.conf` | ip | 12.0 | Addresses that send spam or should not send mail directly |
| `spamhaus-domain.conf` | domain | 7.0 | Domains used in spam |
| `surbl.conf` | domain | 5.0 | Domains used in spam, phishing and malware |
| `uceprotect.conf` | ip | 3.0 | Single addresses that send spam |
| `uribl.conf` | domain | 5.0 | Domains used in spam |

The comment in each file says who may use the list and how much. Some are free for
small or non-commercial use only.

## Switch one on

1. Read the comment in its file.
2. Set `enabled = true`.
3. Run `sudo aimilter check`. It asks the list for an entry that is always there,
   and must say `ok`.
4. Restart the service: `sudo systemctl restart aimilter`.

If the list knows the sender, its name and points are in the log and in the
`X-AIMilter` header, for example `spamcop=4.0`.

## The settings

All but `test` are required.

| Setting | Meaning |
|---|---|
| `enabled` | Whether to ask this list. |
| `type` | `"ip"` for a list of addresses: the client that sends the message is looked up. `"domain"` for a list of domains: the sender's domain and those of the links are looked up, 50 at most. |
| `zone` | The DNS zone of the list. If the operator gave you a key, it is usually part of it. |
| `points` | Added to the score if there is an entry. A list counts once, however many domains of a message it has. |
| `test` | An entry the list always has, for `aimilter check`. Only needed if it is not the usual one: `2.0.0.127` for addresses, `test` for domains. |

## Add your own

Create a file with these settings. Its name without `.conf` is shown in the log and
in the header. It may contain letters, digits, `-`, `_` and `.`. For example
`example.conf`:

    enabled = true
    type = "ip"
    zone = "bl.example.org"
    points = 3.0

## Good to know

- **Two or three lists are enough.** Their points add up, so a sender on several
  lists is quickly refused. By default a message is marked from 8 points and
  refused from 12.
- **Use a DNS server of your own.** Many lists refuse queries from public or shared
  ones, and `check` shows that. Run one such as Unbound on the mail server, do not
  let it forward to a public one, and set `dns_server = "127.0.0.1:53"` in
  `aimilter.conf`.
- **An entry is strong evidence.** Nothing is taken off the score then, neither for
  a good opinion of the model nor for a sender your users know, and the message
  gets no category.
- **A list that fails does no harm.** If it does not answer, refuses the query or
  lists everything, it adds no points.
- **A key belongs in no public place.** These files can be read by all users of the
  server. If `zone` holds a key, run `sudo chmod 640` on the file: the service
  reads it as root.
- **To stop using a list**, set `enabled = false`. If you delete a file that came
  with aimilter, an update may bring it back.

More: `man aimilter.conf`, and
[tuning](https://github.com/charlyrohart/aimilter/blob/main/docs/tuning.md#blocklists).
