# Troubleshooting

Start with these two commands:

    sudo aimilter check
    sudo tail -n 50 /var/log/aimilter/aimilter.log

If the log says nothing about a failed start, look at `journalctl -u aimilter`.
Mistakes in the configuration are only reported there, because the place of the
log file is not known yet.

For more detail, set `log_level = "debug"` in `/etc/aimilter/aimilter.conf` and
restart the service. The log then also shows the results of SPF, DKIM and DMARC,
the answer of the model, and mail that was not checked.

## The service does not start

| Message | Solution |
|---|---|
| `invalid configuration in ...` | The next lines show the place. Settings must be in the right section, and unknown ones are errors. |
| `the user aimilter does not exist` | The service starts as root and continues as this user, which the package creates. Install the package again. |
| `cannot listen on ... Address in use` | Another program uses the port. Change `listen`, and the address in the mail server. |
| `another process is listening on ...` | aimilter is already running. |

## The log file stays empty

- `journalctl -u aimilter` says `cannot write ...`: the folder and the file must
  belong to the user `aimilter`: `sudo chown -R aimilter: /var/log/aimilter`. If
  you delete the file, the service creates a new one.
- You set `log_file` to another directory than `/var/log/aimilter`: the service
  may not write there. Run `sudo systemctl edit aimilter` and add:

      [Service]
      ReadWritePaths=/the/directory

  Also adapt `/etc/logrotate.d/aimilter`, or the file grows forever.

## The model is not used

| Message | Solution |
|---|---|
| `Connection refused` | The model server is not running, or listens only on its own machine. See [installation](installation.md). |
| `busy with other messages` | Much mail at once. If it happens often, raise `max_concurrent` or use a faster model. |
| `no answer within 15s` | The model is loading or overloaded. With Ollama, set `keep_alive`; with [LM Studio](installation.md#lm-studio), load the model yourself. Otherwise raise `timeout` or lower `max_concurrent`. |
| `server answered 404` | The model is not installed, or the server does not offer `/v1/systemone`. Ollama needs version 0.35 or later. |
| `server answered 401` or `403` | `api_key` is missing or wrong. |
| `TOO LITTLE ROOM` in `aimilter check` | The context or the batch size of the model is too small for long messages, so it only sees part of them. The next line shows the reason the server gave. See [installation](installation.md#1-prepare-the-model). |
| `pictures are not read` in `aimilter check` | Nothing is wrong: this model judges text only, as the recommended one does. If it should read pictures, the reason is at the end of the line. |
| `the server ignores pictures` | It answers as if there were none, so only text is judged. Another server may show them to this model. |
| `no pictures are shown to the model for 5 minutes` | The server failed with a small test picture. The rest of the line shows the reason. Text is still judged. |
| `server answered 400` | The model refuses even a short text. The log shows the reason it gave. |
| `unexpected answer` | The server answers in another format, for example because `name` is not a decision model. |
| `paused after repeated failures` | The model failed five times in a row. Look for the first error above it. |

## A blocklist does not work

| Message | Solution |
|---|---|
| `refuses queries from this DNS server` | Use a resolver of your own, see [tuning](tuning.md). |
| `its test entry is missing` | The same, or the zone is wrong. |
| `lists everything` | The list has probably been abandoned. Disable it. |

## Mail gets no category

The header `X-AIMilter-Category` is only there if all of this is true:

- The category has `enabled = true` in `/etc/aimilter/categories/`, and the service
  was restarted since. `sudo aimilter check` lists which ones are on.
- `dry_run` is off. While it is on, only the log shows `category=`.
- The message is not marked as spam, and nothing about it is doubtful. See
  [how it works](how-it-works.md#categories).
- The model is sure enough. Lower `probability` in the file of the category, or
  say in `description` more precisely what belongs there.

| Message | Solution |
|---|---|
| `categories: NOT WORKING` in `aimilter check` | The model gave no usable answer about categories. The reason is at the end of the line. Spam is still recognised. Try another model or server, or switch the categories off. |
| `no category: ...` in the log | The same for one message. |
| `invalid category in ...` | The next lines show the mistake. All three settings are required. |
| `11 categories are enabled` | At most 10 can be on. |

If mail lands in the wrong folder, raise `probability` or change `description`,
see [tuning](tuning.md#categories).

## Nothing is remembered

The log says `started ... database=None`, and before that why:

- No `db_file` in `/etc/aimilter/aimilter.conf`. After an update from a version
  without the database, add `db_file = "/var/lib/aimilter/db.sqlite"` above the
  first section and restart the service.
- `cannot use the database ...`: the folder and the file must belong to the user
  `aimilter`: `sudo chown -R aimilter: /var/lib/aimilter`. If the folder is
  missing, create it and restart the service:
  `sudo install -d -o aimilter -g aimilter -m 750 /var/lib/aimilter`
- `it was made by another version of aimilter`: you went back to an older version,
  which cannot use the newer file. Update again, or stop the service and delete
  `/var/lib/aimilter/db.sqlite*` to start with an empty one.
- You set `db_file` to another directory than `/var/lib/aimilter`: the service
  may not write there. Run `sudo systemctl edit aimilter` and add:

      [Service]
      ReadWritePaths=/the/directory

`database not used: ...` while the service runs means that one message was
checked without the database. If the disk is slow, that can happen now and then.

Answers to your users get no `history.reply`:

- Your users' mail does not pass through this mail server, or not through
  aimilter. With `log_level = "debug"`, the log says `not checked: sent by a
  user` for every message that does.
- The sender's address is not proven: `Authentication-Results` in the message
  shows neither `dmarc=pass`, nor `dkim=pass` or `spf=pass` for the domain in
  the From header. Nothing is known about such a sender.
- The answer comes from another domain than the one your user wrote to.
- Your user's mail program sends with another address than the one in the From
  header, or the message had a `List-Id` or `List-Unsubscribe` header or more
  than 20 recipients. The log then says `noted=false`.
- The answer also goes to other users of yours who did not get mail from that
  domain: what is known must hold for every recipient.
- There is strong evidence against the message, or the model takes it for
  phishing or a scam. See [how it works](how-it-works.md#historyconf).

## Mail is not checked

If there is no `X-AIMilter` header and no line in the log:

- The client is in `trusted_networks`, or the user is authenticated. That is
  intended. With `log_level = "debug"`, the log says so. Such mail counts as
  mail of your users.
- The mail server does not use aimilter. Look for `milter` in its own log.
- With the Unix socket, the mail server may not be allowed to use it. Try the
  port instead.

## Good mail is marked or refused

Look at `findings` in the log or in the `X-AIMilter` header.

- **`sender.dmarc_fail_policy_reject`** for forwarded mail or mailing lists:
  forwarding breaks SPF and sometimes DKIM. Add the forwarding server to
  `trusted_networks` if you trust its own filter.
- **`sender.reverse_dns_missing`** or **`sender.helo_invalid`** for everybody:
  the DNS server does not work, or all mail comes through another server of
  yours. In the second case, connect aimilter to that server.
- **`message.date_invalid`** or **`message.id_invalid`** for mail of a scanner,
  printer or script: set its clock, or add it to `trusted_networks`.
- **A blocklist:** the operator's website shows why an address is listed.
- **`model.` findings:** collect such messages and [calibrate](tuning.md).

To try a message again:

    sudo aimilter scan --ip ADDRESS --helo NAME --sender SENDER message.eml

## Mail arrives late

The log shows `action=greylist` for the first attempt. The sender's server decides
when it tries again; some wait an hour. Raise `greylist` in `[actions]`, or remove
it. See [tuning](tuning.md).

## Spam gets through

- Is `dry_run = true` set? Then aimilter only watches.
- Does `sudo aimilter check` show a working model? Without it, most spam is not
  recognised.
- Is the message just a picture? The recommended model reads text only. See
  [which models read pictures](../README.md#recommended-model). `sudo aimilter scan`
  shows whether the model read the picture of a message, and why not.
- Enable one or two blocklists.
- [Calibrate](tuning.md) with your own mail.
