# Installation

## 1. Prepare the model

You need a server that offers `/v1/systemone`, and a decision model. We recommend
[`nemotron-3.5-decision:8b`](https://ollama.com/library/nemotron-3.5-decision), the default in
the configuration. The easiest server is [Ollama](https://ollama.com) 0.35 or later:

    ollama pull nemotron-3.5-decision:8b

This model reads text only. [`clef-flash:9b`](https://ollama.com/library/clef-flash) is an
alternative that also reads pictures, for scams that are just a picture. It needs
Ollama 0.35.1. Both need a GPU with enough memory, about 9 and 12 GB. There is
nothing to set for pictures: `sudo aimilter check` shows whether the model reads
them.

vLLM and SGLang also work if they support the model; see its model card. For LM
Studio, see [below](#lm-studio).

A long message or a large picture needs more than 4096 tokens, which is all that
Ollama allows by default on a GPU with less than 24 GB. In that case add this in the next step:

    Environment="OLLAMA_CONTEXT_LENGTH=16384"

If the model runs on another machine, Ollama must accept connections from the
network. On that machine, run `sudo systemctl edit ollama` and add:

    [Service]
    Environment="OLLAMA_HOST=0.0.0.0"

Ollama has no login, and the text of your mail is sent to it, with pictures if the
model reads them. Use a private network, and let the firewall accept only the mail
server. For a connection over other networks, put a proxy with HTTPS and a key in
front of it and set `api_key`.

### LM Studio

[LM Studio](https://lmstudio.ai/docs/developer/jev-compat/systemone) usually listens on
port 1234. `lms ls` shows the name of the model:

    [model]
    url = "http://192.0.2.20:1234"
    name = "turintech/clef-artemis"

- **Load the model yourself.** If LM Studio loads it at the first message, it
  [unloads it](https://lmstudio.ai/docs/developer/core/ttl-and-auto-evict) after an
  hour without mail, and the next message may time out.
- **Long messages** must fit into the batch size of the model, not only into its
  context. [Load it](https://lmstudio.ai/docs/developer/rest/load) with enough of both:

      curl http://localhost:1234/api/v1/models/load -H "Content-Type: application/json" \
        -d '{"model": "turintech/clef-artemis", "context_length": 16384, "eval_batch_size": 8192}'

  If `aimilter check` still reports `TOO LITTLE ROOM`, set `max_text = 8000`.
- **Speed:** if it answers one question after the other, set `max_concurrent = 1`. If
  the longest text takes more than about 5 seconds in `aimilter check`, set
  `timeout = "30s"`.
- **Login:** if you turned on authentication, set `api_key` to the token.

## 2. Install the package

There are packages for x86_64 (`amd64`) and arm64 (`aarch64`). They need glibc 2.38 or
later: Fedora 39, RHEL 10, Debian 13, Ubuntu 24.04 or newer. For older systems, [build the program](../README.md#build) there.

### Fedora, RHEL and similar

    sudo curl -fo /etc/yum.repos.d/aimilter.repo \
      https://charlyrohart.github.io/aimilter/aimilter.repo
    sudo dnf install aimilter

At the first installation, `dnf` shows the key that signs the packages and asks
whether to import it.

### Debian and Ubuntu

    sudo curl -fo /etc/apt/keyrings/aimilter.asc \
      https://dl.cloudsmith.io/public/charlyrohart/aimilter/gpg.key
    sudo curl -fo /etc/apt/sources.list.d/aimilter.sources \
      https://charlyrohart.github.io/aimilter/aimilter.sources
    sudo apt update
    sudo apt install aimilter

If `curl` is missing, install it first with `sudo apt install curl`.

### Updates

New versions come with the other updates of your system, and aimilter restarts if
it is running. To update only aimilter:

    sudo dnf upgrade --refresh aimilter                          # Fedora, RHEL
    sudo apt update && sudo apt install --only-upgrade aimilter  # Debian, Ubuntu

Files in `/etc/aimilter/` that you have changed are kept. `dnf` puts the new version
of such a file next to it, with the ending `.rpmnew`; `apt` asks what to do.

If you installed a downloaded package before, add the repository in the same way.
There is no need to remove anything.

### Without the repository

Download the package for your system from the
[latest release](https://github.com/charlyrohart/aimilter/releases/latest). You then
have to look for new versions yourself.

    sudo dnf install ./aimilter-*.rpm      # Fedora, RHEL and similar
    sudo apt install ./aimilter_*.deb      # Debian, Ubuntu

### Removing the repository

    sudo rm /etc/yum.repos.d/aimilter.repo                                            # Fedora, RHEL
    sudo rm /etc/apt/sources.list.d/aimilter.sources /etc/apt/keyrings/aimilter.asc   # Debian, Ubuntu

## 3. Configure

In `/etc/aimilter/aimilter.conf`, set `url` to the address of the model. With
Ollama, also set `keep_alive = "24h"`; otherwise it unloads the model when there
is no mail for a while, and the next message may time out.

aimilter acts on mail as soon as the mail server uses it. To watch first, remove
the `#` before `dry_run = true`: it then only logs what it would do. That is a good
idea until you have seen it work with your mail. Then check and start:

    sudo aimilter check
    sudo systemctl enable aimilter
    sudo systemctl restart aimilter

## 4. Connect the mail server

aimilter listens on port 8896 of the local machine. OpenDKIM, OpenDMARC and other
common milters use different ports, so they can run next to it.

### Postfix

In `/etc/postfix/main.cf`:

    smtpd_milters = inet:127.0.0.1:8896
    milter_default_action = accept

If you already have milters, such as OpenDKIM to sign your outgoing mail, add
aimilter to the list, separated by a comma.

With `accept`, mail is delivered unchecked while aimilter is not running. The
default, `tempfail`, makes senders try again later. Then:

    sudo postfix check && sudo systemctl reload postfix

### Sendmail

In `/etc/mail/sendmail.mc`, before the `MAILER` lines:

    INPUT_MAIL_FILTER(`aimilter', `S=inet:8896@127.0.0.1, T=R:60s;E:5m')dnl

Without an `F=` flag, mail is delivered unchecked while aimilter is not running.
Add `F=T` to make senders try again later. Then:

    sudo make -C /etc/mail && sudo systemctl restart sendmail

### Unix socket

Instead of the port, you can use `/run/aimilter.sock`: write
`unix:/run/aimilter.sock` for Postfix and `S=local:/run/aimilter.sock` for
Sendmail. The user of the mail server needs access:

    sudo usermod -aG aimilter postfix && sudo systemctl restart postfix

This does not work if `smtpd` is chrooted, as it is by default on Debian. SELinux
may need a local policy.

## 5. See whether it works

Send yourself a message from outside and look at the log:

    sudo tail -f /var/log/aimilter/aimilter.log

There is one line per message:

    2026-12-26T16:42:07.318+01:00  INFO aimilter::session: checked queue_id="4Q1" client=Some(192.0.2.10) sender="joe@example.com"
    from="joe@example.com" recipients=1 action=accept dry_run=true score=0.0
    findings=model.legitimate_credit=-1.5 model_ms=140

The message itself has an `X-AIMilter` header with the same information.

## 6. Let it act

If you set `dry_run = true`, watch the results for a week or two and see
[tuning](tuning.md). When you are satisfied, put the `#` back and restart the
service.

## What happens to spam

With the default settings:

| Score | What happens |
|---|---|
| below 8 | Delivered |
| 8 to 10 | Delivered with the header `X-Spam-Flag: YES` |
| 10 to 12 | An unknown sender is asked to try again later. The retry is delivered with the header. |
| from 12 | Refused; the sender is told by their own mail server |

No mail is put aside where nobody sees it. aimilter does not store messages: while
a sender waits, the message stays on their server.

## Mail of your users

Mail from `trusted_networks` and from authenticated users is not checked. aimilter
notes whom it goes to, so that answers and mail from these people are less easily
taken for spam. See [what aimilter remembers](how-it-works.md#what-aimilter-remembers).

This works if your users send their mail through the same mail server. In
Postfix, `smtpd_milters` in `main.cf` also applies to the submission service on
port 587, unless `master.cf` sets another value for it there.

A message is noted for the address it was sent from, and only if the From header
names the same address. Whether a user may send under the address of another one
is for the mail server to decide: aimilter cannot tell. If your users do not all
trust each other, let the mail server refuse that, in Postfix with
`reject_sender_login_mismatch` and `smtpd_sender_login_maps`.

## Sorting marked mail into a folder

Messages that reach `mark_as_spam` have the header `X-Spam-Flag: YES`. With
Dovecot and Sieve:

    require ["fileinto"];
    if header :is "X-Spam-Flag" "YES" { fileinto "Junk"; }

## Sorting mail into folders

aimilter can name the kind of a message in a header, so that mail programs can
sort it into a folder. This is off by default. Every category has a file in
`/etc/aimilter/categories/`:

| File | Kind of mail |
|---|---|
| `newsletter.conf` | News and articles that go to many readers at once |
| `promotion.conf` | Advertising of companies and shops that is not taken for spam |
| `notification.conf` | Automatic notices that only report something |
| `receipt.conf` | Invoices, receipts and confirmations of orders, bookings and deliveries |
| `social.conf` | Notices of social networks and forums |

Set `enabled = true` in those you want, run `sudo aimilter check` and restart the
service. A message of such a kind then has a header like
`X-AIMilter-Category: newsletter`, unless it is marked as spam. With Dovecot and
Sieve:

    require ["fileinto"];
    if header :is "X-AIMilter-Category" "newsletter" { fileinto "Newsletters"; }
    if header :is "X-AIMilter-Category" "receipt" { fileinto "Receipts"; }

The header is not added while `dry_run` is on. The log then shows
`category=newsletter` for such mail, so you can see what would be sorted before
anybody writes a rule. See [tuning](tuning.md#categories) for how to adjust the
categories and add your own.
