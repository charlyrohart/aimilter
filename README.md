<p align="center"><img src="docs/logo.svg" width="112" alt=""></p>
<h1 align="center">aimilter</h1>
<p align="center"><strong>Spam filtering that understands the message</strong><br>
  AI classification for Postfix and Sendmail, on your own hardware</p>
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2457a6" alt="License: Apache 2.0"></a>
  <img src="https://img.shields.io/badge/works%20with-Postfix%20%7C%20Sendmail-2457a6" alt="Works with Postfix and Sendmail">
  <img src="https://img.shields.io/badge/packages-RPM%20%7C%20DEB-2457a6" alt="Packages: RPM and DEB">
  <img src="https://img.shields.io/badge/cloud%20service-none-c22c35" alt="Cloud service: none">
</p>
<p align="center">
  <a href="https://charlyrohart.github.io/aimilter/">Website</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/installation.md">Installation</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CHANGELOG.md">Changes</a>
</p>

**AI classification is a game changer for spam filtering.** Classic filters look
for known words and patterns, so spammers change the words. Today's phishing is well
written and different every time. aimilter reads the message and asks the question
you would ask: is this a real delivery notice, or somebody pretending to be one?

It plugs into Postfix or Sendmail and puts the message to a *decision model*, a
small AI model made to classify instead of chat. The answer is a probability for
each kind of mail: legitimate, newsletter, spam, phishing or scam.

- **It judges meaning, not words.** An old trick in new words needs no new rule.
- **It is ready from the first message.** There is no filter to train before it is
  useful.
- **It answers in numbers.** The model cannot write, click or run anything,
  whatever a message tells it to do. You set the limits that turn numbers into
  actions.
- **It stays with you.** The model runs on your own hardware. No cloud service
  reads your mail.
- **It does not decide alone.** SPF, DKIM, DMARC, link and attachment checks count
  too, and the log shows the points for every finding.

> **It is new.** So far it has been tested with real Postfix and Sendmail servers,
> but only with simulated mail and a simulated model. Try it with `dry_run = true`
> first: it then only logs what it would do. See [what is missing](#not-there-yet).

## An example

A forged parcel notice, checked with `aimilter scan` and the default points. The
link has a foreign letter that looks like a Latin one; the model's answer is
simulated.

    action:   reject
    score:    18.8
    findings: sender.spf_softfail=1.0 sender.dmarc_fail_policy_quarantine=4.0
              links.lookalike_letters=4.0 model.spam=0.3 model.phishing=9.4
              model.scam=0.1
    model:    legitimate=0.01 newsletter=0.01 spam=0.03 phishing=0.94 scam=0.01

With the default settings, the score leads to one of these:

| Score | What happens |
|---|---|
| below 8 | Delivered |
| 8 to 10 | Delivered with the header `X-Spam-Flag: YES` |
| 10 to 12 | An unknown sender is asked to try again later (greylisting) |
| from 12 | Refused; the sender is told by their own mail server |

No mail is put aside where nobody sees it.

## What it does

- **Sender:** checks SPF, DKIM, DMARC, ARC, reverse DNS and the server's name.
- **Content:** finds disguised links, misleading sender names and risky
  attachments, including programs inside archives and Office macros.
- **Model:** works with Ollama 0.35 or later, LM Studio, vLLM and SGLang. If it
  does not answer, the other checks still decide.
- **Pictures:** some scams are just a picture. A model that reads pictures also
  gets those inside messages with hardly any text. aimilter finds out by itself
  whether the model can; the [recommended one](#recommended-model) reads text only.
- **History:** knows whom your users write to, which messages they sent and who
  has written before, and tells the model. Answers and known senders are less
  easily taken for spam.
- **Blocklists:** 11 DNS blocklists are included, all off until you enable them.
- **Categories:** if you like, the model also tells newsletters, advertising,
  automatic notices, receipts and notices of social networks apart, or kinds of
  mail you describe yourself. A header names the category, so that mail programs
  can [sort mail into folders](docs/installation.md#sorting-mail-into-folders).
- **Tuning:** suggests thresholds from mail you have sorted.
- **Privacy:** messages are held in memory only and never stored. Text and
  pictures go to your model and nowhere else. What aimilter remembers about senders
  holds no text and no readable address, and is deleted after six months at most.

## What you need

- Postfix or Sendmail on Fedora, RHEL 10, Debian 13, Ubuntu 24.04 or later. For
  older systems, [build the program](#build) there.
- A decision model on a GPU, in the same or another computer. See below.

## Recommended model

**[`nemotron-3.5-decision:8b`](https://ollama.com/library/nemotron-3.5-decision)** by NVIDIA. It
is the default in the configuration and needs the least memory.

| Model | GPU memory | Reads pictures | Ollama | License |
|---|---|---|---|---|
| **`nemotron-3.5-decision:8b`** (recommended) | about 9 GB | no | 0.35 or later | OpenMDW 1.1 |
| [`clef-flash:9b`](https://ollama.com/library/clef-flash) by Cloudflare | about 12 GB | yes | 0.35.1 or later | Apache 2.0 |

It must be a decision model: ordinary chat models do not work. The two have not
been compared on real mail yet, and reading pictures has only been tested with a
simulated model. To use another one, set `name` in the configuration and
[calibrate again](docs/tuning.md#changing-the-model).

## Quick start

Get the recommended model, here with [Ollama](https://ollama.com):

    ollama pull nemotron-3.5-decision:8b

Add the package repository and install aimilter. On Fedora, RHEL and similar:

    sudo curl -fo /etc/yum.repos.d/aimilter.repo \
      https://charlyrohart.github.io/aimilter/aimilter.repo
    sudo dnf install aimilter

On Debian and Ubuntu:

    sudo curl -fo /etc/apt/keyrings/aimilter.asc \
      https://dl.cloudsmith.io/public/charlyrohart/aimilter/gpg.key
    sudo curl -fo /etc/apt/sources.list.d/aimilter.sources \
      https://charlyrohart.github.io/aimilter/aimilter.sources
    sudo apt update
    sudo apt install aimilter

Updates then come with those of your system. You can also download a package from the
[latest release](https://github.com/charlyrohart/aimilter/releases/latest).

Set the address of your model in `/etc/aimilter/aimilter.conf`. To try aimilter
without touching any mail, also remove the `#` before `dry_run = true`. Then:

    sudo aimilter check
    sudo systemctl enable aimilter
    sudo systemctl restart aimilter

Connect Postfix in `main.cf`:

    smtpd_milters = inet:127.0.0.1:8896
    milter_default_action = accept

or Sendmail in `sendmail.mc`:

    INPUT_MAIL_FILTER(`aimilter', `S=inet:8896@127.0.0.1, T=R:60s;E:5m')dnl

With these settings, mail is delivered unchecked while aimilter is not running.
The [installation guide](docs/installation.md) has the details.

From now on, aimilter marks, delays and rejects mail. With `dry_run = true`, it
only does so once you put the `#` back.

## Commands and files

| Command | Purpose |
|---|---|
| `aimilter check` | Test the configuration, the blocklists, the model and the categories |
| `aimilter scan MESSAGE` | Check one message file and print the result |
| `aimilter calibrate --ham GOOD --spam SPAM` | Suggest thresholds from two mail folders |

| File | Purpose |
|---|---|
| `/etc/aimilter/aimilter.conf` | Settings: model, actions, log |
| `/etc/aimilter/scores/` | Points for each finding, one file for each kind |
| `/etc/aimilter/blocklists/` | DNS blocklists, one file each, all off by default |
| `/etc/aimilter/categories/` | Kinds of mail to sort into folders, one file each, all off by default |
| `/var/log/aimilter/aimilter.log` | One line per message, rotated weekly |
| `/var/lib/aimilter/db.sqlite` | What aimilter remembers about senders, for six months at most |

Each of the three directories has a `README.md` that explains its files and how to
use them: [scores](etc/scores/README.md), [blocklists](etc/blocklists/README.md)
and [categories](etc/categories/README.md).

## Documentation

| Guide | What it covers |
|---|---|
| [Installation](docs/installation.md) | Model, package, Postfix, Sendmail, what happens to spam, sorting mail into folders |
| [How it works](docs/how-it-works.md) | Checks, points for each finding, categories, what leaves your server |
| [Tuning](docs/tuning.md) | Thresholds, points, blocklists, categories, greylisting, speed |
| [Troubleshooting](docs/troubleshooting.md) | Messages and what to do about them |

On an installed system, see also `man aimilter` for the commands and
`man aimilter.conf` for all settings.

## Package hosting

[![Package hosting by Cloudsmith](https://img.shields.io/badge/package%20hosting-Cloudsmith-2457a6?logo=cloudsmith)](https://cloudsmith.com)

[Cloudsmith](https://cloudsmith.com) hosts the package repository free of charge for
this open source project. These files add it to your system:

| System | File |
|---|---|
| Fedora, RHEL and similar | <https://charlyrohart.github.io/aimilter/aimilter.repo> |
| Debian, Ubuntu | <https://charlyrohart.github.io/aimilter/aimilter.sources> |
| Debian, Ubuntu: key that signs the packages | <https://dl.cloudsmith.io/public/charlyrohart/aimilter/gpg.key> |

The [quick start](#quick-start) shows where to put them.

## Build

Needs Rust 1.91 or later and a C compiler.

    cargo build --release

The program is then `target/release/aimilter`. It runs on systems with the same or
a newer glibc, so build on the oldest system you want to support.

The packages also set up the user `aimilter`, the service and log rotation. Without
them, create the user and its folders `/var/log/aimilter/` and
`/var/lib/aimilter/`, copy the content of
`etc/` to `/etc/aimilter/`, and let a service of your own start `aimilter run` as
root. It continues as that user.

`cargo test` runs the unit tests.

## Not there yet

- Rate limits
- Looking inside RAR and 7z archives
- Links and text in PDF, Office, calendar and text files, and in messages
  attached as a plain file
- GIF pictures, pictures cut into strips, pictures in PDF files and attached
  messages, and the addresses in QR codes
- Learning from corrected mistakes
- Tests with a large amount of real mail

aimilter does not detect viruses.

## Contributing

Reports about mail that was judged wrongly help most. See
[CONTRIBUTING.md](CONTRIBUTING.md), and remove private data first.

## License

[Apache-2.0](LICENSE)
