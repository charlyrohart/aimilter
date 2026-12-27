<p align="center"><img src="docs/logo.svg" width="112" alt=""></p>
<h1 align="center">aimilter</h1>
<p align="center"><strong>Antispam for Postfix and Sendmail, with a model you run yourself</strong></p>
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2457a6" alt="License: Apache 2.0"></a>
  <img src="https://img.shields.io/badge/works%20with-Postfix%20%7C%20Sendmail-2457a6" alt="Works with Postfix and Sendmail">
  <img src="https://img.shields.io/badge/packages-RPM%20%7C%20DEB-2457a6" alt="Packages: RPM and DEB">
  <img src="https://img.shields.io/badge/cloud%20service-none-c22c35" alt="Cloud service: none">
</p>
<p align="center">
  <a href="https://charlyrohart.github.io/aimilter/">Website</a> ·
  <a href="https://github.com/charlyrohart/aimilter/releases/latest">Download</a> ·
  <a href="docs/installation.md">Installation</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CHANGELOG.md">Changes</a>
</p>

aimilter plugs into your mail server and checks each message while it arrives. It
looks at who sent it, where its links lead and what is attached. Then it asks a
small decision model on your own hardware what kind of mail it is: legitimate, a
newsletter, spam, phishing or a scam.

Each finding is worth some points, and the total decides what happens. You can
see why a message was refused, and change what each finding counts. It needs no
other spam filter and no cloud service.

> **It is new.** So far it has been tested with real Postfix and Sendmail servers,
> but only with simulated mail and a simulated model. Try it with `dry_run = true`
> first: it then only logs what it would do. See [what is missing](#not-there-yet).

## An example

A forged parcel notice, checked with `aimilter scan` and the default points. The
link has a foreign letter that looks like a Latin one; the model's answer is
simulated.

    action:   reject
    score:    18.7
    findings: sender.spf_softfail=1.0 sender.dmarc_fail_policy_quarantine=4.0
              links.lookalike_letters=4.0 model.spam=0.2 model.phishing=9.4
              model.scam=0.1
    model:    legitimate=0.01 newsletter=0.01 spam=0.03 phishing=0.94 scam=0.01

With the default settings, the score leads to one of these:

| Score | What happens |
|---|---|
| below 4 | Delivered |
| 4 to 8 | Delivered with the header `X-Spam-Flag: YES` |
| 8 to 12 | An unknown sender is asked to try again later (greylisting) |
| from 12 | Refused; the sender is told by their own mail server |

No mail is put aside where nobody sees it.

## What it does

- **Sender:** checks SPF, DKIM, DMARC, ARC, reverse DNS and the server's name.
- **Content:** finds disguised links, misleading sender names and risky
  attachments, including programs inside archives and Office macros.
- **Model:** works with Ollama 0.35 or later, LM Studio, vLLM and SGLang. If it
  does not answer, the other checks still decide.
- **Blocklists:** 11 DNS blocklists are included, all off until you enable them.
- **Tuning:** suggests thresholds from mail you have sorted.
- **Privacy:** messages are held in memory only and never stored. The text goes to
  your model and nowhere else.

## What you need

- Postfix or Sendmail on Fedora, RHEL 10, Debian 13, Ubuntu 24.04 or later. For
  older systems, [build the program](#build) there.
- A decision model. `nemotron-3.5-decision:8b` needs a GPU with about 9 GB of free
  memory, in the same or another computer.

## Quick start

Get the model, here with [Ollama](https://ollama.com):

    ollama pull nemotron-3.5-decision:8b

Download a package from the
[latest release](https://github.com/charlyrohart/aimilter/releases/latest) and install it:

    sudo dnf install ./aimilter-*.rpm      # Fedora, RHEL and similar
    sudo apt install ./aimilter_*.deb      # Debian, Ubuntu

Set the address of your model in `/etc/aimilter/aimilter.conf`. To try aimilter
without touching any mail, also remove the `#` before `dry_run = true`. Then:

    sudo aimilter check
    sudo systemctl enable aimilter
    sudo systemctl restart aimilter

Connect Postfix in `main.cf`:

    smtpd_milters = inet:127.0.0.1:8891
    milter_default_action = accept

or Sendmail in `sendmail.mc`:

    INPUT_MAIL_FILTER(`aimilter', `S=inet:8891@127.0.0.1, T=R:60s;E:5m')dnl

With these settings, mail is delivered unchecked while aimilter is not running.
The [installation guide](docs/installation.md) has the details.

From now on, aimilter marks, delays and rejects mail. With `dry_run = true`, it
only does so once you put the `#` back.

## Commands and files

| Command | Purpose |
|---|---|
| `aimilter check` | Test the configuration, the blocklists and the model |
| `aimilter scan MESSAGE` | Check one message file and print the result |
| `aimilter calibrate --ham GOOD --spam SPAM` | Suggest thresholds from two mail folders |

| File | Purpose |
|---|---|
| `/etc/aimilter/aimilter.conf` | Settings: model, actions, log |
| `/etc/aimilter/scores/` | Points for each finding, one file for each kind |
| `/etc/aimilter/blocklists/` | DNS blocklists, one file each, all off by default |
| `/var/log/aimilter.log` | One line per message, rotated weekly |

## Documentation

| Guide | What it covers |
|---|---|
| [Installation](docs/installation.md) | Model, package, Postfix, Sendmail, what happens to spam |
| [How it works](docs/how-it-works.md) | Checks, points for each finding, what leaves your server |
| [Tuning](docs/tuning.md) | Thresholds, points, blocklists, greylisting, speed |
| [Troubleshooting](docs/troubleshooting.md) | Messages and what to do about them |

On an installed system, see also `man aimilter` for the commands and
`man aimilter.conf` for all settings.

## Build

Needs Rust 1.91 or later and a C compiler.

    cargo build --release

The program is then `target/release/aimilter`. It runs on systems with the same or
a newer glibc, so build on the oldest system you want to support.

The packages also set up the user `aimilter`, the service and log rotation. Without
them, create the user, copy the content of `etc/` to `/etc/aimilter/`, and let a
service of your own start `aimilter run` as root. It continues as that user.

`cargo test` runs the unit tests.

## Not there yet

- Rate limits
- Looking inside RAR and 7z archives
- Learning from corrected mistakes
- Tests with a large amount of real mail

aimilter does not detect viruses.

## Contributing

Reports about mail that was judged wrongly help most. See
[CONTRIBUTING.md](CONTRIBUTING.md), and remove private data first.

## License

[Apache-2.0](LICENSE)
