# Scores

Every check adds points for what it finds, and the sum decides what happens to the
message. The files in this directory say how many points each finding has.

## The files

| File | Findings about |
|---|---|
| `sender.conf` | SPF, DMARC, reverse DNS, HELO and the From header |
| `message.conf` | Date, Message-ID, and pictures without text |
| `links.conf` | Web links |
| `files.conf` | Attached files |
| `model.conf` | The answers of the model |
| `history.conf` | What earlier mail shows about the sender. These points are taken off. |

The comments in the files explain every finding.

## From points to an action

The section `[actions]` in `aimilter.conf` says from which score something
happens. By default:

| Score | What happens |
|---|---|
| below 8 | Delivered |
| 8 to 10 | Delivered with the header `X-Spam-Flag: YES` |
| 10 to 12 | An unknown sender is asked to try again later |
| from 12 | Refused |

The log and the `X-AIMilter` header show all findings of a message. Each has the
name of its file and setting:

    X-AIMilter: mark_as_spam; score=9.5;
        links.ip_address=2.5
        model.spam=7.0

Here `ip_address` in `links.conf` gave 2.5 points. `spam` in `model.conf` has 10.0
points, and the model was 70 % sure: 7.0.

## Change the points

1. Change the number in the file, for example `ip_address = 4.0`.
2. Run `sudo aimilter check`, which reports mistakes.
3. Restart the service: `sudo systemctl restart aimilter`.

- Points are zero or more, with a decimal point.
- `0.0` switches a finding off. Deleting the line does not: a missing line or file
  means the default.
- In `model.conf`, the points are multiplied by the probability the model returns.
- `legitimate_credit` in `model.conf` and all of `history.conf` are taken off the
  score, but never if there is strong evidence against the message.
- Only these files and settings exist. A name that aimilter does not know is an
  error, so a typing mistake does not go unnoticed.

## Good to know

- **Look before you change.** `findings` in the log shows which finding is to blame
  for a mistake. Change that one, not the limits for all mail.
- **Measure it.** Sort some hundred messages into good mail and spam, and try the
  new points on them:

      sudo aimilter calibrate --ham ~/Maildir/.Good --spam ~/Maildir/.Junk

- **Try one message** without delivering anything: `sudo aimilter scan message.eml`.
- **Points of a blocklist** are in its own file in the directory `blocklists`.
- **Categories have no points.** They never change the score.

More: `man aimilter.conf`, and
[tuning](https://github.com/charlyrohart/aimilter/blob/main/docs/tuning.md#change-the-points).
