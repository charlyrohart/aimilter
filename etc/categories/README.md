# Categories

aimilter can name the kind of a message in a header, so that mail programs can
sort it into a folder:

    X-AIMilter-Category: newsletter

Every file ending in `.conf` in this directory is one category. All are off until
you switch them on.

## The files

| File | Kind of mail |
|---|---|
| `newsletter.conf` | News and articles that go to many readers at once |
| `promotion.conf` | Advertising of companies and shops that is not taken for spam |
| `notification.conf` | Automatic notices that only report something |
| `receipt.conf` | Invoices, receipts and confirmations of orders, bookings and deliveries |
| `social.conf` | Notices of social networks and forums |

## Switch one on

1. Set `enabled = true` in its file.
2. Run `sudo aimilter check`. It must say `categories: ok`.
3. Restart the service: `sudo systemctl restart aimilter`.
4. Look for `category=` in the log for some days before anybody relies on it:

       sudo grep category= /var/log/aimilter/aimilter.log

5. Add a rule to your mail program or mail server. With Dovecot and Sieve:

       require ["fileinto"];
       if header :is "X-AIMilter-Category" "newsletter" { fileinto "Newsletters"; }

While `dry_run` is on in `aimilter.conf`, only the log shows the category.

## The settings

All three are required.

| Setting | Meaning |
|---|---|
| `enabled` | Whether the model is asked about this category. At most 10 can be on. |
| `description` | What the model is told about this kind of mail: one line, 300 characters at most. |
| `probability` | How sure the model must be, from 0.5 to 1.0. Below it, the message gets no header. |

## Add your own

Create a file. Its name without `.conf` is the value of the header. It may contain
small letters, digits, `-` and `_`, 32 at most. The name `other` is taken: it
stands for mail of no category. For example `ticket.conf`:

    enabled = true
    description = "A notice of our helpdesk about a support ticket"
    probability = 0.8

Say what the mail is. If it gets mixed up with another kind, also say what it is
not.

## Good to know

- **One message, one category.** The model divides 100 % between all categories
  that are on and "other", and only the most probable one is named. There is no
  order or priority to set. If two are about equally probable, neither is sure
  enough, and the message stays in the inbox.
- **Mail in the wrong folder?** Raise `probability`, or make `description` more
  precise. If too little is sorted, lower `probability`.
- **Doubtful mail gets no category:** mail marked as spam, mail that could be
  phishing, a scam or an attempt to influence the filter, and mail with strong
  evidence against it, such as a failed DMARC check or an entry in a blocklist.
- **A category is no proof.** The sender writes the text the model reads. A forged
  invoice can end up among the receipts.
- **It does not change the score**, and it is one more question in the same
  request to the model. Compare `model_ms` in the log to see what it costs.
- **To stop using a category**, set `enabled = false`. If you delete a file that
  came with aimilter, an update may bring it back.

More: `man aimilter.conf`, and
[how it works](https://github.com/charlyrohart/aimilter/blob/main/docs/how-it-works.md#categories).
