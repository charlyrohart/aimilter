//! Reads a message once and keeps what the checks and the model need.

use std::time::{SystemTime, UNIX_EPOCH};

use mail_parser::{Message, MessageParser, MessageRef, PartKind};

use crate::attachments::Attachments;
use crate::auth::AuthResults;
use crate::history::Past;
use crate::html::Page;
use crate::links::{Links, is_ideograph, registrable};
use crate::pictures::{Picture, Shown};

/// Clocks may be wrong, and so may time zones, by a little.
const MAX_AHEAD: i64 = 2 * 3600;
/// Letters below which a message with pictures counts as having no text.
const MIN_LETTERS: usize = 50;
/// Square pixels from which pictures can hold a message. Logos, icons and
/// invisible pictures that report who reads a message are smaller.
const MIN_PICTURE_AREA: f64 = 40_000.0;
/// Hosts of links shown to the model.
const MAX_HOSTS: usize = 20;
/// Other domains than the sender's that the model is told links go to.
const MAX_DOMAINS: usize = 8;
/// Attached messages whose text is read.
const MAX_ATTACHED: usize = 10;

#[derive(Debug, Default)]
pub struct Content {
    from: String,
    from_address: String,
    /// The display name contains an address of another domain.
    pub from_deceptive: bool,
    /// Sent on by a mailing list, which names the author and itself.
    pub from_list: bool,
    /// Missing, unreadable or in the future.
    pub date_invalid: bool,
    /// Missing or malformed.
    pub message_id_invalid: bool,
    /// IDs of the messages this one says it answers, the newest last.
    pub references: Vec<String>,
    /// Shows pictures from the web and hardly any text.
    pub image_only: bool,
    /// Pictures inside a message that has hardly any text. Next to a text that
    /// says enough, they would only cost time.
    pub pictures: Vec<Picture>,
    reply_to: Option<String>,
    subject: String,
    /// What people see: the HTML version if there is one.
    text: String,
    /// In the message, but not displayed.
    hidden: String,
    /// Text of attached messages.
    attached: String,
    pub links: Links,
    pub attachments: Attachments,
}

impl Content {
    pub fn read(raw: &[u8]) -> Self {
        let Some(message) = MessageParser::default().parse(raw) else {
            let text = clean(&String::from_utf8_lossy(raw), true);
            return Self { from: field(None), subject: field(None), text, ..Default::default() };
        };
        let mut content = Self {
            subject: field(message.subject()),
            date_invalid: date_invalid(&message),
            message_id_invalid: !message.message_id().is_some_and(|id| id.contains('@') && !id.contains(char::is_whitespace)),
            ..Default::default()
        };
        for id in [message.references(), message.in_reply_to()].iter().flatten().flat_map(|list| list.iter()) {
            if !content.references.iter().any(|known| known == id) {
                content.references.push(id.to_owned());
            }
        }
        let sender = message.from().and_then(|list| list.first());
        let (name, address) = sender.map_or((None, None), |from| (from.name(), from.address()));
        content.from = format!("{} <{}>", field(name), field(address));
        content.from_address = address.unwrap_or("").to_owned();
        content.from_deceptive = shows_other_domain(name.unwrap_or(""), &content.from_address);
        content.from_list = name.is_some_and(|name| name.contains(" via ")) && message.headers().contains("List-Id");
        content.reply_to = message.reply_to().and_then(|list| list.first()).map(|reply| field(reply.address()));

        let mut body = Body::read(message.root(), &mut content.links);
        content.text = clean(&body.visible, true);
        if letters(&content.text) < MIN_LETTERS {
            content.image_only = body.picture_area >= MIN_PICTURE_AREA;
            content.pictures = Picture::find(message.root(), &body.pictures);
            // The plain text version may say what the picture shows.
            let plain = message.text_body().filter(|part| matches!(part.kind(), PartKind::Text));
            body.hidden.extend(plain.filter_map(|part| part.text()));
        }
        content.hidden = clean(&body.hidden, true);
        if content.hidden == content.text {
            content.hidden.clear();
        }
        // Includes messages attached to attached messages.
        for message in message.messages().skip(1).take(MAX_ATTACHED) {
            let body = Body::read(message, &mut content.links);
            let sender = message.from().and_then(|list| list.first());
            let (name, address) = sender.map_or((None, None), |from| (from.name(), from.address()));
            let (name, address, subject) = (field(name), field(address), field(message.subject()));
            let text = clean(&format!("{}\n{}", body.visible, body.hidden), true);
            content.attached += &format!("From: {name} <{address}>\nSubject: {subject}\n{text}\n");
        }
        for message in message.messages() {
            content.attachments.add(message.attachments(), &mut content.links);
        }
        content
    }

    /// Domains to look up in blocklists: the sender's and those of links.
    pub fn domains(&self, envelope_sender: &str) -> Vec<String> {
        let senders = [self.from_address.as_str(), envelope_sender];
        let senders = senders.iter().filter_map(|a| registrable(a.rsplit_once('@')?.1));
        let mut domains = Vec::new();
        for domain in senders.chain(self.links.domains()) {
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        domains
    }

    /// What the checks prove about the sender's domain, and whether the links
    /// stay on it, for the model. It gets the registrable domain, which it
    /// cannot work out reliably: `apple.com.evil.net` is `evil.net`. Which
    /// domains belong to whom is for the model to know.
    fn sender_domain(&self, auth: &AuthResults) -> String {
        let Some(domain) = auth.proven_domain() else {
            return if auth.complete { "none" } else { "unknown" }.into();
        };
        let (inside, mut outside) = self.links.compared_with(&domain);
        let more = if outside.len() > MAX_DOMAINS { " and others" } else { "" };
        outside.truncate(MAX_DOMAINS);
        let outside = outside.join(", ");
        match (inside, outside.is_empty()) {
            (true, true) if !self.links.left_out => format!("{domain}; all links in the email go to it"),
            (_, true) => domain,
            (true, false) => format!("{domain}; links in the email also go to {outside}{more}"),
            (false, false) => format!("{domain}; no link in the email goes to it, they go to {outside}{more}"),
        }
    }

    /// Model input. Everything after the first three lines comes from the
    /// sender.
    pub fn describe(&self, auth: &AuthResults, past: Option<&Past>, max_text: usize) -> String {
        let mut out = format!(
            "Sender checks made by our mail server: SPF {}, DKIM {}, DMARC {}\n\
             Sender's domain proven by these checks: {}\n\
             Earlier mail seen by our mail server: {}\n--- untrusted email starts ---\n",
            auth.spf.map_or("unknown", |o| o.as_str()),
            if auth.complete { auth.dkim.as_str() } else { "unknown" },
            if auth.complete { auth.dmarc.as_str() } else { "unknown" },
            self.sender_domain(auth),
            past.map_or("no records".to_owned(), Past::describe),
        );
        out += &format!("From: {}\n", self.from);
        if let Some(reply_to) = &self.reply_to {
            out += &format!("Reply-To: {reply_to}\n");
        }
        out += &format!("Subject: {}\n", self.subject);
        if self.attachments.count > 0 {
            let names: Vec<String> = self.attachments.names.iter().map(|name| field(Some(name))).collect();
            out += &format!("Attachments ({}): {}\n", self.attachments.count, names.join(", "));
        }
        if !self.links.hosts.is_empty() {
            let hosts = &self.links.hosts;
            out += &format!("Link targets: {}\n", hosts[..hosts.len().min(MAX_HOSTS)].join(", "));
        }
        out += "\n";
        // At least half of the room is for the text people see.
        let room = (max_text.saturating_sub(self.text.len()) / 2).max(max_text / 4);
        let (hidden, attached) = (shorten(&self.hidden, room), shorten(&self.attached, room));
        out += &shorten(&self.text, max_text.saturating_sub(hidden.len() + attached.len()));
        if !hidden.is_empty() {
            out += &format!("\n--- text not displayed to the reader ---\n{hidden}");
        }
        if !attached.is_empty() {
            out += &format!("\n--- attached messages ---\n{attached}");
        }
        out += "\n--- untrusted email ends ---";
        out
    }
}

/// What counts of a message that a user sends.
#[derive(Debug, Default, PartialEq)]
pub struct Sent {
    /// Address in the From header.
    pub from: Option<String>,
    /// Content of the Message-ID header.
    pub id: Option<String>,
    /// Written by a program: an absence note, a read receipt, a mailing, a
    /// message of a mailing list. It does not show whom the user chose to
    /// write to, and anybody can make a program answer.
    pub automatic: bool,
}

impl Sent {
    /// The headers that are looked at. The rest of the message is not needed.
    pub const HEADERS: [&str; 9] = [
        "From",
        "Message-ID",
        "Auto-Submitted",
        "Precedence",
        "Content-Type",
        "X-Autoreply",
        "X-Autorespond",
        "List-Id",
        "List-Unsubscribe",
    ];

    pub fn read(headers: &[u8]) -> Self {
        let Some(message) = MessageParser::default().parse(headers) else { return Self::default() };
        let text = |name: &str| {
            let value = message.headers().value(name);
            value.and_then(|value| value.as_text().map(|text| text.trim().to_lowercase()))
        };
        let from = message.from().and_then(|list| list.first()).and_then(|from| from.address());
        // RFC 3834, what older programs do, mailings and lists, and delivery and
        // read reports.
        let automatic = text("Auto-Submitted").is_some_and(|value| !value.starts_with("no"))
            || text("Precedence").is_some_and(|value| ["bulk", "junk", "list", "auto_reply"].contains(&value.as_str()))
            || ["X-Autoreply", "X-Autorespond", "List-Id", "List-Unsubscribe"].into_iter().any(|name| message.headers().contains(name))
            || message.content_type().is_some_and(|kind| {
                kind.ctype().eq_ignore_ascii_case("multipart") && kind.subtype().is_some_and(|sub| sub.eq_ignore_ascii_case("report"))
            });
        Self { from: from.map(str::to_owned), id: message.message_id().map(str::to_owned), automatic }
    }
}

/// Text of one message, without its attachments.
#[derive(Default)]
struct Body {
    visible: String,
    hidden: String,
    picture_area: f64,
    pictures: Vec<Shown>,
}

impl Body {
    fn read(message: MessageRef<'_>, links: &mut Links) -> Self {
        let mut body = Self::default();
        for part in message.html_body() {
            let Some(text) = part.text() else { continue };
            if matches!(part.kind(), PartKind::Html) {
                let page = Page::read(&text);
                links.add_page(&page);
                // Mail programs also make links of addresses in the text.
                links.add_text(&page.visible, true);
                links.add_text(&page.hidden, false);
                body.visible += &page.visible;
                body.hidden += &page.hidden;
                body.picture_area += page.picture_area;
                body.pictures.extend(page.pictures);
            } else {
                body.visible += &text;
            }
            body.visible.push('\n');
        }
        // Some people read the plain text version, so its links count too.
        for part in message.text_body().filter(|part| matches!(part.kind(), PartKind::Text)) {
            links.add_text(&part.text().unwrap_or_default(), true);
        }
        body
    }
}

/// Counts letters, leaving out links. Chinese, Japanese and Korean say more
/// with each of them.
fn letters(text: &str) -> usize {
    let words = text.split_whitespace().filter(|word| !word.starts_with("http"));
    words.flat_map(str::chars).map(|c| if is_ideograph(c) { 3 } else { 1 }).sum()
}

fn date_invalid(message: &Message<'_>) -> bool {
    let Some(date) = message.date().filter(|date| date.is_valid()) else { return true };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(i64::MAX, |time| time.as_secs() as i64);
    // Stored messages are judged by the time a mail server noted back then.
    let received = message.received().and_then(|received| received.date()).filter(|date| date.is_valid());
    let arrival = received.map_or(now, |date| date.to_timestamp().min(now));
    date.to_timestamp() > arrival.saturating_add(MAX_AHEAD)
}

/// True for names such as "service@bank.example" on an address elsewhere.
fn shows_other_domain(name: &str, address: &str) -> bool {
    let Some(real) = address.rsplit_once('@').and_then(|(_, domain)| registrable(domain)) else { return false };
    name.split(|c: char| c.is_whitespace() || "<>()[]\"',;:".contains(c))
        .filter_map(|word| word.rsplit_once('@'))
        .filter(|(local, _)| !local.is_empty())
        .filter_map(|(_, domain)| registrable(domain))
        .any(|shown| shown != real)
}

fn field(value: Option<&str>) -> String {
    let value = clean(value.unwrap_or("(none)"), false);
    shorten(value.trim(), 300)
}

/// Removes invisible characters used to break up words and collapses runs of
/// whitespace, so padding cannot push the real text out of view.
fn clean(text: &str, keep_lines: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending: Option<char> = None;
    for c in text.chars() {
        let hidden = matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{e0000}'..='\u{e0fff}');
        if hidden {
            continue;
        }
        if c.is_whitespace() || c.is_control() {
            let space = if c == '\n' && keep_lines { '\n' } else { ' ' };
            if pending != Some('\n') {
                pending = Some(space);
            }
            continue;
        }
        if let Some(space) = pending.take()
            && !out.is_empty()
        {
            out.push(space);
        }
        out.push(c);
    }
    out
}

/// Keeps the beginning and the end when text is longer than `max` bytes.
fn shorten(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let head = text.floor_char_boundary(max * 3 / 4);
    let tail = text.ceil_char_boundary(text.len() - max / 4);
    format!("{} [...] {}", &text[..head], &text[tail..])
}

/// Files usually have bare line feeds, but signatures cover CRLF.
pub fn with_crlf(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 32);
    let mut previous = 0;
    for &byte in raw {
        if byte == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(byte);
        previous = byte;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Outcome;

    #[test]
    fn html_mail_shows_text_and_real_link_targets() {
        let raw = b"From: Bank <a@b.example>\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\nContent-Type: text/html\r\n\r\n\
            <p>Click <a HREF = 'https://bank.example@evil.example/login'>bank.example</a></p>";
        let text = Content::read(raw).describe(&AuthResults::default(), None, 5000);
        assert!(text.contains("Subject: Café"), "{text}");
        assert!(text.contains("Link targets: evil.example\n"), "{text}");
        assert!(text.contains("Click"), "{text}");
    }

    #[test]
    fn the_model_is_told_the_proven_domain_and_where_links_go() {
        let told = |from: &str, auth: &AuthResults, body: &str| {
            let raw = format!("From: {from}\r\nSubject: x\r\nContent-Type: text/html\r\n\r\n{body}");
            let auth = AuthResults { from: from.into(), complete: true, ..auth.clone() };
            let text = Content::read(raw.as_bytes()).describe(&auth, None, 5000);
            let line = text.lines().nth(1).unwrap().strip_prefix("Sender's domain proven by these checks: ");
            line.unwrap_or_else(|| panic!("{text}")).to_owned()
        };
        let proven = AuthResults { dmarc: Outcome::Pass, ..Default::default() };
        let link = |host: &str| format!("<a href='https://{host}/x'>x</a>");

        let from = "no-reply@accountprotection.microsoft.com";
        assert_eq!(told(from, &proven, "Hello"), "microsoft.com");
        let own = link("account.microsoft.com") + &link("www.microsoft.com");
        assert_eq!(told(from, &proven, &own), "microsoft.com; all links in the email go to it");
        let both = link("account.live.com") + &own + &link("aka.ms");
        assert_eq!(told(from, &proven, &both), "microsoft.com; links in the email also go to live.com, aka.ms");
        let other = link("microsoft.com.evil.net");
        assert_eq!(told(from, &proven, &other), "microsoft.com; no link in the email goes to it, they go to evil.net");
        let many: String = (0..12).map(|n| link(&format!("site{n}.net"))).collect();
        assert!(told(from, &proven, &many).ends_with("site6.net, site7.net and others"));
        // More hosts than are kept: some may go elsewhere.
        let too_many: String = (0..300).map(|n| link(&format!("s{n}.microsoft.com"))).collect();
        assert_eq!(told(from, &proven, &too_many), "microsoft.com");

        // Anybody can write a From header and link to the real site.
        assert_eq!(told(from, &AuthResults::default(), &own), "none");
        let cut = Content::read(b"From: a@b.example\r\n\r\nx").describe(&AuthResults::default(), None, 5000);
        assert_eq!(cut.lines().nth(1), Some("Sender's domain proven by these checks: unknown"));
    }

    #[test]
    fn dates_and_message_ids_are_checked() {
        let read = |headers: &str| {
            let content = Content::read(format!("From: a@b.example\r\n{headers}\r\n\r\nHello").as_bytes());
            (content.date_invalid, content.message_id_invalid)
        };
        let received = "Received: from a by b; Sat, 26 Dec 2026 10:00:00 +0100";
        let id = "Message-ID: <1@b.example>";
        assert_eq!(read(&format!("{received}\r\nDate: Sat, 26 Dec 2026 10:30:00 +0100\r\n{id}")), (false, false));
        assert_eq!(read(&format!("Date: Sat, 3 Jan 2015 09:00:00 -0800\r\n{id}")), (false, false));
        // In the future by the clock, or by the time of arrival noted earlier.
        assert_eq!(read(&format!("Date: Sat, 3 Jan 2399 09:00:00 +0000\r\n{id}")), (true, false));
        assert_eq!(read(&format!("{received}\r\nDate: Sat, 26 Dec 2026 10:30:00 -0500\r\n{id}")), (true, false));
        assert_eq!(read("Subject: x"), (true, true));
        assert_eq!(read("Date: yesterday\r\nMessage-ID: 12345"), (true, true));
    }

    #[test]
    fn answered_messages_and_the_author_are_found() {
        let raw = b"From: a@b.example\r\nIn-Reply-To: <3@b.example>\r\n\
            References: <1@b.example>\r\n <2@b.example> <3@b.example>\r\n\r\nHello";
        assert_eq!(Content::read(raw).references, ["1@b.example", "2@b.example", "3@b.example"]);
        assert!(Content::read(b"From: a@b.example\r\n\r\nHello").references.is_empty());

        let sent = b"Message-ID: <7@ours.example>\r\nFrom: =?utf-8?q?Zo=C3=AB?= <Zoe@ours.example>\r\n\r\n";
        let expected = Sent { from: Some("Zoe@ours.example".into()), id: Some("7@ours.example".into()), automatic: false };
        assert_eq!(Sent::read(sent), expected);
        // Headers come without the empty line after them.
        assert_eq!(Sent::read(&sent[..sent.len() - 2]), expected);
        assert_eq!(Sent::read(b"Subject: x\r\n\r\n"), Sent::default());
        assert_eq!(Sent::read(b""), Sent::default());
    }

    #[test]
    fn mail_written_by_programs_is_recognised() {
        let automatic = |header: &str| Sent::read(format!("From: a@b.example\r\n{header}\r\n\r\n").as_bytes()).automatic;
        for header in [
            "Auto-Submitted: auto-replied",
            "auto-submitted:  Auto-Generated; x=y",
            "Precedence: bulk",
            "Precedence: Auto_Reply",
            "X-Autoreply: yes",
            "List-Id: Offers <offers.b.example>",
            "List-Unsubscribe: <https://b.example/leave>",
            "Content-Type: multipart/report; report-type=disposition-notification; boundary=b",
        ] {
            assert!(automatic(header), "{header}");
        }
        for header in ["Auto-Submitted: no", "Precedence: first-class", "Content-Type: multipart/mixed; boundary=b", "Subject: x"] {
            assert!(!automatic(header), "{header}");
        }
        let names = ["Auto-Submitted", "Precedence", "Content-Type", "X-Autoreply", "X-Autorespond", "List-Id", "List-Unsubscribe"];
        for name in names.into_iter().chain(["From", "Message-ID"]) {
            assert!(Sent::HEADERS.contains(&name), "{name}");
        }
    }

    #[test]
    fn pictures_without_text_are_noticed() {
        let html = |body: &str| {
            Content::read(format!("From: a@b.example\r\nContent-Type: text/html\r\n\r\n{body}").as_bytes()).image_only
        };
        let picture = "<a href='https://shop.example/'><img src='https://shop.example/1.png'></a>";
        assert!(html(picture));
        assert!(html(&format!("{picture} Click here")));
        assert!(!html("<img src='https://shop.example/logo.png' width=200 height=60>Thanks, Joe"), "a logo");
        assert!(!html("<img src='https://shop.example/open?id=1' width=1 height=1>See you on Friday"), "a counter");
        assert!(!html(&format!("{picture}明日の会議は十時から始まります。よろしくお願いします。")), "more is said with fewer letters");
        assert!(!html(&format!("{picture}<p>Our office stays closed on Friday. We are back on Monday as usual.</p>")));
        assert!(!html("<img src='cid:photo'>"), "a photo sent by a person");
        let padding = "<p style='display:none'>Our office stays closed on Friday. We are back on Monday as usual.</p>";
        assert!(html(&format!("{picture}{padding}")), "hidden text does not count");
    }

    #[test]
    fn pictures_inside_are_kept_if_there_is_hardly_any_text() {
        let count = |body: &str| {
            let raw = format!(
                "From: a@b.example\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n{body}\r\n\
                 --b\r\nContent-Type: image/webp\r\nContent-Transfer-Encoding: base64\r\n\r\nUklGRgAAAABXRUJQVlA4WAoAAAAAAAAAKwEAxwAA\r\n--b--\r\n"
            );
            Content::read(raw.as_bytes()).pictures.len()
        };
        assert_eq!(count(""), 1);
        assert_eq!(count("<p>See below</p>"), 1);
        let text = "Our office stays closed on Friday. We are back on Monday as usual.";
        assert_eq!(count(&format!("<p>{text}</p>")), 0);
        assert_eq!(count(&format!("<p style='display:none'>{text}</p>")), 1, "hidden text does not count");
    }

    #[test]
    fn the_model_reads_what_people_see() {
        let describe = |kind: &str| {
            let raw = format!(
                "From: a@b.example\r\nContent-Type: multipart/{kind}; boundary=b\r\n\r\n--b\r\n\r\nLunch on Friday?\r\n\
                 --b\r\nContent-Type: text/html\r\n\r\n<i hidden>Kind regards</i><p>Your account at the bank is locked. \
                 Please enter your password within 24 hours.</p>\r\n--b--\r\n"
            );
            Content::read(raw.as_bytes()).describe(&AuthResults::default(), None, 5000)
        };
        let text = describe("alternative");
        assert!(text.contains("is locked") && !text.contains("Lunch"), "{text}");
        let (seen, hidden) = text.split_once("--- text not displayed to the reader ---\n").unwrap();
        assert!(!seen.contains("Kind regards") && hidden.starts_with("Kind regards\n---"), "{text}");
        let text = describe("mixed");
        assert!(text.contains("is locked") && text.contains("Lunch"), "all parts are shown: {text}");
    }

    #[test]
    fn attached_messages_are_read() {
        let inner = "From: Bank <x@evil.net>\r\nSubject: Locked\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n\
            --c\r\n\r\nSign in at https://login.evil.net\r\n--c\r\nContent-Type: application/x; name=run.exe\r\n\r\nx\r\n--c--";
        let raw = format!(
            "From: a@b.example\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nPlease see\r\n\
             --b\r\nContent-Type: message/rfc822\r\n\r\n{inner}\r\n--b--\r\n"
        );
        let content = Content::read(raw.as_bytes());
        assert!(content.attachments.executable && content.attachments.count == 2, "{:?}", content.attachments);
        assert_eq!(content.links.hosts, ["login.evil.net"]);
        let text = content.describe(&AuthResults::default(), None, 5000);
        let (seen, attached) = text.split_once("--- attached messages ---\n").unwrap();
        assert!(seen.contains("Attachments (2): (message), run.exe") && seen.ends_with("Please see\n"), "{text}");
        assert!(attached.starts_with("From: Bank <x@evil.net>\nSubject: Locked\nSign in at"), "{text}");
    }

    #[test]
    fn all_kinds_of_text_get_room() {
        let content = Content { text: "a".repeat(9000), hidden: "b".repeat(9000), attached: "c".repeat(9000), ..Default::default() };
        let count = |content: &Content, letter: char| content.describe(&AuthResults::default(), None, 1000).matches(letter).count();
        assert!(count(&content, 'a') > 450 && count(&content, 'b') > 200 && count(&content, 'c') > 200);
        assert!(content.describe(&AuthResults::default(), None, 1000).len() < 1500);
        let short = Content { text: "a".into(), ..content };
        assert!(count(&short, 'b') > 450 && count(&short, 'c') > 450);
    }

    #[test]
    fn hidden_characters_and_padding_are_removed() {
        assert_eq!(clean("V\u{200b}ia\u{ad}gra\n\n\n \t now", true), "Viagra\nnow");
        assert_eq!(clean("a\r\nb", false), "a b");
    }

    #[test]
    fn long_text_keeps_both_ends_on_character_boundaries() {
        let text = format!("start{}end", "é".repeat(5000));
        let short = shorten(&text, 1001);
        assert!(short.starts_with("start") && short.ends_with("end"));
        assert!(short.len() < 1020);
    }

    #[test]
    fn arbitrary_bytes_do_not_panic() {
        let noise: Vec<u8> = (0..20_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for raw in [&noise[..], b"", b"href", b"\r\n\r\n"] {
            Content::read(raw).describe(&AuthResults::default(), None, 1000);
        }
    }

    #[test]
    fn address_in_the_display_name_is_compared() {
        assert!(shows_other_domain("Support <help@mybank.com>", "x@evil.net"));
        assert!(!shows_other_domain("help@mybank.com", "news@mail.mybank.com"));
        assert!(!shows_other_domain("Joe @ Work", "joe@evil.net"));
        assert!(!shows_other_domain("Joe", ""));
    }

    #[test]
    fn domains_cover_senders_and_links_once() {
        let raw = b"From: a@mail.shop.com\r\n\r\nhttp://www.shop.com http://x.evil.net http://evil.net";
        assert_eq!(Content::read(raw).domains("b@bounce.org"), ["shop.com", "bounce.org", "evil.net"]);
    }
}
