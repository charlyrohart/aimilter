//! One milter connection from the MTA.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::sync::watch;
use tokio::time::{Instant, interval_at, timeout};
use tracing::{debug, info, warn};

use crate::auth::{Envelope, Outcome, system_hostname};
use crate::content::Sent;
use crate::history::MAX_RECIPIENTS;
use crate::engine::{Action, Engine, Verdict};
use crate::greylist::{self, Greylist};
use crate::proto::{self, Client, Command, Reply, actions, flags};

/// Same idle limit as libmilter: SMTP clients may keep a session open for long.
const IDLE: Duration = Duration::from_secs(7210);
/// How often the MTA is told that a message is still being checked.
const PROGRESS: Duration = Duration::from_secs(10);
/// Every message may take this much memory; more comes from what all share.
const OWN_MEMORY: usize = 256 << 10;
const SHARED_MEMORY: usize = 512 << 20;
const MEMORY_STEP: usize = 1 << 20;
/// Headers only this milter may set.
const RESULT_HEADERS: [&str; 4] = ["X-AIMilter", "X-AIMilter-Category", "Authentication-Results", "X-Spam-Flag"];
/// Nobody sends this many by accident, and removing them keeps the MTA busy.
const MAX_FORGED: usize = 1000;
/// Must stay reachable, also for those whose mail is taken for spam (RFC 5321
/// and RFC 2142).
const CONTACTS: [&str; 2] = ["postmaster", "abuse"];

const WANTED_ACTIONS: u32 = actions::ADD_HEADERS | actions::CHANGE_HEADERS;
const WANTED_PROTOCOL: u32 = flags::NR_HEADER
    | flags::NO_UNKNOWN
    | flags::SKIP
    | flags::NR_HELO
    | flags::NR_RCPT
    | flags::NR_DATA
    | flags::NR_EOH
    | flags::HEADER_LEADING_SPACE;

pub struct Settings {
    pub dry_run: bool,
    pub trusted_networks: Vec<IpNet>,
    pub max_message_size: usize,
    pub greylist: Option<Greylist>,
    /// Bytes in use by long messages.
    pub memory: Arc<AtomicUsize>,
}

/// State of the SMTP connection.
#[derive(Default)]
struct Connection {
    ip: Option<IpAddr>,
    trusted: bool,
    helo: String,
    mta_name: Option<String>,
}

/// State of the current message.
#[derive(Default)]
struct Message {
    queue_id: String,
    sender: String,
    recipients: Vec<String>,
    /// The message as sent, byte for byte, as DKIM needs it.
    raw: Vec<u8>,
    in_body: bool,
    results: ResultHeaders,
    /// Beyond `max_message_size` or the memory available.
    truncated: bool,
    memory: Memory,
    /// Sent by a user. Such mail is not checked, and only the headers that
    /// say who wrote it are kept.
    outgoing: bool,
}

/// Part of the shared memory taken by one message.
#[derive(Default)]
struct Memory {
    used: Arc<AtomicUsize>,
    own: usize,
}

impl Memory {
    /// Makes room for a message of this size, if possible.
    fn grow(&mut self, size: usize) -> bool {
        while self.own + OWN_MEMORY < size {
            if self.used.fetch_add(MEMORY_STEP, Ordering::Relaxed) + MEMORY_STEP > SHARED_MEMORY {
                self.used.fetch_sub(MEMORY_STEP, Ordering::Relaxed);
                return false;
            }
            self.own += MEMORY_STEP;
        }
        true
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        self.used.fetch_sub(self.own, Ordering::Relaxed);
    }
}

impl Message {
    /// MTAs pass folded headers with bare line feeds.
    fn add_header(&mut self, name: &[u8], value: &[u8], leading_space: bool, limit: usize) {
        // Two more for the empty line, and one for each carriage return.
        let folds = value.iter().filter(|byte| **byte == b'\n').count();
        if !self.has_room(name.len() + value.len() + folds + 6, limit) {
            return;
        }
        self.raw.extend_from_slice(name);
        self.raw.push(b':');
        if !leading_space {
            self.raw.push(b' ');
        }
        let mut previous = 0;
        for &byte in value {
            if byte == b'\n' && previous != b'\r' {
                self.raw.push(b'\r');
            }
            self.raw.push(byte);
            previous = byte;
        }
        self.raw.extend_from_slice(b"\r\n");
    }

    fn end_headers(&mut self) {
        if !self.in_body {
            self.in_body = true;
            self.raw.extend_from_slice(b"\r\n");
        }
    }

    fn add_body(&mut self, chunk: &[u8], limit: usize) {
        self.end_headers();
        let kept = &chunk[..chunk.len().min(limit.saturating_sub(self.raw.len()))];
        if self.has_room(kept.len(), limit) {
            self.raw.extend_from_slice(kept);
        }
        self.truncated |= kept.len() < chunk.len();
    }

    fn has_room(&mut self, more: usize, limit: usize) -> bool {
        let size = self.raw.len() + more;
        self.truncated |= size > limit || !self.memory.grow(size);
        !self.truncated
    }

    /// Goes to people who take care of the mail system, and nobody else.
    fn for_contacts(&self) -> bool {
        let local = |address: &String| address.rsplit_once('@').map_or(address.clone(), |(local, _)| local.to_owned());
        let is_contact = |address| CONTACTS.iter().any(|name| local(address).eq_ignore_ascii_case(name));
        !self.recipients.is_empty() && self.recipients.iter().all(is_contact)
    }
}

/// Results that came with the message. A sender must not supply their own.
#[derive(Default)]
struct ResultHeaders {
    /// How many there are of each name.
    seen: [u32; RESULT_HEADERS.len()],
    /// Position in `RESULT_HEADERS`, and number among those of this name.
    forged: Vec<(usize, u32)>,
}

impl ResultHeaders {
    fn add(&mut self, name: &[u8], value: &[u8], hostname: &str) {
        let Some(kind) = RESULT_HEADERS.iter().position(|own| name.eq_ignore_ascii_case(own.as_bytes())) else { return };
        self.seen[kind] += 1;
        // Those of other servers may stay.
        let other = RESULT_HEADERS[kind] == "Authentication-Results"
            && !result_server(&String::from_utf8_lossy(value)).eq_ignore_ascii_case(hostname);
        if !other && self.forged.len() <= MAX_FORGED {
            self.forged.push((kind, self.seen[kind]));
        }
    }

    /// Last first, so that a deletion does not renumber the ones still to come.
    fn deletions(&self, dry_run: bool) -> impl Iterator<Item = Reply> {
        let forged = self.forged.iter().rev().map(|(kind, index)| (RESULT_HEADERS[*kind], *index));
        // Another filter may be at work during a trial.
        forged
            .filter(move |(name, _)| !(dry_run && *name == "X-Spam-Flag"))
            .map(|(name, index)| Reply::DeleteHeader { index, name: name.into() })
    }
}

/// The server named at the start of an Authentication-Results header, which may
/// have comments in front of it: `(a (b) c) "mx.example.com"; ...`
fn result_server(value: &str) -> String {
    let mut depth = 0;
    let mut quoted = false;
    let mut server = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let escaped = chars.next();
                if depth == 0 {
                    server.extend(escaped);
                }
            }
            '"' if depth == 0 => quoted = !quoted,
            _ if quoted => server.push(c),
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            ';' => break,
            _ if c.is_whitespace() => {
                if !server.is_empty() {
                    break;
                }
            }
            _ => server.push(c),
        }
    }
    server.trim_end_matches('.').to_owned()
}

pub struct Session<S> {
    stream: BufReader<S>,
    engine: Arc<Engine>,
    settings: Arc<Settings>,
    actions: u32,
    protocol: u32,
    connection: Connection,
    message: Message,
    system_hostname: String,
    /// Between MAIL and the end of the message.
    in_message: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    pub fn new(stream: S, engine: Arc<Engine>, settings: Arc<Settings>) -> Self {
        Self {
            stream: BufReader::new(stream),
            engine,
            settings,
            actions: 0,
            protocol: 0,
            connection: Connection::default(),
            message: Message::default(),
            system_hostname: system_hostname(),
            in_message: false,
        }
    }

    /// Our name, as the MTA gives it.
    fn hostname(&self) -> &str {
        self.connection.mta_name.as_deref().unwrap_or(&self.system_hostname)
    }

    fn leading_space(&self) -> bool {
        self.protocol & flags::HEADER_LEADING_SPACE != 0
    }

    /// Runs until the MTA disconnects. Once `stop` is true, a message being
    /// received is still finished but no further one is started.
    pub async fn run(mut self, mut stop: watch::Receiver<bool>) -> io::Result<()> {
        loop {
            let command = tokio::select! {
                command = timeout(IDLE, proto::read_command(&mut self.stream)) => command??,
                _ = stop.wait_for(|stop| *stop), if !self.in_message => return Ok(()),
            };
            match command {
                None | Some(Command::Quit) => return Ok(()),
                Some(command) => self.handle(command).await?,
            }
        }
    }

    async fn send(&mut self, reply: Reply) -> io::Result<()> {
        proto::write_replies(&mut self.stream, &[reply]).await
    }

    /// Replies unless the MTA agreed not to expect one for this command.
    async fn go_on(&mut self, no_reply_flag: u32) -> io::Result<()> {
        if self.protocol & no_reply_flag == 0 { self.send(Reply::Continue).await } else { Ok(()) }
    }

    async fn handle(&mut self, command: Command) -> io::Result<()> {
        match command {
            Command::Negotiate { version, actions, protocol } => {
                self.actions = actions & WANTED_ACTIONS;
                self.protocol = protocol & WANTED_PROTOCOL;
                if self.actions != WANTED_ACTIONS {
                    warn!("the MTA does not allow all modifications; some actions will have no effect");
                }
                let version = version.min(proto::VERSION);
                self.send(Reply::Negotiate { version, actions: self.actions, protocol: self.protocol }).await
            }
            Command::Macros(macros) => {
                for (name, value) in macros {
                    match name.as_str() {
                        "i" => self.message.queue_id = value,
                        "j" => self.connection.mta_name = Some(value),
                        // Sent with MAIL, so it arrives before that command.
                        "auth_authen" | "auth_type" if !value.is_empty() => self.connection.trusted = true,
                        _ => {}
                    }
                }
                Ok(())
            }
            Command::Connect { client } => {
                self.connection.ip = match client {
                    Client::Ip(ip) => Some(ip),
                    _ => None,
                };
                self.connection.trusted = match client {
                    Client::Ip(ip) => self.settings.trusted_networks.iter().any(|net| net.contains(&ip)),
                    Client::Local => true,
                    Client::Unknown => false,
                };
                if self.connection.trusted {
                    debug!(client = ?self.connection.ip, "not checked: trusted network");
                }
                // Mail that is not checked is still looked at: it shows whom
                // the users write to.
                self.send(Reply::Continue).await
            }
            Command::Helo(name) => {
                self.connection.helo = name;
                self.go_on(flags::NR_HELO).await
            }
            Command::Mail(sender) => {
                // The queue ID may already have arrived with this command's macros.
                let queue_id = std::mem::take(&mut self.message.queue_id);
                let memory = Memory { used: self.settings.memory.clone(), own: 0 };
                let outgoing = self.connection.trusted;
                self.message = Message { sender, queue_id, memory, outgoing, ..Default::default() };
                self.in_message = true;
                self.send(Reply::Continue).await
            }
            Command::Rcpt(recipient) => {
                self.message.recipients.push(recipient);
                self.go_on(flags::NR_RCPT).await
            }
            Command::Data => self.go_on(flags::NR_DATA).await,
            Command::Header { name, value } => {
                let kept = Sent::HEADERS.iter().any(|kept| name.eq_ignore_ascii_case(kept.as_bytes()));
                if kept || !self.message.outgoing {
                    let mut results = std::mem::take(&mut self.message.results);
                    results.add(&name, &value, self.hostname());
                    self.message.results = results;
                    let leading_space = self.leading_space();
                    self.message.add_header(&name, &value, leading_space, self.settings.max_message_size);
                }
                self.go_on(flags::NR_HEADER).await
            }
            Command::EndOfHeaders => self.go_on(flags::NR_EOH).await,
            Command::Body(chunk) => {
                if !self.message.outgoing {
                    self.message.add_body(&chunk, self.settings.max_message_size);
                }
                let enough = self.message.outgoing || self.message.truncated;
                let skip = enough && self.protocol & flags::SKIP != 0;
                self.send(if skip { Reply::Skip } else { Reply::Continue }).await
            }
            Command::EndOfMessage(chunk) => {
                self.in_message = false;
                if self.message.outgoing {
                    return self.finish_outgoing().await;
                }
                self.message.add_body(&chunk, self.settings.max_message_size);
                self.finish().await
            }
            Command::Abort => {
                self.in_message = false;
                self.message = Message::default();
                Ok(())
            }
            Command::QuitNewConnection => {
                self.connection = Connection::default();
                self.message = Message::default();
                self.in_message = false;
                Ok(())
            }
            Command::UnknownSmtp => self.go_on(flags::NO_UNKNOWN).await,
            Command::Quit => Ok(()),
        }
    }

    /// Mail from a user: accepted as it is, once it is known whom it went to.
    ///
    /// It counts only if the user wrote it under the address it was sent
    /// from. A mailbox that passes its mail on sends what strangers wrote,
    /// and a From header alone is the word of whoever submits the message:
    /// the mail server can hold the sender address to the login, not the
    /// header.
    async fn finish_outgoing(&mut self) -> io::Result<()> {
        let message = std::mem::take(&mut self.message);
        let sent = Sent::read(&message.raw);
        let sender = message.sender.trim();
        let own = !sender.is_empty() && sent.from.as_deref().is_some_and(|from| from.trim().eq_ignore_ascii_case(sender));
        let noted = own && !sent.automatic && message.recipients.len() <= MAX_RECIPIENTS;
        if let Some(history) = self.engine.history().filter(|_| noted) {
            history.record_outgoing(sender, &message.recipients, sent.id.as_deref()).await;
        }
        debug!(
            queue_id = ?message.queue_id,
            client = ?self.connection.ip,
            sender = ?message.sender,
            recipients = message.recipients.len(),
            noted,
            "not checked: sent by a user"
        );
        self.send(Reply::Accept).await
    }

    async fn finish(&mut self) -> io::Result<()> {
        let message = std::mem::take(&mut self.message);
        let hostname = self.hostname().to_owned();
        if message.results.forged.len() > MAX_FORGED && !self.settings.dry_run {
            warn!(queue_id = ?message.queue_id, sender = ?message.sender, "rejected: more than {MAX_FORGED} forged result headers");
            return self.send(Reply::Smtp("550 5.7.1 Message rejected, too many result headers".into())).await;
        }
        let envelope = Envelope {
            ip: self.connection.ip,
            helo: &self.connection.helo,
            sender: &message.sender,
            recipients: &message.recipients,
            hostname: &hostname,
        };

        let engine = self.engine.clone();
        let evaluation = engine.evaluate(&message.raw, !message.truncated, &envelope);
        tokio::pin!(evaluation);
        let mut ticks = interval_at(Instant::now() + PROGRESS, PROGRESS);
        let mut verdict = loop {
            tokio::select! {
                verdict = &mut evaluation => break verdict,
                _ = ticks.tick() => proto::write_replies(&mut self.stream, &[Reply::Progress]).await?,
            }
        };

        if message.for_contacts() {
            verdict.spare();
        } else if let Some(greylist) = &self.settings.greylist
            && matches!(verdict.action, Action::Accept | Action::MarkAsSpam)
            && greylist.applies_to(verdict.score)
        {
            let verified = (verdict.auth.spf == Some(Outcome::Pass)).then_some(verdict.auth.envelope_domain.as_str());
            let key = greylist::key(self.connection.ip, verified, &message.sender, &message.recipients);
            if greylist.must_wait(key).await {
                verdict.action = Action::Greylist;
            }
        }

        // Counted once its fate is decided, and only if the model had its say:
        // while it is down, more gets through than should.
        let good = match verdict.action {
            Action::Accept => Some(true),
            Action::MarkAsSpam | Action::Reject | Action::Discard => Some(false),
            // It will come again.
            Action::Greylist | Action::Tempfail => None,
        };
        if let (Some(history), Some(from), Some(good), None) =
            (engine.history(), verdict.auth.proven_from(), good, &verdict.model_error)
        {
            history.record_incoming(from, &message.recipients, good).await;
        }

        if let Some(error) = &verdict.model_error {
            warn!(queue_id = ?message.queue_id, "model not used: {error}");
        }
        if let Some(error) = &verdict.category_error {
            warn!(queue_id = ?message.queue_id, "no category: {error}");
        }
        // Debug formatting escapes control characters chosen by the sender.
        info!(
            queue_id = ?message.queue_id,
            client = ?self.connection.ip,
            sender = ?message.sender,
            from = ?verdict.auth.from,
            recipients = message.recipients.len(),
            action = %verdict.action,
            dry_run = self.settings.dry_run,
            score = format_args!("{:.1}", verdict.score),
            findings = %verdict.details(),
            category = verdict.category().map(tracing::field::display),
            model_ms = verdict.model_time.as_millis() as u64,
            "checked"
        );
        debug!(
            queue_id = ?message.queue_id,
            helo = ?self.connection.helo,
            size = message.raw.len(),
            truncated = message.truncated,
            auth = ?verdict.auth.header(&hostname).replace("\n\t", " "),
            model = ?verdict.opinion,
            answer_reused = verdict.answer_reused,
            pictures = verdict.pictures,
            pictures_read = verdict.pictures_read,
            pictures_error = ?verdict.pictures_error,
            past = ?verdict.past,
            "details"
        );
        let replies = self.replies(&verdict, &message.results, &hostname);
        proto::write_replies(&mut self.stream, &replies).await
    }

    /// Header changes followed by the final answer for the message.
    fn replies(&self, verdict: &Verdict, results: &ResultHeaders, hostname: &str) -> Vec<Reply> {
        let dry_run = self.settings.dry_run;
        if !dry_run {
            match verdict.action {
                Action::Reject => {
                    return vec![Reply::Smtp("550 5.7.1 Message rejected as spam".into())];
                }
                Action::Greylist => {
                    return vec![Reply::Smtp("451 4.7.1 Greylisted, try again in a few minutes".into())];
                }
                Action::Tempfail => {
                    return vec![Reply::Smtp("451 4.7.1 Message cannot be checked now, try again later".into())];
                }
                Action::Discard => return vec![Reply::Discard],
                _ => {}
            }
        }

        let mut replies = Vec::new();
        if self.actions & actions::CHANGE_HEADERS != 0 {
            replies.extend(results.deletions(dry_run));
        }
        if self.actions & actions::ADD_HEADERS != 0 {
            let space = if self.leading_space() { " " } else { "" };
            let mut insert = |name: &str, value: String| {
                replies.push(Reply::InsertHeader { index: 0, name: name.into(), value: format!("{space}{value}") });
            };
            let mode = if dry_run { "; dry_run=yes" } else { "" };
            let details = verdict.details().replace(' ', "\n\t");
            insert("X-AIMilter", format!("{}; score={:.1}{mode};\n\t{details}", verdict.action, verdict.score));
            // Rules of mail programs act on these two, so not during a trial.
            if !dry_run && let Some(category) = verdict.category() {
                insert("X-AIMilter-Category", category.into());
            }
            if !dry_run && verdict.action == Action::MarkAsSpam {
                insert("X-Spam-Flag", "YES".into());
            }
            insert("Authentication-Results", verdict.auth.header(hostname));
        }
        replies.push(Reply::Continue);
        replies
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: usize = 1 << 30;

    #[test]
    fn message_is_rebuilt_byte_for_byte() {
        let mut message = Message::default();
        message.add_header(b"Subject", b"  caf\xe9\n\tfolded", true, LIMIT);
        message.add_header(b"X", b"\ta\r\n b", true, LIMIT);
        message.add_body(b"body\r\n", LIMIT);
        message.add_body(b"", LIMIT);
        assert_eq!(message.raw, b"Subject:  caf\xe9\r\n\tfolded\r\nX:\ta\r\n b\r\n\r\nbody\r\n");
        let mut plain = Message::default();
        plain.add_header(b"A", b"b", false, LIMIT);
        plain.add_body(b"", LIMIT);
        assert_eq!(plain.raw, b"A: b\r\n\r\n");
    }

    #[test]
    fn long_messages_are_cut() {
        let mut message = Message::default();
        message.add_header(b"A", b"b", false, 20);
        message.add_header(b"B", &[b'b'; 20], false, 20);
        assert!(message.truncated);
        message.add_header(b"C", b"c", false, 20);
        assert_eq!(message.raw, b"A: b\r\n", "nothing after a gap");

        let mut message = Message::default();
        message.add_body(&[b'x'; 30], 20);
        assert!(message.truncated && message.raw.len() <= 20);
    }

    #[test]
    fn memory_is_shared_and_given_back() {
        let used = Arc::new(AtomicUsize::new(0));
        let new = || Message { memory: Memory { used: used.clone(), own: 0 }, ..Default::default() };
        let mut first = new();
        first.add_body(&vec![0; 3 << 20], LIMIT);
        assert_eq!(used.load(Ordering::Relaxed), 3 << 20);
        used.fetch_add(SHARED_MEMORY, Ordering::Relaxed);
        first.add_body(&vec![0; 1 << 20], LIMIT);
        assert!(first.truncated);
        let mut short = new();
        short.add_body(&vec![0; 200 << 10], LIMIT);
        assert!(!short.truncated, "ordinary mail always has room");
        drop(first);
        assert_eq!(used.load(Ordering::Relaxed), SHARED_MEMORY);
    }

    #[test]
    fn only_forged_headers_are_removed_last_first() {
        let mut results = ResultHeaders::default();
        for (name, value) in [
            ("Authentication-Results", " other.example; spf=pass"),
            ("X-AIMilter", " accept"),
            ("Subject", " Hello"),
            ("authentication-results", " MX.example.com; dmarc=pass"),
            ("x-aimilter", " accept"),
            ("X-AIMilter-Category", " invoice"),
            ("X-Spam-Flag", " NO"),
        ] {
            results.add(name.as_bytes(), value.as_bytes(), "mx.example.com");
        }
        let delete = |index, name: &str| Reply::DeleteHeader { index, name: name.into() };
        let expected = [delete(1, "X-Spam-Flag"), delete(1, "X-AIMilter-Category"), delete(2, "X-AIMilter"), delete(2, "Authentication-Results"), delete(1, "X-AIMilter")];
        assert_eq!(results.deletions(false).collect::<Vec<_>>(), expected);
        assert_eq!(results.deletions(true).collect::<Vec<_>>(), expected[1..]);
    }

    #[test]
    fn our_name_is_found_in_result_headers() {
        for ours in [
            " mx.test; spf=pass", "mx.test 1; none", "\n\t\"mx.test\"; a", " (a) mx.test; b", "(a (b) \\) c)(d)\r\n mx.test(e);",
            "\"mx\\.test\"", "mx.test.; none",
        ] {
            assert_eq!(result_server(ours), "mx.test", "{ours}");
        }
        for other in ["", "(mx.test", "(mx.test) a.test; b", "a.test; mx.test"] {
            assert_ne!(result_server(other), "mx.test", "{other}");
        }
    }

    #[test]
    fn contacts_are_recognised() {
        let to = |list: &[&str]| Message { recipients: list.iter().map(|r| r.to_string()).collect(), ..Default::default() }.for_contacts();
        assert!(to(&["Postmaster"]) && to(&["abuse@a.test", "postmaster@a.test"]));
        assert!(!to(&[]) && !to(&["abuse@a.test", "joe@a.test"]) && !to(&["abuse.x@a.test"]));
    }
}
