//! Suggests action thresholds from mail already sorted into good and bad.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use mail_parser::mailbox::mbox;
use mail_parser::{Host, MessageParser, Protocol};
use tokio::task::JoinSet;

use crate::auth::{Envelope, system_hostname};
use crate::blocklist::is_public;
use crate::config::{Actions, Config};
use crate::content::with_crlf;
use crate::engine::Engine;

/// With fewer messages of either kind no thresholds are suggested.
const MIN_MESSAGES: usize = 50;
const MAX_FAILURES_IN_A_ROW: usize = 5;
const STEP: f64 = 0.5;
const EXAMPLES: usize = 10;

pub struct Options {
    pub ham: PathBuf,
    pub spam: PathBuf,
    /// Newest messages used of each kind.
    pub limit: usize,
    /// Use the results stored in X-AIMilter headers instead of checking again.
    pub recorded: bool,
}

/// What an action may cost, by how much harm a mistake does.
struct Rule {
    name: &'static str,
    /// Share of good mail that may be hit.
    allowed: f64,
    /// Distance kept from the highest acceptable good message.
    margin: f64,
    /// Good messages needed before lowering a threshold.
    evidence: usize,
}

const MARK_AS_SPAM: Rule = Rule { name: "mark_as_spam", allowed: 0.01, margin: 0.5, evidence: 100 };
// Real senders only lose a few minutes, once.
const GREYLIST: Rule = Rule { name: "greylist", allowed: 0.01, margin: 0.5, evidence: 100 };
const TEMPFAIL: Rule = Rule { name: "tempfail", allowed: 0.001, margin: 1.0, evidence: 500 };
const REJECT: Rule = Rule { name: "reject", allowed: 0.0, margin: 2.0, evidence: 1000 };
const DISCARD: Rule = Rule { name: "discard", allowed: 0.0, margin: 2.0, evidence: 1000 };

struct Sample {
    name: String,
    score: f64,
    findings: Vec<(String, f64)>,
}

#[derive(Default)]
struct Group {
    samples: Vec<Sample>,
    /// Local or authenticated mail, which the milter does not check.
    unchecked: usize,
    /// Not a mail message, or without a recorded result.
    unusable: usize,
    failed: usize,
}

pub struct Report {
    ham: Group,
    spam: Group,
    /// Action, current and suggested threshold.
    actions: Vec<(Rule, f64, f64)>,
}

pub async fn run(config: Config, options: &Options) -> Result<Report> {
    let actions = current(&config.actions);
    let trusted = Arc::new(config.trusted_networks.clone());
    let hostname = system_hostname();
    // Twice the number of model slots keeps the model busy during DNS lookups.
    let parallel = config.model.max_concurrent * 2;
    let engine = if options.recorded { None } else { Some(Arc::new(Engine::new(config, None)?)) };
    let mut groups = Vec::new();
    for (label, path) in [("good mail", &options.ham), ("spam", &options.spam)] {
        let messages = find_messages(path, options.limit)?;
        ensure!(!messages.is_empty(), "no messages in {}", path.display());
        groups.push(match &engine {
            Some(engine) => check(label, messages, engine, &trusted, &hostname, parallel).await?,
            None => read_recorded(messages),
        });
    }
    let (spam, ham) = (groups.pop().unwrap(), groups.pop().unwrap());
    let actions = suggest_all(actions, &scores(&ham), &scores(&spam));
    Ok(Report { ham, spam, actions })
}

// ---- finding messages ----------------------------------------------------

struct Source {
    name: String,
    content: Content,
}

enum Content {
    File(PathBuf),
    Bytes(Vec<u8>),
}

impl Source {
    fn read(self) -> std::io::Result<(String, Vec<u8>)> {
        let mut raw = match self.content {
            Content::File(path) => std::fs::read(path)?,
            Content::Bytes(bytes) => bytes,
        };
        // Some tools keep the mbox separator line in single-message files.
        if raw.starts_with(b"From ") {
            let end = raw.iter().position(|b| *b == b'\n').map_or(raw.len(), |at| at + 1);
            raw.drain(..end);
        }
        Ok((self.name, with_crlf(&raw)))
    }
}

/// A directory (Maildir or plain files, searched recursively) or an mbox file.
fn find_messages(path: &Path, limit: usize) -> Result<Vec<Source>> {
    let metadata = std::fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if metadata.is_dir() {
        let mut files = Vec::new();
        walk(path, &mut files).with_context(|| format!("cannot read {}", path.display()))?;
        files.sort_by(|a, b| b.cmp(a));
        files.truncate(limit);
        let source = |(_, path): (_, PathBuf)| Source { name: path.display().to_string(), content: Content::File(path) };
        return Ok(files.into_iter().map(source).collect());
    }
    let file = std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut messages = Vec::new();
    for (number, message) in mbox::MessageIterator::new(std::io::BufReader::new(file)).enumerate() {
        let message = message.map_err(|_| anyhow::anyhow!("cannot read {}", path.display()))?;
        let name = format!("{} message {}", path.display(), number + 1);
        messages.push(Source { name, content: Content::Bytes(message.unwrap_contents()) });
    }
    // New mail is added at the end.
    messages.drain(..messages.len().saturating_sub(limit));
    Ok(messages)
}

fn walk(directory: &Path, files: &mut Vec<(SystemTime, PathBuf)>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let kind = entry.file_type()?;
        // "tmp" holds messages still being delivered.
        if kind.is_dir() && name != "tmp" {
            walk(&entry.path(), files)?;
        } else if kind.is_file() && !name.starts_with('.') && !name.starts_with("dovecot") {
            files.push((entry.metadata()?.modified()?, entry.path()));
        }
    }
    Ok(())
}

/// The first line must be a header, which index files and notes do not have.
fn is_mail(raw: &[u8]) -> bool {
    let line = raw.split(|b| *b == b'\n').next().unwrap_or(b"");
    let name = line.split(|b| *b == b':').next().unwrap_or(b"");
    name.len() < line.len() && !name.is_empty() && name.iter().all(u8::is_ascii_graphic)
}

// ---- checking ------------------------------------------------------------

async fn check(
    label: &str,
    messages: Vec<Source>,
    engine: &Arc<Engine>,
    trusted: &Arc<Vec<IpNet>>,
    hostname: &str,
    parallel: usize,
) -> Result<Group> {
    enum Outcome {
        Checked(Sample),
        Unchecked,
        Unusable,
        Failed(String),
    }
    let total = messages.len();
    let (mut group, mut waiting, mut running) = (Group::default(), messages.into_iter(), JoinSet::new());
    let (mut done, mut failures_in_a_row) = (0, 0);
    loop {
        while running.len() < parallel
            && let Some(source) = waiting.next()
        {
            let (engine, trusted, hostname) = (engine.clone(), trusted.clone(), hostname.to_owned());
            running.spawn(async move {
                let Ok((name, raw)) = source.read() else { return Outcome::Unusable };
                if !is_mail(&raw) {
                    return Outcome::Unusable;
                }
                let Some(origin) = origin(&raw, &trusted) else { return Outcome::Unchecked };
                let envelope =
                    Envelope { ip: origin.ip, helo: &origin.helo, sender: &origin.sender, recipients: &[], hostname: &hostname };
                let verdict = engine.evaluate_fully(&raw, &envelope).await;
                match verdict.model_error {
                    Some(error) => Outcome::Failed(error),
                    None => Outcome::Checked(Sample { name, score: verdict.score, findings: verdict.findings }),
                }
            });
        }
        let Some(result) = running.join_next().await else { break };
        done += 1;
        if done % 100 == 0 || done == total {
            eprintln!("{label}: {done} of {total}");
        }
        match result.context("a message could not be processed")? {
            Outcome::Checked(sample) => {
                failures_in_a_row = 0;
                group.samples.push(sample);
            }
            Outcome::Unchecked => group.unchecked += 1,
            Outcome::Unusable => group.unusable += 1,
            Outcome::Failed(error) => {
                group.failed += 1;
                failures_in_a_row += 1;
                if failures_in_a_row >= MAX_FAILURES_IN_A_ROW {
                    bail!("stopped, the model does not answer: {error}");
                }
            }
        }
    }
    Ok(group)
}

#[derive(Debug, PartialEq)]
struct Origin {
    ip: Option<IpAddr>,
    helo: String,
    sender: String,
}

/// How the message reached us, from the headers our mail server added on top.
/// `None` for mail the milter would not have checked.
fn origin(raw: &[u8], trusted: &[IpNet]) -> Option<Origin> {
    let Some(message) = MessageParser::default().parse(raw) else {
        return Some(Origin { ip: None, helo: String::new(), sender: String::new() });
    };
    let sender = message.headers().return_path().and_then(|list| list.first()).unwrap_or("");
    let sender = sender.trim_matches(['<', '>', ' ']).to_owned();
    let mut any = false;
    for received in message.headers().all_received() {
        any = true;
        let Some(ip) = received.from_ip().map(|ip| ip.to_canonical()) else { continue };
        if !is_public(&ip) || trusted.iter().any(|net| net.contains(&ip)) {
            continue;
        }
        use Protocol::*;
        if matches!(received.with(), Some(ESMTPA | ESMTPSA | UTF8SMTPA | UTF8SMTPSA)) {
            return None;
        }
        let helo = match received.helo().or(received.from()) {
            Some(Host::Name(name)) => name.to_owned(),
            Some(Host::IpAddr(ip)) => format!("[{ip}]"),
            None => String::new(),
        };
        return Some(Origin { ip: Some(ip), helo, sender });
    }
    // Samples from elsewhere may have no trace of their origin at all.
    (!any).then_some(Origin { ip: None, helo: String::new(), sender })
}

fn read_recorded(messages: Vec<Source>) -> Group {
    let mut group = Group::default();
    for source in messages {
        let sample = source.read().ok().and_then(|(name, raw)| {
            let message = MessageParser::default().parse(&raw)?;
            // Ours is the topmost one.
            let header = message.headers().all("X-AIMilter").next()?;
            recorded(name, &String::from_utf8_lossy(header.raw_value()))
        });
        match sample {
            Some(sample) => group.samples.push(sample),
            None => group.unusable += 1,
        }
    }
    group
}

/// Reads `action; score=1.5; dry_run=yes;\n\tname=1.0\n\tname=0.5`.
fn recorded(name: String, header: &str) -> Option<Sample> {
    let mut score = None;
    let mut findings = Vec::new();
    for word in header.split([';', ' ', '\t', '\r', '\n']) {
        match word.split_once('=') {
            Some(("score", value)) => score = value.parse().ok(),
            Some((key, value)) => findings.extend(value.parse().ok().map(|points| (key.to_owned(), points))),
            None => {}
        }
    }
    Some(Sample { name, score: score?, findings })
}

// ---- suggestions ---------------------------------------------------------

fn current(actions: &Actions) -> Vec<(Rule, f64)> {
    [
        (MARK_AS_SPAM, actions.mark_as_spam),
        (GREYLIST, actions.greylist),
        (TEMPFAIL, actions.tempfail),
        (REJECT, actions.reject),
        (DISCARD, actions.discard),
    ]
    .into_iter()
    .filter_map(|(rule, threshold)| Some((rule, threshold?)))
    .collect()
}

fn scores(group: &Group) -> Vec<f64> {
    group.samples.iter().map(|sample| sample.score).collect()
}

fn reached(scores: &[f64], threshold: f64) -> usize {
    scores.iter().filter(|score| **score >= threshold).count()
}

fn suggest_all(current: Vec<(Rule, f64)>, ham: &[f64], spam: &[f64]) -> Vec<(Rule, f64, f64)> {
    let mut suggestions: Vec<(Rule, f64, f64)> = Vec::new();
    for (rule, now) in current {
        // Actions keep their order, whatever order that is.
        let before = suggestions.iter().filter(|(_, other, _)| *other <= now).map(|(.., threshold)| *threshold);
        let threshold = before.fold(suggest(&rule, now, ham, spam), f64::max);
        suggestions.push((rule, now, threshold));
    }
    suggestions
}

/// Keeps the current threshold unless it hits too much good mail, or a lower
/// one would safely catch more spam.
fn suggest(rule: &Rule, current: f64, ham: &[f64], spam: &[f64]) -> f64 {
    let permitted = (rule.allowed * ham.len() as f64).floor() as usize;
    let mut lowest = STEP;
    while reached(ham, lowest) > permitted {
        lowest += STEP;
    }
    let safe = lowest + rule.margin;
    if current < lowest {
        return safe;
    }
    if ham.len() < rule.evidence {
        return current;
    }
    let mut threshold = current;
    while threshold - STEP >= safe && reached(spam, threshold) < reached(spam, safe) {
        threshold -= STEP;
    }
    threshold
}

// ---- report --------------------------------------------------------------

fn share(count: usize, total: usize) -> String {
    if total == 0 { "-".into() } else { format!("{count} ({:.1}%)", 100.0 * count as f64 / total as f64) }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (ham, spam) = (scores(&self.ham), scores(&self.spam));
        writeln!(f, "{:<12}{:>10}{:>16}{:>10}{:>10}", "", "used", "never checked", "unusable", "failed")?;
        for (label, group) in [("good mail", &self.ham), ("spam", &self.spam)] {
            let used = group.samples.len();
            writeln!(f, "{label:<12}{used:>10}{:>16}{:>10}{:>10}", group.unchecked, group.unusable, group.failed)?;
        }

        writeln!(f, "\nWith the current thresholds")?;
        writeln!(f, "{:<22}{:>18}{:>18}", "", "good mail hit", "spam caught")?;
        for (rule, now, _) in &self.actions {
            let (hit, caught) = (reached(&ham, *now), reached(&spam, *now));
            let action = format!("{} = {now:.1}", rule.name);
            writeln!(f, "{action:<22}{:>18}{:>18}", share(hit, ham.len()), share(caught, spam.len()))?;
        }

        if ham.len() < MIN_MESSAGES || spam.len() < MIN_MESSAGES {
            writeln!(f, "\nNo suggestion: at least {MIN_MESSAGES} usable messages of each kind are needed.")?;
        } else {
            writeln!(f, "\nSuggested\n[actions]")?;
            for (rule, now, new) in &self.actions {
                let setting = format!("{} = {new:.1}", rule.name);
                if new == now {
                    writeln!(f, "{setting:<22}# unchanged")?;
                } else {
                    let (hit, caught) = (reached(&ham, *new), reached(&spam, *new));
                    let (hit, caught) = (share(hit, ham.len()), share(caught, spam.len()));
                    writeln!(f, "{setting:<22}# was {now:.1}; good mail hit {hit}, spam caught {caught}")?;
                }
            }
            // "Rule of three": 95 % upper limit for something never observed.
            let limit = 300.0 / ham.len() as f64;
            writeln!(f, "\nEven an action that hit none of these {} good messages may hit up to", ham.len())?;
            writeln!(f, "{limit:.1}% of good mail in general. More messages make this more certain.")?;
        }

        // The model has a small doubt about nearly every message, so how often
        // it is found says little without the points.
        let mut names: BTreeMap<&str, [(usize, f64); 2]> = BTreeMap::new();
        for (kind, group) in [&self.ham, &self.spam].into_iter().enumerate() {
            for (name, points) in group.samples.iter().flat_map(|sample| &sample.findings) {
                let (count, sum) = &mut names.entry(name).or_default()[kind];
                *count += 1;
                *sum += points;
            }
        }
        writeln!(f, "\n{:<34}{:>16}{:>8}{:>16}{:>8}", "Finding", "in good mail", "points", "in spam", "points")?;
        for (name, counts) in names {
            write!(f, "{name:<34}")?;
            for ((count, sum), total) in counts.into_iter().zip([ham.len(), spam.len()]) {
                let average = if count == 0 { "-".into() } else { format!("{:.1}", sum / count as f64) };
                write!(f, "{:>16}{average:>8}", share(count, total))?;
            }
            writeln!(f)?;
        }

        let lowest = self.actions.iter().map(|(_, now, _)| *now).fold(f64::INFINITY, f64::min);
        let mut wrong: Vec<&Sample> = self.ham.samples.iter().filter(|s| s.score >= lowest).collect();
        wrong.sort_by(|a, b| b.score.total_cmp(&a.score));
        examples(f, &format!("Good mail hit by an action: {}, highest scores first", wrong.len()), &wrong)?;
        let mut missed: Vec<&Sample> = self.spam.samples.iter().filter(|s| s.score < lowest).collect();
        missed.sort_by(|a, b| a.score.total_cmp(&b.score));
        examples(f, &format!("Spam not caught: {}, lowest scores first", missed.len()), &missed)
    }
}

fn examples(f: &mut fmt::Formatter<'_>, title: &str, samples: &[&Sample]) -> fmt::Result {
    if samples.is_empty() {
        return Ok(());
    }
    writeln!(f, "\n{title}. Check that they are in the right folder.")?;
    for sample in samples.iter().take(EXAMPLES) {
        let findings: Vec<String> = sample.findings.iter().map(|(name, points)| format!("{name}={points:.1}")).collect();
        writeln!(f, "{:>6.1}  {}\n        {}", sample.score, sample.name, findings.join(" "))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn many(parts: &[(f64, usize)]) -> Vec<f64> {
        parts.iter().flat_map(|(score, count)| vec![*score; *count]).collect()
    }

    #[test]
    fn good_thresholds_are_left_alone() {
        let (ham, spam) = (many(&[(0.0, 2000)]), many(&[(20.0, 2000)]));
        for (rule, now) in current(&Actions::default()) {
            assert_eq!(suggest(&rule, now, &ham, &spam), now, "{}", rule.name);
        }
    }

    #[test]
    fn thresholds_hitting_good_mail_are_raised() {
        // One good message in a thousand scores 13.
        let (ham, spam) = (many(&[(0.0, 999), (13.0, 1)]), many(&[(20.0, 500)]));
        assert_eq!(suggest(&REJECT, 12.0, &ham, &spam), 15.5);
        // The same message is within what greylisting tolerates.
        assert_eq!(suggest(&GREYLIST, 8.0, &ham, &spam), 8.0);
    }

    #[test]
    fn lowering_needs_enough_good_mail() {
        let spam = many(&[(9.0, 500)]);
        assert_eq!(suggest(&REJECT, 12.0, &many(&[(1.0, 999)]), &spam), 12.0);
        assert_eq!(suggest(&REJECT, 12.0, &many(&[(1.0, 1000)]), &spam), 9.0);
    }

    #[test]
    fn harsher_actions_stay_above_milder_ones() {
        let ham = many(&[(0.0, 900), (6.0, 100)]);
        let actions = Actions { mark_as_spam: Some(4.0), greylist: Some(8.0), ..Actions::default() };
        let suggestions = suggest_all(current(&actions), &ham, &many(&[(20.0, 1000)]));
        let thresholds: Vec<f64> = suggestions.iter().map(|s| s.2).collect();
        assert_eq!(thresholds, [7.0, 8.0, 12.0]);
    }

    #[test]
    fn thresholds_in_another_order_stay_so() {
        let actions = Actions { greylist: Some(3.0), discard: Some(10.0), ..Actions::default() };
        let suggestions = suggest_all(current(&actions), &many(&[(0.0, 2000)]), &many(&[(20.0, 1000)]));
        assert!(suggestions.iter().all(|(_, now, new)| now == new));
    }

    #[test]
    fn origin_is_read_from_our_own_received_header() {
        let read = |raw: &str| origin(&with_crlf(raw.as_bytes()), &["198.51.100.0/24".parse().unwrap()]);
        let postfix = "Return-Path: <joe@example.org>\nReceived: from filter (localhost [127.0.0.1])\n\tby mx.test (Postfix) with ESMTP id 1;\n\tSat, 26 Dec 2026 10:00:00 +0100 (CET)\n\
            Received: from mail.example.org (mail.example.org [203.0.113.9])\n\tby mx.test (Postfix) with ESMTPS id 2\n\tfor <a@test>; Sat, 26 Dec 2026 10:00:00 +0100 (CET)\n\
            Received: from evil (evil [192.0.2.200]) by mail.example.org with ESMTPSA id 3; Sat, 26 Dec 2026 09:59:00 +0100\nFrom: joe@example.org\n\nHi\n";
        let expected = Origin {
            ip: Some("203.0.113.9".parse().unwrap()),
            helo: "mail.example.org".into(),
            sender: "joe@example.org".into(),
        };
        assert_eq!(read(postfix), Some(expected));
        let authenticated = postfix.replace("with ESMTPS id 2", "with ESMTPSA id 2");
        assert_eq!(read(&authenticated), None);
        let trusted = "Received: from a (a [198.51.100.7]) by mx.test with ESMTP id 1; Sat, 26 Dec 2026 10:00:00 +0100\nFrom: a@b\n\nHi\n";
        assert_eq!(read(trusted), None);
        assert_eq!(read("From: a@b\n\nHi\n").unwrap().ip, None);
    }

    #[test]
    fn recorded_results_are_read() {
        let sample = recorded("x".into(), " reject; score=17.5; dry_run=yes;\r\n\tsender.spf_fail=2.0\r\n\tspamcop=4.0\r\n").unwrap();
        assert_eq!((sample.score, sample.findings.len()), (17.5, 2));
        assert_eq!(recorded("x".into(), " accept; score=0.0;\n\tnone").unwrap().findings.len(), 0);
        assert!(recorded("x".into(), " accept").is_none());
    }

    #[test]
    fn other_files_are_not_mail() {
        assert!(is_mail(b"Return-Path: <a@b>\r\nFrom: a\r\n\r\n"));
        for other in [&b"mv 00001.abc 00002.def\nx: y"[..], b"", b"two words: no", b"\x89PNG\r\n"] {
            assert!(!is_mail(other));
        }
    }
}
