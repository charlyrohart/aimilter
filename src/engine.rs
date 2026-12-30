//! Combines all findings into a score and picks the action.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::attachments::Attachments;
use crate::auth::{AuthResults, Authenticator, DmarcPolicy, Envelope, Outcome};
use crate::blocklist::Blocklists;
use crate::config::{Actions, Config, OnFailure, Scores};
use crate::content::Content;
use crate::history::{History, Past};
use crate::links::Links;
use crate::llm::{Answer, Llm, Opinion};
use crate::pictures::Picture;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    Accept,
    MarkAsSpam,
    /// Deferred once because the sender is not known yet.
    Greylist,
    Tempfail,
    Reject,
    Discard,
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Action::Accept => "accept",
            Action::MarkAsSpam => "mark_as_spam",
            Action::Greylist => "greylist",
            Action::Tempfail => "tempfail",
            Action::Reject => "reject",
            Action::Discard => "discard",
        })
    }
}

#[derive(Debug)]
pub struct Verdict {
    pub action: Action,
    pub score: f64,
    /// Name and points.
    pub findings: Vec<(String, f64)>,
    pub auth: AuthResults,
    /// `None` if the model failed or was not needed.
    pub opinion: Option<Opinion>,
    /// The category to name in a header, if the message is delivered.
    kind: Option<String>,
    /// Why the model could not be asked for one, though it judged the message.
    pub category_error: Option<String>,
    pub model_error: Option<String>,
    pub model_time: Duration,
    /// The model was asked the same not long ago, and not again.
    pub answer_reused: bool,
    /// Pictures the model was asked to look at.
    pub pictures: usize,
    /// How many of them its answer includes.
    pub pictures_read: usize,
    /// Why not all of them.
    pub pictures_error: Option<String>,
    /// `None` without a database.
    pub past: Option<Past>,
}

/// Probability of phishing or a scam from which earlier mail counts for
/// nothing: the account of a known sender may have been taken over.
const FRAUD: f64 = 0.5;
/// Probability of phishing or a scam, or of text meant to influence a filter,
/// from which no category is named: a folder must not make doubtful mail look
/// like any other, and the sender must not choose it.
const DOUBT: f64 = 0.2;

pub struct Engine {
    authenticator: Authenticator,
    blocklists: Blocklists,
    llm: Llm,
    actions: Actions,
    scores: Scores,
    on_failure: OnFailure,
    history: Option<Arc<History>>,
}

impl Engine {
    /// Without `history`, every message is judged on its own.
    pub fn new(config: Config, history: Option<Arc<History>>) -> Result<Self> {
        let authenticator = Authenticator::new(config.dns_server)?;
        Ok(Self {
            history,
            blocklists: Blocklists::new(config.blocklists, authenticator.resolver().clone()),
            authenticator,
            on_failure: config.model.on_failure,
            llm: Llm::new(config.model, config.categories)?,
            actions: config.actions,
            scores: config.scores,
        })
    }

    pub fn llm(&self) -> &Llm {
        &self.llm
    }

    pub fn blocklists(&self) -> &Blocklists {
        &self.blocklists
    }

    pub fn history(&self) -> Option<&History> {
        self.history.as_deref()
    }

    /// `complete` is false when the end of the body is missing from `raw`.
    pub async fn evaluate(&self, raw: &[u8], complete: bool, envelope: &Envelope<'_>) -> Verdict {
        self.evaluate_inner(raw, complete, envelope, false).await
    }

    /// Asks the model even if the outcome is certain, to get the full score.
    pub async fn evaluate_fully(&self, raw: &[u8], envelope: &Envelope<'_>) -> Verdict {
        self.evaluate_inner(raw, true, envelope, true).await
    }

    async fn evaluate_inner(&self, raw: &[u8], complete: bool, envelope: &Envelope<'_>, fully: bool) -> Verdict {
        let content = Content::read(raw);
        let domains = content.domains(envelope.sender);
        let (auth, listed) = tokio::join!(
            self.authenticator.verify(raw, complete, envelope),
            self.blocklists.check(envelope.ip, &domains),
        );
        let past = match &self.history {
            Some(history) => history.look_up(auth.proven_from(), envelope.recipients, &content.references).await,
            None => None,
        };
        let mut evidence = Evidence::default();
        evidence.add_auth(&self.scores, &auth);
        evidence.add_helo(&self.scores, envelope);
        evidence.add_content(&self.scores, &content, &auth);
        evidence.add_listed(listed);

        // Nothing the model says could change the outcome of such mail.
        let started = Instant::now();
        let certain = !fully && evidence.lowest(&self.scores, past.as_ref()) >= last_threshold(&self.actions);
        let (result, answer_reused) = if certain {
            (None, false)
        } else {
            let describe = |max_text| content.describe(&auth, past.as_ref(), max_text);
            let (result, reused) = self.ask(&content.pictures, describe).await;
            (Some(result), reused)
        };
        let model_time = started.elapsed();
        let pictures = if certain { 0 } else { content.pictures.len() };
        let (mut pictures_read, mut pictures_error) = (0, None);
        let (mut category, mut category_error) = (None, None);
        let (opinion, model_error) = match result {
            Some(Ok(answer)) => {
                pictures_read = answer.pictures_read;
                pictures_error = answer.pictures_error.map(|error| format!("{error:#}"));
                match answer.category {
                    Ok(answer) => category = answer,
                    Err(error) => category_error = Some(format!("{error:#}")),
                }
                (Some(answer.opinion), None)
            }
            Some(Err(error)) => (None, Some(format!("{error:#}"))),
            None => (None, None),
        };
        // The sender writes the text the category comes from.
        let doubtful = evidence.strong
            || opinion.is_none_or(|opinion| opinion.phishing + opinion.scam >= DOUBT || opinion.manipulation >= DOUBT);
        let kind = category.filter(|_| !doubtful);
        if let Some(opinion) = &opinion {
            evidence.add_opinion(&self.scores, opinion);
        }
        if let Some(past) = &past {
            evidence.add_past(&self.scores, past, opinion.as_ref());
        }

        let score = evidence.total().max(0.0);
        let mut action = choose(&self.actions, score);
        // Deferring only makes sense if the message would otherwise get through.
        if model_error.is_some()
            && self.on_failure == OnFailure::Tempfail
            && matches!(action, Action::Accept | Action::MarkAsSpam)
        {
            action = Action::Tempfail;
        }
        let findings = evidence.findings;
        Verdict {
            action,
            score,
            findings,
            auth,
            kind,
            category_error,
            opinion,
            model_error,
            model_time,
            answer_reused,
            pictures,
            pictures_read,
            pictures_error,
            past,
        }
    }

    /// The answer of the model, and whether it is one given before: a message
    /// that was greylisted comes back unchanged. What is known about the
    /// sender is part of the question, so a new fact means a new answer.
    async fn ask(&self, pictures: &[Picture], describe: impl Fn(usize) -> String) -> (Result<Answer>, bool) {
        let Some(history) = &self.history else { return (self.llm.ask(pictures, describe).await, false) };
        let question = self.llm.key(&describe(self.llm.max_text()), pictures);
        if let Some((opinion, category)) = history.answer(question).await {
            return (Ok(Answer { opinion, category: Ok(category), pictures_read: 0, pictures_error: None }), true);
        }
        let result = self.llm.ask(pictures, describe).await;
        if let Ok(answer) = &result
            && answer.is_final()
            && let Ok(category) = &answer.category
        {
            history.keep_answer(question, answer.opinion, category.clone()).await;
        }
        (result, false)
    }
}

#[derive(Default)]
struct Evidence {
    findings: Vec<(String, f64)>,
    /// Something a favourable opinion of the text must not make up for.
    strong: bool,
}

impl Evidence {
    fn add(&mut self, name: &str, points: f64) {
        if points.abs() >= 0.05 {
            self.findings.push((name.to_owned(), points));
        }
    }

    fn total(&self) -> f64 {
        self.findings.iter().map(|(_, points)| points).sum()
    }

    /// The total if the model has only good to say.
    fn lowest(&self, scores: &Scores, past: Option<&Past>) -> f64 {
        let credits: f64 = past.iter().flat_map(|past| past.credits(scores)).map(|(_, points)| points).sum();
        self.total() - if self.strong { 0.0 } else { scores.model.legitimate_credit + credits }
    }

    fn add_auth(&mut self, scores: &Scores, auth: &AuthResults) {
        // SPF fails whenever mail is forwarded, and says nothing new once the
        // sender is known.
        match auth.spf.filter(|_| !auth.from_verified()) {
            Some(Outcome::Fail) => self.add("sender.spf_fail", scores.sender.spf_fail),
            Some(Outcome::SoftFail) => self.add("sender.spf_softfail", scores.sender.spf_softfail),
            Some(Outcome::None | Outcome::PermError) => self.add("sender.spf_missing", scores.sender.spf_missing),
            _ => {}
        }
        if auth.dmarc == Outcome::Fail {
            self.strong = true;
            match auth.dmarc_policy {
                DmarcPolicy::Reject => self.add("sender.dmarc_fail_policy_reject", scores.sender.dmarc_fail_policy_reject),
                DmarcPolicy::Quarantine => self.add("sender.dmarc_fail_policy_quarantine", scores.sender.dmarc_fail_policy_quarantine),
                DmarcPolicy::None => self.add("sender.dmarc_fail_policy_none", scores.sender.dmarc_fail_policy_none),
            }
        }
        if matches!(auth.reverse_dns, Some(Outcome::Fail | Outcome::PermError)) {
            self.add("sender.reverse_dns_missing", scores.sender.reverse_dns_missing);
        }
        if auth.from.is_empty() || auth.from_ambiguous {
            self.strong = true;
            self.add("sender.from_invalid", scores.sender.from_invalid);
        }
    }

    /// Mail servers give their own full name; bots often give nothing useful
    /// or our name.
    fn add_helo(&mut self, scores: &Scores, envelope: &Envelope<'_>) {
        let helo = envelope.helo.trim_end_matches('.');
        let literal = helo.starts_with('[') && helo.ends_with(']');
        let invalid = !literal
            && (!helo.contains('.')
                || helo.parse::<std::net::IpAddr>().is_ok()
                || helo.eq_ignore_ascii_case(envelope.hostname));
        if envelope.ip.is_some() && invalid {
            self.add("sender.helo_invalid", scores.sender.helo_invalid);
        }
    }

    fn add_content(&mut self, scores: &Scores, content: &Content, auth: &AuthResults) {
        let Links { deceptive, ip_address, lookalike, .. } = content.links;
        let Attachments { executable, macros, encrypted, archive, html, .. } = content.attachments;
        let from_deceptive = content.from_deceptive && !(content.from_list && auth.from_verified());
        for (found, name, points) in [
            (from_deceptive, "sender.other_address_in_name", scores.sender.other_address_in_name),
            (content.date_invalid, "message.date_invalid", scores.message.date_invalid),
            (content.message_id_invalid, "message.id_invalid", scores.message.id_invalid),
            (content.image_only, "message.image_without_text", scores.message.image_without_text),
            (deceptive, "links.disguised_by_at_sign", scores.links.disguised_by_at_sign),
            (ip_address, "links.ip_address", scores.links.ip_address),
            (lookalike, "links.lookalike_letters", scores.links.lookalike_letters),
            (executable, "files.executable", scores.files.executable),
            (macros, "files.office_macros", scores.files.office_macros),
            (encrypted, "files.encrypted_zip", scores.files.encrypted_zip),
            (archive, "files.unreadable_archive", scores.files.unreadable_archive),
            (html, "files.web_page", scores.files.web_page),
        ] {
            if found {
                self.add(name, points);
            }
        }
        self.strong |= deceptive || lookalike || executable;
    }

    fn add_listed(&mut self, listed: Vec<(String, f64)>) {
        for (name, points) in listed {
            self.strong = true;
            self.add(&name, points);
        }
    }

    fn add_opinion(&mut self, scores: &Scores, opinion: &Opinion) {
        self.add("model.spam", opinion.spam * scores.model.spam);
        self.add("model.phishing", opinion.phishing * scores.model.phishing);
        self.add("model.scam", opinion.scam * scores.model.scam);
        self.add("model.filter_manipulation", opinion.manipulation * scores.model.filter_manipulation);
        // The sender writes the text the model reads, so a good opinion counts
        // for little and never makes up for strong evidence.
        if !self.strong {
            self.add("model.legitimate_credit", -opinion.legitimate * scores.model.legitimate_credit);
        }
    }
}

impl Evidence {
    /// Knowing the sender makes up for doubts, but neither for strong evidence
    /// nor for a text that the model takes for fraud.
    fn add_past(&mut self, scores: &Scores, past: &Past, opinion: Option<&Opinion>) {
        let fraud = opinion.is_some_and(|opinion| opinion.phishing + opinion.scam >= FRAUD);
        if self.strong || fraud {
            return;
        }
        for (name, points) in past.credits(scores) {
            self.add(name, -points);
        }
    }
}

/// Score beyond which no other action applies.
fn last_threshold(actions: &Actions) -> f64 {
    let all = [actions.mark_as_spam, actions.greylist, actions.tempfail, actions.reject, actions.discard];
    all.into_iter().flatten().fold(f64::NAN, f64::max)
}

/// The action with the highest threshold the score reaches.
/// Greylisting is not among these: it depends on the sender and comes first.
fn choose(actions: &Actions, score: f64) -> Action {
    [
        (actions.mark_as_spam, Action::MarkAsSpam),
        (actions.tempfail, Action::Tempfail),
        (actions.reject, Action::Reject),
        (actions.discard, Action::Discard),
    ]
    .into_iter()
    .filter_map(|(threshold, action)| threshold.filter(|t| score >= *t).map(|t| (t, action)))
    .max_by(|a, b| a.0.total_cmp(&b.0))
    .map_or(Action::Accept, |(_, action)| action)
}

impl Verdict {
    /// For recipients whose mail must not be refused. Waiting for the model is
    /// fine, because that ends.
    pub fn spare(&mut self) {
        let waiting = self.action == Action::Tempfail && self.model_error.is_some();
        if self.action != Action::Accept && !waiting {
            self.action = Action::MarkAsSpam;
        }
    }

    /// The category to name in a header, only for mail that is delivered
    /// unmarked: what is marked belongs with the spam.
    pub fn category(&self) -> Option<&str> {
        self.kind.as_deref().filter(|_| self.action == Action::Accept)
    }

    /// `name=points` list for logs and headers.
    pub fn details(&self) -> String {
        let list: Vec<String> =
            self.findings.iter().map(|(name, points)| format!("{name}={points:.1}")).collect();
        if list.is_empty() { "none".into() } else { list.join(" ") }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::Earlier;

    fn total(auth: &AuthResults, opinion: &Opinion) -> f64 {
        let (scores, mut evidence) = (Scores::default(), Evidence::default());
        evidence.add_auth(&scores, auth);
        evidence.add_opinion(&scores, opinion);
        evidence.total()
    }

    fn clean() -> AuthResults {
        AuthResults { spf: Some(Outcome::Pass), from: "a@b.example".into(), ..Default::default() }
    }

    #[test]
    fn highest_reached_threshold_wins() {
        let actions = Actions::default();
        assert_eq!(choose(&actions, 7.9), Action::Accept);
        assert_eq!(choose(&actions, 8.0), Action::MarkAsSpam);
        assert_eq!(choose(&actions, 11.9), Action::MarkAsSpam);
        assert_eq!(choose(&actions, 99.0), Action::Reject);
        let none = Actions { mark_as_spam: None, greylist: None, tempfail: None, reject: None, discard: None };
        assert_eq!(choose(&none, 99.0), Action::Accept);
    }

    #[test]
    fn category_alone_never_rejects_by_default() {
        for opinion in [
            Opinion { phishing: 1.0, ..Default::default() },
            Opinion { spam: 1.0, ..Default::default() },
            Opinion { scam: 1.0, ..Default::default() },
        ] {
            assert_eq!(choose(&Actions::default(), total(&clean(), &opinion)), Action::MarkAsSpam);
        }
    }

    #[test]
    fn good_opinion_does_not_offset_a_forged_sender() {
        let forged =
            AuthResults { dmarc: Outcome::Fail, dmarc_policy: DmarcPolicy::Reject, ..clean() };
        let opinion = Opinion { legitimate: 1.0, ..Default::default() };
        assert_eq!(total(&forged, &opinion), Scores::default().sender.dmarc_fail_policy_reject);
        assert!(total(&clean(), &opinion) < 0.0);
    }

    #[test]
    fn temporary_dns_errors_cost_nothing() {
        let auth = AuthResults {
            spf: Some(Outcome::TempError),
            dkim: Outcome::TempError,
            dmarc: Outcome::TempError,
            reverse_dns: Some(Outcome::TempError),
            ..clean()
        };
        assert_eq!(total(&auth, &Opinion::default()), 0.0);
    }

    #[test]
    fn forwarded_mail_from_a_known_sender_costs_nothing() {
        let forwarded = AuthResults { spf: Some(Outcome::Fail), ..clean() };
        assert!(total(&forwarded, &Opinion::default()) > 0.0);
        let known = AuthResults { dmarc: Outcome::Pass, ..forwarded.clone() };
        assert_eq!(total(&known, &Opinion::default()), 0.0);
        let signed = |domain: &str| AuthResults { dkim_domains: vec![domain.into()], ..forwarded.clone() };
        assert_eq!(total(&signed("mail.b.example"), &Opinion::default()), 0.0);
        assert!(total(&signed("evil.example"), &Opinion::default()) > 0.0);
    }

    #[test]
    fn mailing_lists_may_name_the_author() {
        let points = |list: &str, dmarc| {
            let raw = format!("From: \"'joe@c.example' via Group\" <group@b.example>\r\n{list}Date: x\r\n\r\nHello");
            let mut evidence = Evidence::default();
            evidence.add_content(&Scores::default(), &Content::read(raw.as_bytes()), &AuthResults { dmarc, ..clean() });
            evidence.findings.iter().any(|(name, _)| name == "sender.other_address_in_name")
        };
        assert!(!points("List-Id: <group.b.example>\r\n", Outcome::Pass));
        assert!(points("List-Id: <group.b.example>\r\n", Outcome::None));
        assert!(points("", Outcome::Pass));
    }

    #[test]
    fn the_model_is_asked_if_it_could_matter() {
        let scores = Scores::default();
        let mut evidence = Evidence::default();
        evidence.add("files.office_macros", 12.0);
        assert!(evidence.lowest(&scores, None) < 12.0);
        let reply = Past { reply: true, ..Default::default() };
        assert_eq!(evidence.lowest(&scores, Some(&reply)), evidence.lowest(&scores, None) - scores.history.reply);
        evidence.strong = true;
        assert_eq!(evidence.lowest(&scores, Some(&reply)), 12.0);
    }

    #[test]
    fn knowing_the_sender_does_not_excuse_fraud_or_strong_evidence() {
        let scores = Scores::default();
        let known = Past {
            reply: true,
            correspondent: true,
            earlier: Some(Earlier { good: 20, bad: 0, days: 60 }),
            proven: true,
            looked_up: true,
            days: 90,
        };
        let total = |strong, opinion: Option<Opinion>| {
            let mut evidence = Evidence { strong, ..Default::default() };
            evidence.add_past(&scores, &known, opinion.as_ref());
            evidence.total()
        };
        let all = -(scores.history.reply + scores.history.correspondent + scores.history.known_sender);
        assert_eq!(total(false, None), all, "the model did not answer");
        assert_eq!(total(false, Some(Opinion { spam: 1.0, ..Default::default() })), all, "advertising from a partner");
        assert_eq!(total(false, Some(Opinion { phishing: 0.3, scam: 0.3, ..Default::default() })), 0.0);
        assert_eq!(total(true, None), 0.0);
        let new = Past { proven: true, earlier: Some(Earlier { good: 1, bad: 0, days: 0 }), ..Default::default() };
        let mut evidence = Evidence::default();
        evidence.add_past(&scores, &new, None);
        assert_eq!(evidence.total(), 0.0, "an unknown sender loses nothing");
    }

    #[test]
    fn helo_names() {
        let points = |helo| {
            let mut evidence = Evidence::default();
            let ip = Some("192.0.2.1".parse().unwrap());
            let envelope = Envelope { ip, helo, sender: "", recipients: &[], hostname: "mx.example.com" };
            evidence.add_helo(&Scores::default(), &envelope);
            evidence.total()
        };
        for good in ["mail.example.org", "[192.0.2.1]", "mail.example.org."] {
            assert_eq!(points(good), 0.0, "{good}");
        }
        for bad in ["", "localhost", "192.0.2.1", "MX.example.com"] {
            assert!(points(bad) > 0.0, "{bad}");
        }
    }

    #[test]
    fn last_threshold_is_the_highest_one() {
        assert_eq!(last_threshold(&Actions::default()), 12.0);
        let none = Actions { mark_as_spam: None, greylist: None, tempfail: None, reject: None, discard: None };
        // Comparing with NaN is false, so the model is always asked.
        assert!(last_threshold(&none).is_nan());
    }
}
