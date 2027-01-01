//! SPF, DKIM, DMARC, ARC and reverse DNS checks.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use mail_auth::dkim::DomainKey;
use mail_auth::dns::ToFqdn;
use mail_auth::dmarc::{Policy, verify::DmarcParameters};
use mail_auth::hickory_resolver::TokioResolver;
use mail_auth::hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{
    ArcResult, AuthenticatedMessage, DkimOutput, DkimResult, DmarcResult, DnsCache, DnsError, Error, IprevResult,
    MessageAuthenticator, NoCache, Parameters, ResolverCache, SpfOutput, SpfResult, TxtRecord,
};

use crate::links::registrable;

/// For each check on its own. The sender chooses most of the names looked up,
/// so waiting for one of them must not hide what the others show.
const TIMEOUT: Duration = Duration::from_secs(8);

/// Result words as used in the Authentication-Results header (RFC 8601).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Outcome {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    TempError,
    PermError,
    #[default]
    None,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Pass => "pass",
            Outcome::Fail => "fail",
            Outcome::SoftFail => "softfail",
            Outcome::Neutral => "neutral",
            Outcome::TempError => "temperror",
            Outcome::PermError => "permerror",
            Outcome::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum DmarcPolicy {
    #[default]
    None,
    Quarantine,
    Reject,
}

#[derive(Debug, Clone, Default)]
pub struct AuthResults {
    /// `None` when the client address is unknown.
    pub spf: Option<Outcome>,
    pub dkim: Outcome,
    /// Domains whose signature verified.
    pub dkim_domains: Vec<String>,
    pub dmarc: Outcome,
    pub dmarc_policy: DmarcPolicy,
    pub arc: Outcome,
    /// `None` when the client address is unknown.
    pub reverse_dns: Option<Outcome>,
    /// Address in the From header, empty if there is none.
    pub from: String,
    /// DMARC cannot tell which domain to check.
    pub from_ambiguous: bool,
    /// Domain SPF was checked for.
    pub envelope_domain: String,
    /// False if the body was cut, which makes signatures unverifiable.
    pub complete: bool,
}

pub struct Envelope<'a> {
    pub ip: Option<IpAddr>,
    pub helo: &'a str,
    pub sender: &'a str,
    /// Empty if they are not known, as for a message read from a file.
    pub recipients: &'a [String],
    pub hostname: &'a str,
}

/// Used where no mail server gives its name.
pub fn system_hostname() -> String {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    if name.trim().is_empty() { "localhost".into() } else { name.trim().to_owned() }
}

pub struct Authenticator(MessageAuthenticator);

impl Authenticator {
    pub fn new(dns_server: Option<SocketAddr>) -> Result<Self> {
        let inner = match dns_server {
            Some(server) => {
                let mut name_server = NameServerConfig::udp_and_tcp(server.ip());
                for connection in &mut name_server.connections {
                    connection.port = server.port();
                }
                let config = ResolverConfig::from_name_servers(vec![name_server]);
                MessageAuthenticator::new(config, ResolverOpts::default())
            }
            None => MessageAuthenticator::new_system_conf(),
        };
        inner.map(Self).context("cannot set up the DNS resolver")
    }

    /// DNS resolver, for other lookups.
    pub fn resolver(&self) -> &TokioResolver {
        self.0.resolver()
    }

    pub async fn verify(&self, raw: &[u8], complete: bool, envelope: &Envelope<'_>) -> AuthResults {
        let envelope_domain = envelope.sender.rsplit_once('@').map_or(envelope.helo, |(_, domain)| domain);
        let spf = async {
            let parameters =
                SpfParameters::mail_from(envelope.ip?, envelope.helo, envelope.hostname, envelope.sender);
            let output = limited(self.0.verify_spf(parameters)).await;
            let failed = || SpfOutput::new(envelope_domain.to_owned()).with_result(SpfResult::TempError);
            Some(output.unwrap_or_else(failed))
        };
        let reverse = async {
            let output = limited(self.0.verify_iprev(envelope.ip?)).await;
            Some(output.map_or(Outcome::TempError, |output| match output.result() {
                IprevResult::Pass => Outcome::Pass,
                IprevResult::Fail(_) => Outcome::Fail,
                IprevResult::TempError(_) => Outcome::TempError,
                IprevResult::PermError(_) => Outcome::PermError,
                IprevResult::None => Outcome::None,
            }))
        };
        let mut results =
            AuthResults { envelope_domain: envelope_domain.to_owned(), complete, ..Default::default() };

        let message = AuthenticatedMessage::parse(raw);
        if let Some(message) = &message {
            results.from = message.first_from_address().to_owned();
        }
        let Some(message) = message.filter(|_| complete) else {
            let (spf, reverse) = tokio::join!(spf, reverse);
            results.spf = spf.map(|output| spf_outcome(output.result()));
            results.reverse_dns = reverse;
            return results;
        };

        let keys = Keys::default();
        let dkim = async {
            self.fetch_keys(&message, &keys).await;
            limited(self.0.verify_dkim(Parameters::new(&message).with_cache(&keys))).await.unwrap_or_default()
        };
        let (spf, reverse, dkim, arc) = tokio::join!(spf, reverse, dkim, limited(self.0.verify_arc(&message)));
        results.spf = spf.as_ref().map(|output| spf_outcome(output.result()));
        results.reverse_dns = reverse;
        (results.dkim, results.dkim_domains) = dkim_outcome(&dkim);
        results.arc = arc.map_or(Outcome::TempError, |arc| match arc.result() {
            ArcResult::Pass => Outcome::Pass,
            ArcResult::None => Outcome::None,
            _ => Outcome::Fail,
        });

        let spf = spf.unwrap_or_else(|| SpfOutput::new(envelope_domain.to_owned()).with_result(SpfResult::None));
        let dmarc = self.0.verify_dmarc(DmarcParameters::new(&message, &dkim, envelope_domain, &spf));
        let Some(dmarc) = limited(dmarc).await else {
            results.dmarc = Outcome::TempError;
            return results;
        };
        results.dmarc = match dmarc.result() {
            DmarcResult::Pass => Outcome::Pass,
            DmarcResult::Fail(_) => Outcome::Fail,
            // Only for DNS failures of the domain in the From header. Those of
            // other domains are the sender's to cause and change nothing.
            DmarcResult::TempError(_) => Outcome::TempError,
            DmarcResult::PermError(_) => Outcome::PermError,
            DmarcResult::None => Outcome::None,
        };
        results.from_ambiguous = !results.from.is_empty() && dmarc.domain().is_empty();
        // Without a client address SPF is unknown, so only a pass is conclusive.
        if results.spf.is_none() && results.dmarc == Outcome::Fail {
            results.dmarc = Outcome::None;
        }
        results.dmarc_policy = match dmarc.policy() {
            Policy::Reject => DmarcPolicy::Reject,
            Policy::Quarantine => DmarcPolicy::Quarantine,
            _ => DmarcPolicy::None,
        };
        results
    }

    /// Looks up the keys of all signatures at the same time.
    async fn fetch_keys(&self, message: &AuthenticatedMessage<'_>, keys: &Keys) {
        let names = message.dkim_signatures().iter().map(|h| format!("{}._domainkey.{}.", h.header.s, h.header.d));
        let mut lookups = tokio::task::JoinSet::new();
        for name in names {
            let authenticator = self.0.clone();
            lookups.spawn(async move {
                let key = limited(authenticator.txt_lookup::<DomainKey>(&name, None::<&NoCache>)).await;
                let failed = || Err(Error::Dns(DnsError::Resolver("no answer in time".into())));
                (name, key.unwrap_or_else(failed))
            });
        }
        while let Some(result) = lookups.join_next().await {
            if let Ok((name, key)) = result {
                let name = name.to_fqdn().into_owned().into_boxed_str();
                keys.insert(name, key.map_or_else(TxtRecord::Error, TxtRecord::DomainKey), Instant::now());
            }
        }
    }
}

async fn limited<T>(check: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(TIMEOUT, check).await.ok()
}

/// DKIM keys looked up in advance, for one message.
#[derive(Default)]
struct Keys(Mutex<HashMap<Box<str>, TxtRecord>>);

impl ResolverCache<Box<str>, TxtRecord> for Keys {
    fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.lock().unwrap().get(name).cloned()
    }

    fn remove<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.lock().unwrap().remove(name)
    }

    fn insert(&self, name: Box<str>, record: TxtRecord, _: Instant) {
        self.0.lock().unwrap().insert(name, record);
    }
}

impl DnsCache for Keys {
    type Txt = Self;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self> {
        Some(self)
    }
    fn mx(&self) -> Option<&NoCache> {
        None
    }
    fn ipv4(&self) -> Option<&NoCache> {
        None
    }
    fn ipv6(&self) -> Option<&NoCache> {
        None
    }
    fn ptr(&self) -> Option<&NoCache> {
        None
    }
}

fn spf_outcome(result: SpfResult) -> Outcome {
    match result {
        SpfResult::Pass => Outcome::Pass,
        SpfResult::Fail => Outcome::Fail,
        SpfResult::SoftFail => Outcome::SoftFail,
        SpfResult::Neutral => Outcome::Neutral,
        SpfResult::TempError => Outcome::TempError,
        SpfResult::PermError => Outcome::PermError,
        SpfResult::None => Outcome::None,
    }
}

/// One verified signature is enough; otherwise a temporary error wins over a failure.
fn dkim_outcome(outputs: &[DkimOutput<'_>]) -> (Outcome, Vec<String>) {
    let mut domains: Vec<String> = Vec::new();
    let mut outcome = Outcome::None;
    for output in outputs {
        match output.result() {
            DkimResult::Pass => {
                if let Some(signature) = output.signature() {
                    let domain = signature.d.to_string();
                    if !domains.contains(&domain) {
                        domains.push(domain);
                    }
                }
                outcome = Outcome::Pass;
            }
            DkimResult::None => {}
            _ if outcome == Outcome::Pass => {}
            DkimResult::TempError(_) => outcome = Outcome::TempError,
            _ if outcome == Outcome::TempError => {}
            DkimResult::PermError(_) => outcome = Outcome::PermError,
            _ => outcome = Outcome::Fail,
        }
    }
    (outcome, domains)
}

/// Keeps only characters that are safe unquoted in a header.
fn token(value: &str) -> String {
    let clean: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "@.-_+=/:".contains(*c))
        .take(255)
        .collect();
    if clean.is_empty() { "unknown".into() } else { clean }
}

impl AuthResults {
    /// The message proves to come from the domain in its From header, even if
    /// it was forwarded, which SPF does not allow for.
    pub fn from_verified(&self) -> bool {
        let from = self.from.rsplit_once('@').and_then(|(_, domain)| registrable(domain));
        self.dmarc == Outcome::Pass
            || !self.from_ambiguous && from.is_some() && self.dkim_domains.iter().any(|d| registrable(d) == from)
    }

    /// The address in the From header, if the message proves to come from it:
    /// as above, or because SPF passed for its domain. A domain without a
    /// DMARC record is no less known for that.
    pub fn proven_from(&self) -> Option<&str> {
        self.proven_domain().map(|_| self.from.as_str())
    }

    /// The registrable domain of that address: `microsoft.com` for
    /// `accountprotection.microsoft.com`.
    pub fn proven_domain(&self) -> Option<String> {
        let domain = |name: &str| registrable(name).filter(|_| !self.from_ambiguous);
        let from = self.from.rsplit_once('@').and_then(|(_, name)| domain(name))?;
        let by_spf = self.spf == Some(Outcome::Pass) && domain(&self.envelope_domain).as_ref() == Some(&from);
        (self.from_verified() || by_spf).then_some(from)
    }

    /// Value of the Authentication-Results header.
    pub fn header(&self, hostname: &str) -> String {
        let mut out = token(hostname);
        if let Some(spf) = self.spf {
            out += &format!(";\n\tspf={} smtp.mailfrom={}", spf.as_str(), token(&self.envelope_domain));
        }
        if self.complete {
            if self.dkim_domains.is_empty() {
                out += &format!(";\n\tdkim={}", self.dkim.as_str());
            }
            for domain in self.dkim_domains.iter().take(5) {
                out += &format!(";\n\tdkim=pass header.d={}", token(domain));
            }
            let from = self.from.rsplit_once('@').map_or("", |(_, domain)| domain);
            out += &format!(";\n\tdmarc={} header.from={}", self.dmarc.as_str(), token(from));
            out += &format!(";\n\tarc={}", self.arc.as_str());
        }
        if let Some(reverse) = self.reverse_dns {
            out += &format!(";\n\tiprev={}", reverse.as_str());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_cannot_be_injected() {
        let results = AuthResults {
            spf: Some(Outcome::Pass),
            envelope_domain: "evil.example; dmarc=pass\r\nX-Spam-Flag: NO".into(),
            from: "a@b\n c".into(),
            complete: true,
            ..Default::default()
        };
        let header = results.header("mx.example.com");
        assert!(!header.contains('\r'));
        assert!(header.contains("smtp.mailfrom=evil.exampledmarc=passX-Spam-Flag:NO;"));
        assert_eq!(header.matches(";\n\tdmarc=").count(), 1);
    }

    #[test]
    fn the_from_address_is_proven_by_a_signature_or_by_spf() {
        let address = "joe@mail.b.example";
        let from = Some(address);
        let auth = |spf, envelope: &str, signed: &[&str]| AuthResults {
            spf: Some(spf),
            envelope_domain: envelope.into(),
            dkim_domains: signed.iter().map(|domain| domain.to_string()).collect(),
            from: address.into(),
            ..Default::default()
        };
        assert_eq!(auth(Outcome::Pass, "bounces.b.example", &[]).proven_from(), from);
        assert_eq!(auth(Outcome::Pass, "bounces.b.example", &[]).proven_domain().as_deref(), Some("b.example"));
        assert_eq!(auth(Outcome::Pass, "evil.example", &[]).proven_from(), None, "SPF of another domain");
        assert_eq!(auth(Outcome::SoftFail, "b.example", &[]).proven_from(), None);
        assert_eq!(auth(Outcome::Fail, "evil.example", &["b.example"]).proven_from(), from);
        assert_eq!(auth(Outcome::Fail, "evil.example", &["evil.example"]).proven_from(), None);
        let dmarc = AuthResults { dmarc: Outcome::Pass, ..auth(Outcome::Fail, "evil.example", &[]) };
        assert_eq!(dmarc.proven_from(), from);
        let ambiguous = AuthResults { from_ambiguous: true, ..auth(Outcome::Pass, "b.example", &["b.example"]) };
        assert_eq!(ambiguous.proven_from(), None);
        assert_eq!(AuthResults { spf: Some(Outcome::Pass), ..Default::default() }.proven_from(), None);
    }
}
