//! DNS blocklists for client addresses and for domains found in messages.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mail_auth::hickory_resolver::TokioResolver;
use mail_auth::hickory_resolver::proto::rr::{Name, RData, RecordType};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::config::{Blocklist, BlocklistKind};

const TIMEOUT: Duration = Duration::from_secs(8);
const MAX_DOMAINS: usize = 50;
const WARN_EVERY: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Listed,
    NotListed,
    /// The list does not serve this resolver. Must never count as a listing.
    Refused(Ipv4Addr),
    /// The list contains an entry it must not contain, as abandoned lists do.
    ListsEverything,
    /// DNS failure.
    Failed,
}

pub struct Blocklists {
    lists: Vec<Blocklist>,
    resolver: TokioResolver,
    warned: Mutex<HashMap<String, Instant>>,
}

impl Blocklists {
    /// Uses the enabled lists only.
    pub fn new(mut lists: Vec<Blocklist>, resolver: TokioResolver) -> Self {
        lists.retain(|list| list.enabled);
        Self { lists, resolver, warned: Mutex::default() }
    }

    /// Lists containing the client or any of the domains, with their points.
    /// A list counts once however many domains it contains.
    pub async fn check(&self, ip: Option<IpAddr>, domains: &[String]) -> Vec<(String, f64)> {
        let mut lookups = JoinSet::new();
        for (index, list) in self.lists.iter().enumerate() {
            let names: Vec<String> = match list.kind {
                BlocklistKind::Ip => ip.filter(is_public).map(reversed).into_iter().collect(),
                BlocklistKind::Domain => domains.iter().take(MAX_DOMAINS).cloned().collect(),
            };
            for name in names {
                let (resolver, list) = (self.resolver.clone(), list.clone());
                lookups.spawn(async move { (index, query(&resolver, &name, &list).await) });
            }
        }
        let mut listed = vec![false; self.lists.len()];
        // Lookups still running at the deadline are dropped with the set.
        let _ = tokio::time::timeout(TIMEOUT, async {
            while let Some(result) = lookups.join_next().await {
                match result {
                    Ok((index, Answer::Listed)) => listed[index] = true,
                    Ok((index, Answer::Refused(code))) => {
                        self.warn(index, &format!("refuses queries from this DNS server ({code})"))
                    }
                    Ok((index, Answer::ListsEverything)) => self.warn(index, "lists everything"),
                    Ok((index, Answer::Failed)) => debug!("blocklist {} did not answer", self.lists[index].name),
                    _ => {}
                }
            }
        })
        .await;
        self.lists
            .iter()
            .zip(listed)
            .filter(|(_, listed)| *listed)
            .map(|(list, _)| (list.name.clone(), list.points))
            .collect()
    }

    fn warn(&self, index: usize, problem: &str) {
        let name = &self.lists[index].name;
        let mut warned = self.warned.lock().unwrap();
        if warned.get(name).is_none_or(|at| at.elapsed() > WARN_EVERY) {
            warned.insert(name.clone(), Instant::now());
            warn!("blocklist {name} {problem}; it is not being used");
        }
    }

    /// Queries the entry every list must contain (RFC 5782, section 5).
    pub async fn self_test(&self) -> Vec<(String, Answer)> {
        let mut results = Vec::new();
        for list in &self.lists {
            let usual = match list.kind {
                BlocklistKind::Ip => "2.0.0.127",
                BlocklistKind::Domain => "test",
            };
            let entry = list.test.as_deref().unwrap_or(usual);
            let mut answer = query(&self.resolver, entry, list).await;
            // Public DNS servers may hide a refusal behind "does not exist".
            if answer == Answer::NotListed
                && let refused @ Answer::Refused(_) = lookup(&self.resolver, absent(list.kind), &list.zone).await
            {
                answer = refused;
            }
            results.push((list.name.clone(), answer));
        }
        results
    }
}

fn absent(kind: BlocklistKind) -> &'static str {
    match kind {
        BlocklistKind::Ip => "1.0.0.127",
        BlocklistKind::Domain => "invalid",
    }
}

/// Confirms a listing by asking for an entry that must not exist (RFC 5782).
async fn query(resolver: &TokioResolver, entry: &str, list: &Blocklist) -> Answer {
    match lookup(resolver, entry, &list.zone).await {
        Answer::Listed if lookup(resolver, absent(list.kind), &list.zone).await == Answer::Listed => Answer::ListsEverything,
        answer => answer,
    }
}

async fn lookup(resolver: &TokioResolver, entry: &str, zone: &str) -> Answer {
    // The final dot keeps search domains from being tried.
    let Ok(name) = Name::from_ascii(format!("{entry}.{}.", zone.trim_matches('.'))) else {
        return Answer::NotListed;
    };
    match resolver.lookup(name, RecordType::A).await {
        Ok(found) => {
            let codes = found.answers().iter().filter_map(|record| match &record.data {
                RData::A(address) => Some(address.0),
                _ => None,
            });
            interpret(codes)
        }
        Err(error) if error.is_no_records_found() => Answer::NotListed,
        Err(_) => Answer::Failed,
    }
}

/// Only 127.0.0.0/8 is a listing, and some of its values report errors:
/// 127.255.255.x (Spamhaus), 127.0.0.1 (URIBL) and 127.0.1.255 (Spamhaus DBL).
/// Other addresses come from resolvers that redirect unknown names.
fn interpret(codes: impl Iterator<Item = Ipv4Addr>) -> Answer {
    let mut answer = Answer::NotListed;
    for code in codes {
        match code.octets() {
            [127, 255, 255, _] | [127, 0, 0, 1] | [127, 0, 1, 255] => return Answer::Refused(code),
            [127, ..] => answer = Answer::Listed,
            _ => return Answer::Refused(code),
        }
    }
    answer
}

pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()),
        IpAddr::V6(v6) => {
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local() || v6.is_unicast_link_local())
        }
    }
}

fn reversed(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}")
        }
        IpAddr::V6(v6) => {
            let nibbles: Vec<String> =
                v6.octets().iter().rev().flat_map(|b| [b & 15, b >> 4]).map(|n| format!("{n:x}")).collect();
            nibbles.join(".")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(list: &[&str]) -> Answer {
        interpret(list.iter().map(|c| c.parse().unwrap()))
    }

    #[test]
    fn error_codes_are_not_listings() {
        assert_eq!(codes(&["127.0.0.2"]), Answer::Listed);
        assert_eq!(codes(&["127.0.1.2"]), Answer::Listed);
        assert_eq!(codes(&[]), Answer::NotListed);
        for refused in ["127.255.255.254", "127.255.255.252", "127.0.0.1", "127.0.1.255", "93.184.215.14"] {
            assert!(matches!(codes(&[refused]), Answer::Refused(_)), "{refused}");
        }
    }

    #[test]
    fn addresses_are_reversed() {
        assert_eq!(reversed("192.0.2.66".parse().unwrap()), "66.2.0.192");
        assert_eq!(
            reversed("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"
        );
    }
}
