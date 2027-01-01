//! Finds web links in a message and the tricks used to disguise them.

use std::net::IpAddr;

use url::{Host, Url};

use crate::html::Page;

/// Links that can be clicked and links that cannot are counted separately, so
/// that the second kind does not use up the room for the first.
const MAX_LINKS: usize = 10_000;
const MAX_HOSTS: usize = 200;
/// Countries and regions where whole names in Cyrillic or Greek are normal.
const LOCAL_SCRIPT: &[&str] = &["bg", "by", "cy", "gr", "kz", "mk", "mn", "rs", "su", "ua"];

#[derive(Debug, Default, PartialEq)]
pub struct Links {
    /// Distinct host names, those of links that can be clicked first.
    pub hosts: Vec<String>,
    /// `https://bank.example@evil.example/`: what comes before "@" is ignored.
    pub deceptive: bool,
    /// Points to a public IP address instead of a name.
    pub ip_address: bool,
    /// Uses foreign letters that look like Latin ones.
    pub lookalike: bool,
    /// There were more links or hosts than are kept, so `hosts` is not all.
    pub left_out: bool,
    /// How many of the hosts belong to links that can be clicked.
    shown: usize,
    /// Links that cannot be clicked, and links that can.
    counts: [usize; 2],
}

impl Links {
    pub fn add_page(&mut self, page: &Page) {
        let base = page.base.as_deref().and_then(|base| web_url(base, None));
        for link in &page.links {
            if let Some(url) = web_url(&link.url, base.as_ref()) {
                self.add_url(&url, link.shown);
            }
        }
    }

    /// Mail programs make links of addresses in plain text.
    pub fn add_text(&mut self, text: &str, shown: bool) {
        for word in text.split(|c: char| c.is_whitespace() || "<>\"()[]".contains(c)) {
            let mut starts = link_starts(word).into_iter().peekable();
            while let Some(start) = starts.next() {
                let link = &word[start..starts.peek().copied().unwrap_or(word.len())];
                if let Some(url) = web_url(&complete(link), None) {
                    self.add_url(&url, shown);
                }
            }
        }
    }

    /// Registrable domains of all hosts, for blocklist queries.
    pub fn domains(&self) -> impl Iterator<Item = String> {
        self.hosts.iter().filter_map(|host| registrable(host))
    }

    /// Whether any link goes to `domain`, a registrable one, and where the
    /// others go: their registrable domains, or the host where there is none,
    /// as for an address.
    pub fn compared_with(&self, domain: &str) -> (bool, Vec<String>) {
        let (mut inside, mut outside) = (false, Vec::new());
        for host in &self.hosts {
            let name = registrable(host).unwrap_or_else(|| host.clone());
            if name == domain {
                inside = true;
            } else if !outside.contains(&name) {
                outside.push(name);
            }
        }
        (inside, outside)
    }

    fn add_url(&mut self, url: &Url, shown: bool) {
        let count = &mut self.counts[usize::from(shown)];
        *count += 1;
        if *count > MAX_LINKS {
            self.left_out = true;
            return;
        }
        self.deceptive |= url.username().contains('.') || url.username().contains("%2E");
        let host = match url.host() {
            Some(Host::Domain(name)) => {
                self.lookalike |= is_lookalike(name);
                name.trim_end_matches('.').to_owned()
            }
            Some(Host::Ipv4(ip)) => {
                self.ip_address |= !(ip.is_private() || ip.is_loopback() || ip.is_link_local());
                ip.to_string()
            }
            Some(Host::Ipv6(ip)) => {
                self.ip_address |= !(ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local());
                ip.to_string()
            }
            None => return,
        };
        self.add_host(host, shown);
    }

    fn add_host(&mut self, host: String, shown: bool) {
        let known = self.hosts.iter().position(|known| *known == host);
        match known {
            Some(at) if !shown || at < self.shown => return,
            Some(at) => _ = self.hosts.remove(at),
            None if self.hosts.len() < MAX_HOSTS => {}
            None if shown && self.shown < MAX_HOSTS => {
                self.left_out = true;
                self.hosts.pop();
            }
            None => {
                self.left_out = true;
                return;
            }
        }
        let at = if shown { self.shown } else { self.hosts.len() };
        self.hosts.insert(at, host);
        self.shown += usize::from(shown);
    }
}

/// Where links start in a word of plain text. A second one only counts after a
/// letter that cannot be part of the first, such as a Chinese one.
fn link_starts(word: &str) -> Vec<usize> {
    let lower = word.to_ascii_lowercase();
    let mut starts = Vec::new();
    for (at, _) in lower.match_indices(['h', 'w']) {
        let before = lower[..at].chars().next_back();
        let free = before.is_none_or(|c| !c.is_ascii());
        let rest = &lower[at..];
        let starts_here = if rest.starts_with("www.") {
            free || !before.is_some_and(|c| c.is_ascii_alphanumeric() || ".-/@_".contains(c))
        } else {
            rest.starts_with("http://") || rest.starts_with("https://")
        };
        if starts_here && (free || starts.is_empty()) {
            starts.push(at);
        }
    }
    starts
}

/// Makes a full address of a link in plain text, without what follows it.
fn complete(link: &str) -> String {
    let link = link.trim_end_matches(['.', ',', ';', ':', '!', '?', '\'']);
    let link = if link.get(..4).is_some_and(|w| w.eq_ignore_ascii_case("www.")) { format!("http://{link}") } else { link.into() };
    // Chinese and Japanese put no space after an address. Names can contain
    // such letters too, so they only end one that is already complete.
    let host = link.find("://").map_or(0, |at| at + 3);
    let end = link[host..].find(['/', '?', '#']).map_or(link.len(), |at| host + at);
    match link[host..end].find(is_ideograph) {
        Some(at) if registrable(link[host..host + at].split(':').next().unwrap_or("")).is_some() => link[..host + at].into(),
        _ => link,
    }
}

/// Letters of Chinese, Japanese and Korean, and their punctuation.
pub fn is_ideograph(c: char) -> bool {
    matches!(c, '\u{1100}'..='\u{11ff}' | '\u{2e80}'..='\u{9fff}' | '\u{ac00}'..='\u{d7ff}' | '\u{f900}'..='\u{faff}'
        | '\u{ff00}'..='\u{ffef}' | '\u{20000}'..='\u{3ffff}')
}

/// Parses like a browser does, which undoes most obfuscation.
pub fn web_url(value: &str, base: Option<&Url>) -> Option<Url> {
    let value = value.trim();
    let url = match base {
        Some(base) => base.join(value),
        None if value.starts_with("//") => Url::parse(&format!("https:{value}")),
        None => Url::parse(value),
    };
    url.ok().filter(|url| matches!(url.scheme(), "http" | "https"))
}

/// Registrable domain (`example.co.uk`) in lower case, or `None` for
/// addresses, public suffixes and names without a dot.
pub fn registrable(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return None;
    }
    let domain = psl::domain_str(&host)?;
    domain.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)).then(|| domain.to_owned())
}

/// Mixes Latin with Cyrillic or Greek letters in one word, or uses only letters
/// that pass for Latin ones where such names are not normal.
pub fn is_lookalike(host: &str) -> bool {
    const TWINS: &str = "асеорхуіјѕԁһӏԛԝοανικρτυχ";
    if !host.contains("xn--") {
        return false;
    }
    let (host, _) = idna::domain_to_unicode(host);
    let host = host.trim_end_matches('.');
    let country = host.rsplit('.').next().unwrap_or("");
    let local = !country.is_ascii() || LOCAL_SCRIPT.contains(&country);
    host.split(['.', '-']).any(|word| {
        let foreign: Vec<char> = word.chars().filter(|c| matches!(c, '\u{370}'..='\u{52f}')).collect();
        let latin = word.chars().any(|c| c.is_ascii_alphabetic());
        !foreign.is_empty() && (latin || (!local && foreign.iter().all(|c| TWINS.contains(*c))))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html(html: &str) -> Links {
        let mut links = Links::default();
        links.add_page(&Page::read(html));
        links
    }

    #[test]
    fn obfuscated_targets_are_decoded() {
        let links = html("<A HREF=\"&#104;ttps:/\\mybank.com%40x@EVIL.net\\a\">x</A>");
        assert_eq!(links.hosts, ["evil.net"]);
        assert!(links.deceptive);
        let links = html("<a href='http://0x5db8d70e/'>x</a><form action='//evil.net/post'>");
        assert_eq!(links.hosts, ["93.184.215.14", "evil.net"]);
        assert!(links.ip_address);
        assert!(!html("<a href='http://192.168.1.1/'>printer</a>").ip_address);
        assert!(html("<img src='https://pictures.net/1.png'>").hosts.is_empty());
        let links = html("<base href='https://evil.net/x/'><a href='login'>x</a><a href='mailto:a@b.org'>x</a>");
        assert_eq!(links.hosts, ["evil.net"]);
    }

    #[test]
    fn lookalike_names_are_found() {
        assert!(html("<a href='https://p\u{430}ypal.com'>x</a>").lookalike);
        assert!(html("<a href='https://\u{441}\u{43e}\u{440}\u{435}.com'>x</a>").lookalike);
        assert!(!html("<a href='https://m\u{fc}ller.de'>x</a>").lookalike);
        assert!(!html("<a href='https://\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.\u{440}\u{444}'>x</a>").lookalike);
    }

    #[test]
    fn local_names_are_not_lookalikes() {
        for good in ["сахар.рф", "it-компания.рф", "τουρκια.gr", "море.com.ua"] {
            assert!(!html(&format!("<a href='https://{good}/'>x</a>")).lookalike, "{good}");
        }
        for bad in ["сахар.com", "pаypal.рф", "my-pаypal.gr"] {
            assert!(html(&format!("<a href='https://{bad}/'>x</a>")).lookalike, "{bad}");
        }
    }

    #[test]
    fn links_in_plain_text() {
        let mut links = Links::default();
        links.add_text("See HTTPS://Shop.Example.co.uk/a?b=1, or (http://evil.net). ftp://x.org http://", true);
        assert_eq!(links.hosts, ["shop.example.co.uk", "evil.net"]);
        assert_eq!(links.domains().collect::<Vec<_>>(), ["example.co.uk", "evil.net"]);

        let hosts = |text: &str| {
            let mut links = Links::default();
            links.add_text(text, true);
            links.hosts
        };
        assert_eq!(hosts("www.evil.net/login, Link:https://b.net and WWW.c.net."), ["www.evil.net", "b.net", "www.c.net"]);
        assert_eq!(hosts("请点击https://evil.net查看或www.b.net。谢谢"), ["evil.net", "www.b.net"]);
        assert_eq!(hosts("https://例え.jp/ https://a.net/?to=https://b.net"), ["xn--r8jz45g.jp", "a.net"]);
        assert!(hosts("joe@www.example awww.no www. hello http").is_empty());
    }

    #[test]
    fn links_to_click_on_come_first() {
        let empty: String = (0..300).map(|n| format!("<a href='https://good{n}.com'></a>")).collect();
        let links = html(&format!("{empty}<a href='https://evil.net'>here</a><a href='https://good7.com'>there</a>"));
        assert_eq!(links.hosts.len(), MAX_HOSTS);
        assert_eq!(links.hosts[..3], ["evil.net", "good7.com", "good0.com"]);
        assert!(links.left_out);
    }

    #[test]
    fn links_are_compared_with_the_domain_of_the_sender() {
        let links = html("<a href='https://docs.github.com/a'>x</a><a href='https://GitHub.com./b'>y</a>");
        assert_eq!(links.compared_with("github.com"), (true, vec![]));
        assert!(!links.left_out);
        let links = html(
            "<a href='https://github.com.evil.net/'>x</a><a href='https://evil.github.io/'>x</a>\
             <a href='http://93.184.215.14/'>x</a><a href='https://www.evil.net/'>x</a>",
        );
        assert_eq!(links.compared_with("github.com"), (false, vec!["evil.net".into(), "evil.github.io".into(), "93.184.215.14".into()]));
        assert_eq!(Links::default().compared_with("github.com"), (false, vec![]));
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable("A.B.example.com.").unwrap(), "example.com");
        assert_eq!(registrable("com"), None);
        assert_eq!(registrable("192.0.2.1"), None);
    }
}
