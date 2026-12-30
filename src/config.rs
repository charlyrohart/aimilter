//! Configuration file. Unknown keys are errors so that typos do not go unnoticed.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de::Error as _};
use tracing::level_filters::LevelFilter;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Add an informational header and log, but never act on mail.
    #[serde(default)]
    pub dry_run: bool,
    /// Clients whose mail is not checked. Authenticated users never are.
    #[serde(default = "loopback")]
    pub trusted_networks: Vec<IpNet>,
    /// DNS server to use instead of the ones in /etc/resolv.conf.
    pub dns_server: Option<SocketAddr>,
    /// Without it, the log goes to standard error.
    pub log_file: Option<PathBuf>,
    /// Without it, what aimilter remembers is lost when the service stops.
    pub db_file: Option<PathBuf>,
    #[serde(default)]
    pub log_level: LogLevel,
    pub milter: Milter,
    pub model: Model,
    /// Read from the `blocklists` directory next to the configuration file.
    #[serde(skip)]
    pub blocklists: Vec<Blocklist>,
    /// Not a setting; tests use a shorter one.
    #[serde(skip, default = "greylist_delay")]
    pub greylist_delay: Duration,
    #[serde(default)]
    pub actions: Actions,
    /// Read from the `categories` directory next to the configuration file.
    #[serde(skip)]
    pub categories: Vec<Category>,
    /// Read from the `scores` directory next to the configuration file.
    #[serde(skip)]
    pub scores: Scores,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    /// One line per message.
    #[default]
    Info,
    Debug,
}

impl From<LogLevel> for LevelFilter {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::ERROR,
            LogLevel::Warn => Self::WARN,
            LogLevel::Info => Self::INFO,
            LogLevel::Debug => Self::DEBUG,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Milter {
    pub listen: Vec<Listen>,
    /// Permissions of Unix sockets.
    #[serde(default = "socket_mode", deserialize_with = "octal")]
    pub socket_mode: u32,
    /// Bytes of a message kept in memory; the rest is not analysed.
    #[serde(default = "max_message_size")]
    pub max_message_size: usize,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(try_from = "String")]
pub enum Listen {
    Unix(PathBuf),
    /// Host and port.
    Inet(String, u16),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    /// Base URL of a server offering `/v1/systemone`.
    pub url: String,
    pub name: String,
    /// Sent as a bearer token, for servers behind an authenticating proxy.
    pub api_key: Option<String>,
    #[serde(default = "model_timeout", deserialize_with = "duration")]
    pub timeout: Duration,
    #[serde(default = "max_concurrent")]
    pub max_concurrent: usize,
    #[serde(default)]
    pub on_failure: OnFailure,
    /// Bytes of message text given to the model.
    #[serde(default = "max_text")]
    pub max_text: usize,
    /// How long Ollama keeps the model loaded, for example "24h" or "-1m".
    /// Leave unset for other servers.
    pub keep_alive: Option<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnFailure {
    /// Decide with the other checks only.
    #[default]
    Continue,
    /// Ask the sending server to retry later.
    Tempfail,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blocklist {
    /// The file name without its ending. Shown in logs and headers instead of
    /// the zone, which may hold a key.
    #[serde(skip)]
    pub name: String,
    pub enabled: bool,
    #[serde(rename = "type")]
    pub kind: BlocklistKind,
    pub zone: String,
    pub points: f64,
    /// Entry the list always contains, if not the usual one.
    pub test: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlocklistKind {
    /// Lists client addresses.
    Ip,
    /// Lists domains, looked up for the sender and all links.
    Domain,
}

/// Score from which each action applies. An action left out is never taken.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actions {
    pub mark_as_spam: Option<f64>,
    /// Delays the first message of unknown senders; other actions still apply
    /// to the retry.
    pub greylist: Option<f64>,
    pub tempfail: Option<f64>,
    pub reject: Option<f64>,
    pub discard: Option<f64>,
}

impl Actions {
    fn all(&self) -> [(&'static str, Option<f64>); 5] {
        [
            ("mark_as_spam", self.mark_as_spam),
            ("greylist", self.greylist),
            ("tempfail", self.tempfail),
            ("reject", self.reject),
            ("discard", self.discard),
        ]
    }
}

impl Default for Actions {
    fn default() -> Self {
        Self { mark_as_spam: Some(8.0), greylist: Some(10.0), tempfail: None, reject: Some(12.0), discard: None }
    }
}

/// A kind of mail that a header names, so that mail programs can sort it into a
/// folder.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Category {
    /// The file name without its ending, and the value of the header.
    #[serde(skip)]
    pub name: String,
    pub enabled: bool,
    /// What the model is told about this kind of mail.
    pub description: String,
    /// How sure the model must be.
    pub probability: f64,
}

/// The model is asked about all of them with every message, and what it is
/// told takes room from the text of the message.
pub const MAX_CATEGORIES: usize = 10;
const MAX_DESCRIPTION: usize = 300;
/// What the model answers for mail of no listed kind.
pub const NO_CATEGORY: &str = "other";

/// Every group is a file in the `scores` directory. Findings are named after
/// their setting, such as `links.lookalike_letters`.
macro_rules! scores {
    ($($file:ident: $group:ident { $($name:ident = $value:expr,)* })*) => {
        /// Points per finding. Model points are multiplied by the probability.
        #[derive(Debug, Default)]
        pub struct Scores { $(pub $file: $group),* }

        $(
            #[derive(Debug, Deserialize)]
            #[serde(default, deny_unknown_fields)]
            pub struct $group { $(pub $name: f64),* }

            impl Default for $group {
                fn default() -> Self { Self { $($name: $value),* } }
            }
        )*

        impl Scores {
            fn read(&mut self, file: &str, text: &str) -> Result<()> {
                match file {
                    $(stringify!($file) => self.$file = toml::from_str(text)?,)*
                    _ => bail!("no such file is known, only {}", [$(concat!(stringify!($file), ".conf")),*].join(", ")),
                }
                Ok(())
            }

            pub fn all(&self) -> Vec<(&'static str, f64)> {
                vec![$($((concat!(stringify!($file), ".", stringify!($name)), self.$file.$name),)*)*]
            }
        }
    };
}
scores! {
    sender: SenderScores {
        spf_fail = 2.0,
        spf_softfail = 1.0,
        spf_missing = 0.5,
        // By the policy the sender's domain publishes.
        dmarc_fail_policy_none = 1.0,
        dmarc_fail_policy_quarantine = 4.0,
        dmarc_fail_policy_reject = 8.0,
        // DMARC cannot check such mail, so it counts like a failure.
        from_invalid = 8.0,
        other_address_in_name = 2.0,
        reverse_dns_missing = 1.5,
        helo_invalid = 1.5,
    }
    message: MessageScores {
        date_invalid = 1.0,
        id_invalid = 1.0,
        image_without_text = 2.0,
    }
    links: LinkScores {
        disguised_by_at_sign = 4.0,
        lookalike_letters = 4.0,
        ip_address = 2.5,
    }
    files: FileScores {
        // Enough to reject by default.
        executable = 12.0,
        office_macros = 3.0,
        encrypted_zip = 2.5,
        unreadable_archive = 2.0,
        web_page = 2.0,
    }
    model: ModelScores {
        // No single model answer reaches the default reject threshold.
        spam = 10.0,
        phishing = 10.0,
        scam = 10.0,
        filter_manipulation = 2.0,
        // Taken off for legitimate mail, unless there is strong evidence against it.
        legitimate_credit = 1.5,
    }
    // All of these are taken off, unless there is strong evidence against the
    // message or the model takes it for fraud.
    history: HistoryScores {
        reply = 2.0,
        correspondent = 2.0,
        known_sender = 1.0,
    }
}

impl Scores {
    fn load(directory: &Path) -> Result<Self> {
        let mut scores = Self::default();
        for (path, text) in config_files(directory)? {
            let file = path.file_stem().unwrap_or_default().to_string_lossy();
            scores.read(&file, &text).with_context(|| format!("invalid scores in {}", path.display()))?;
        }
        for (name, points) in scores.all() {
            ensure!(points.is_finite() && points >= 0.0, "{name} in {} must be zero or more", directory.display());
        }
        Ok(scores)
    }
}

fn loopback() -> Vec<IpNet> {
    vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()]
}
fn socket_mode() -> u32 {
    0o660
}
fn max_message_size() -> usize {
    50 * 1024 * 1024
}
fn model_timeout() -> Duration {
    Duration::from_secs(15)
}
fn max_concurrent() -> usize {
    4
}
fn greylist_delay() -> Duration {
    crate::greylist::DELAY
}
fn max_text() -> usize {
    12_000
}

fn octal<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let value = String::deserialize(deserializer)?;
    u32::from_str_radix(&value, 8)
        .ok()
        .filter(|mode| *mode <= 0o777)
        .ok_or_else(|| D::Error::custom("expected an octal mode such as \"0660\""))
}

fn duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let value = String::deserialize(deserializer)?;
    let digits = value.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let number: Option<u64> = digits.parse().ok();
    match (number, &value[digits.len()..]) {
        (Some(n), "ms") => Ok(Duration::from_millis(n)),
        (Some(n), "s") => Ok(Duration::from_secs(n)),
        (Some(n), "m") => Ok(Duration::from_secs(n.saturating_mul(60))),
        _ => Err(D::Error::custom("expected a duration such as \"500ms\", \"10s\" or \"1m\"")),
    }
}

impl TryFrom<String> for Listen {
    type Error = String;

    /// Accepts Postfix (`inet:host:port`) and Sendmail (`inet:port@host`) spellings.
    fn try_from(value: String) -> Result<Self, String> {
        let error = || format!("\"{value}\": expected unix:/path or inet:host:port");
        match value.split_once(':') {
            Some(("unix" | "local", path)) if path.starts_with('/') => Ok(Listen::Unix(path.into())),
            Some(("inet" | "inet6", rest)) => {
                let (host, port) = match rest.split_once('@') {
                    Some((port, host)) => (host, port),
                    None => rest.rsplit_once(':').ok_or_else(error)?,
                };
                let host = host.trim_matches(['[', ']']);
                if host.is_empty() {
                    return Err(error());
                }
                Ok(Listen::Inet(host.to_owned(), port.parse().map_err(|_| error())?))
            }
            _ => Err(error()),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let mut config = Self::parse(&text).with_context(|| format!("invalid configuration in {}", path.display()))?;
        config.blocklists = Blocklist::load_all(&Self::blocklist_directory(path))?;
        config.scores = Scores::load(&path.with_file_name("scores"))?;
        config.categories = Category::load_all(&Self::category_directory(path))?;
        Ok(config)
    }

    pub fn category_directory(path: &Path) -> PathBuf {
        path.with_file_name("categories")
    }

    pub fn blocklist_directory(path: &Path) -> PathBuf {
        path.with_file_name("blocklists")
    }

    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        // The service does not run in the directory of the configuration.
        ensure!(self.log_file.as_ref().is_none_or(|file| file.is_absolute()), "log_file must start with /");
        ensure!(self.db_file.as_ref().is_none_or(|file| file.is_absolute()), "db_file must start with /");
        ensure!(!self.milter.listen.is_empty(), "milter.listen is empty");
        ensure!(self.milter.max_message_size >= 65_536, "milter.max_message_size must be at least 65536");
        if !(self.model.url.starts_with("http://") || self.model.url.starts_with("https://")) {
            bail!("model.url must start with http:// or https://");
        }
        ensure!(!self.model.name.is_empty(), "model.name is empty");
        ensure!(self.model.max_concurrent > 0, "model.max_concurrent must be at least 1");
        ensure!(!self.model.timeout.is_zero(), "model.timeout must be greater than zero");
        // Ollama refuses request bodies over 64 KiB and JSON escaping can double the text.
        ensure!((500..=28_000).contains(&self.model.max_text), "model.max_text must be between 500 and 28000");
        for (name, value) in self.actions.all() {
            if let Some(value) = value {
                ensure!(value.is_finite() && value > 0.0, "actions.{name} must be greater than zero");
            }
        }
        Ok(())
    }
}

/// Reads all `*.conf` files in a directory, sorted by name. Copies left by
/// package managers and editors are ignored.
fn config_files(directory: &Path) -> Result<Vec<(PathBuf, String)>> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("cannot read {}", directory.display())),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.with_context(|| format!("cannot read {}", directory.display()))?.path();
        let hidden = path.file_name().is_some_and(|name| name.to_string_lossy().starts_with('.'));
        if hidden || path.extension().is_none_or(|extension| extension != "conf") {
            continue;
        }
        let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
        files.push((path, text));
    }
    files.sort();
    Ok(files)
}

impl Blocklist {
    /// Disabled lists are read too, to report mistakes.
    fn load_all(directory: &Path) -> Result<Vec<Self>> {
        let mut lists = Vec::new();
        for (path, text) in config_files(directory)? {
            let name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
            let list = Self::parse(name, &text).with_context(|| format!("invalid blocklist in {}", path.display()))?;
            lists.push(list);
        }
        Ok(lists)
    }

    fn parse(name: String, text: &str) -> Result<Self> {
        let list = Self { name, ..toml::from_str(text)? };
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
        ensure!(list.name.chars().all(plain), "the file name may contain only letters, digits, \"-\", \"_\" and \".\"");
        ensure!(list.zone.contains('.') && list.zone.chars().all(plain), "zone is not a domain name");
        ensure!(list.points.is_finite() && list.points >= 0.0, "points must be zero or more");
        Ok(list)
    }
}

impl Category {
    /// Disabled ones are read too, to report mistakes.
    fn load_all(directory: &Path) -> Result<Vec<Self>> {
        let mut categories = Vec::new();
        for (path, text) in config_files(directory)? {
            let name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
            let category = Self::parse(name, &text).with_context(|| format!("invalid category in {}", path.display()))?;
            categories.push(category);
        }
        let enabled = categories.iter().filter(|category| category.enabled).count();
        ensure!(enabled <= MAX_CATEGORIES, "{enabled} categories are enabled in {}, at most {MAX_CATEGORIES} can be", directory.display());
        Ok(categories)
    }

    fn parse(name: String, text: &str) -> Result<Self> {
        let category = Self { name, ..toml::from_str(text)? };
        // The name goes into a header as it is.
        let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_".contains(c);
        ensure!(
            !category.name.is_empty() && category.name.len() <= 32 && category.name.chars().all(plain),
            "the file name may contain only small letters, digits, \"-\" and \"_\", 32 at most"
        );
        ensure!(category.name != NO_CATEGORY, "\"{NO_CATEGORY}\" stands for mail of no category");
        let description = &category.description;
        ensure!(!description.trim().is_empty(), "description is empty");
        ensure!(
            description.chars().count() <= MAX_DESCRIPTION && !description.contains(char::is_control),
            "description must be one line of at most {MAX_DESCRIPTION} characters"
        );
        // Below one half, the model may take the message for something else.
        ensure!((0.5..=1.0).contains(&category.probability), "probability must be between 0.5 and 1.0");
        Ok(category)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "[milter]\nlisten = [\"inet:127.0.0.1:8896\"]\n[model]\nurl = \"http://m:11434\"\nname = \"x\"\n";

    #[test]
    fn shipped_example_is_valid() {
        let config = Config::parse(include_str!("../etc/aimilter.conf")).unwrap();
        assert!(!config.dry_run);
        assert_eq!(config.actions.reject, Some(12.0));
        assert_eq!(config.milter.listen.len(), 2);
        assert_eq!(config.actions.greylist, Some(10.0));
    }

    /// Removing the "#" from every setting must give a valid file that
    /// documents the real defaults.
    #[test]
    fn commented_settings_match_the_defaults() {
        let sample = include_str!("../etc/aimilter.conf");
        let all: String = sample
            .lines()
            .map(|line| line.strip_prefix('#').filter(|rest| !rest.starts_with(' ')).unwrap_or(line))
            .flat_map(|line| [line, "\n"])
            .collect();
        let config = Config::parse(&all).unwrap();
        assert_eq!(config.greylist_delay, crate::greylist::DELAY);
        assert_eq!(config.actions.all(), Actions::default().all());
        assert_eq!(config.milter.socket_mode, socket_mode());
        assert_eq!(config.log_level, LogLevel::default());
        assert_eq!(config.model.timeout, model_timeout());
        assert!(include_str!("../man/aimilter.conf.5").contains(&format!("\n.BR timeout \" (\\(dq{:?}\\(dq)\"\n", model_timeout())));
        let Listen::Unix(socket) = &config.milter.listen[0] else { panic!("no Unix socket") };
        let socket = socket.display().to_string();
        for text in [include_str!("../man/aimilter.8"), include_str!("../docs/installation.md")] {
            assert!(text.contains(&socket));
        }
        let Listen::Inet(host, port) = &config.milter.listen[1] else { panic!("no port") };
        for text in [
            include_str!("../README.md"),
            include_str!("../docs/installation.md"),
            include_str!("../docs/index.html"),
            include_str!("../man/aimilter.8"),
        ] {
            assert!(text.contains(&format!("inet:{host}:{port}")), "Postfix");
            assert!(text.contains(&format!("inet:{port}@{host}")), "Sendmail");
        }
    }

    #[test]
    fn documentation_matches_the_defaults() {
        let manual = include_str!("../man/aimilter.conf.5");
        let guide = include_str!("../docs/how-it-works.md");
        for (name, points) in Scores::default().all() {
            // Every file has its own section.
            let (file, setting) = name.split_once('.').unwrap();
            let section = |page: &'static str, heading: &str, next: &str| {
                let start = page.find(&format!("\n{heading} {file}.conf\n")).unwrap();
                let rest = &page[start + 1..];
                &rest[..rest.find(next).unwrap()]
            };
            let manual = section(manual, ".SS", "\n.S");
            assert!(manual.contains(&format!("\n.BR {setting} \" ({points:.1})\"\n")), "{name} in the man page");
            let guide = section(guide, "###", "\n#");
            assert!(guide.contains(&format!("\n| `{setting}` | {points:.1} | ")), "{name} in the guide");
        }
        for (name, threshold) in Actions::default().all() {
            let entry = threshold.map_or(format!("\n.B {name}\n"), |points| format!("\n.BR {name} \" ({points:.1})\"\n"));
            assert!(manual.contains(&entry), "{name} in the man page");
            if let Some(points) = threshold {
                assert!(include_str!("../docs/index.html").contains(&format!("\n{name} = {points:.1}")), "{name} on the web page");
            }
        }
        let Actions { mark_as_spam: Some(mark), greylist: Some(greylist), reject: Some(reject), .. } = Actions::default() else {
            panic!("an action is off")
        };
        for page in [include_str!("../README.md"), include_str!("../docs/installation.md"), include_str!("../etc/scores/README.md")] {
            for range in [format!("below {mark}"), format!("{mark} to {greylist}"), format!("{greylist} to {reject}"), format!("from {reject}")] {
                assert!(page.contains(&format!("\n| {range} | ")), "{range} in the table of actions");
            }
        }
        for page in [manual, include_str!("../man/aimilter.8")] {
            assert!(page.contains(concat!("\"aimilter ", env!("CARGO_PKG_VERSION"), "\"")), "version in the man page");
        }
    }

    #[test]
    fn shipped_blocklists_are_valid_and_off() {
        let config = Config::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("etc/aimilter.conf")).unwrap();
        let names: Vec<&str> = config.blocklists.iter().map(|list| list.name.as_str()).collect();
        assert!(names.contains(&"spamhaus") && names.len() > 5, "{names:?}");
        // The DEB package must know every configuration file.
        let manifest = include_str!("../Cargo.toml");
        for name in names {
            assert!(manifest.contains(&format!("\"/etc/aimilter/blocklists/{name}.conf\"")), "{name}");
        }
        for Blocklist { name, kind, points, .. } in &config.blocklists {
            let kind = if *kind == BlocklistKind::Ip { "ip" } else { "domain" };
            let row = format!("\n| `{name}.conf` | {kind} | {points:.1} | ");
            assert!(include_str!("../etc/blocklists/README.md").contains(&row), "{name} in the README");
        }
        assert!(config.blocklists.iter().all(|list| !list.enabled));
    }

    #[test]
    fn shipped_categories_are_valid_and_off() {
        let config = Config::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("etc/aimilter.conf")).unwrap();
        let names: Vec<&str> = config.categories.iter().map(|category| category.name.as_str()).collect();
        assert!(names.contains(&"newsletter") && names.len() <= MAX_CATEGORIES, "{names:?}");
        for name in names {
            // The DEB package must know every configuration file.
            assert!(include_str!("../Cargo.toml").contains(&format!("\"/etc/aimilter/categories/{name}.conf\"")), "{name}");
            // And people must find out what each one is for.
            for page in [include_str!("../docs/tuning.md"), include_str!("../man/aimilter.conf.5")] {
                assert!(page.contains(name), "{name} in the documentation");
            }
            let row = format!("\n| `{name}.conf` | ");
            assert!(include_str!("../etc/categories/README.md").contains(&row), "{name} in the README");
        }
        assert!(config.categories.iter().all(|category| !category.enabled));
    }

    /// What people copy from the READMEs must work.
    #[test]
    fn examples_in_the_readmes_are_valid() {
        let example = |page: &str| -> String {
            let start = page.find("    enabled = true\n").unwrap();
            let lines = page[start..].lines().take_while(|line| line.starts_with("    "));
            lines.flat_map(|line| [line.trim_start(), "\n"]).collect()
        };
        Category::parse("ticket".into(), &example(include_str!("../etc/categories/README.md"))).unwrap();
        Blocklist::parse("example".into(), &example(include_str!("../etc/blocklists/README.md"))).unwrap();
    }

    #[test]
    fn category_directory_is_read() {
        let root = std::env::temp_dir().join(format!("aimilter-unit-{}-categories", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let main = root.join("aimilter.conf");
        std::fs::write(&main, MINIMAL).unwrap();
        assert!(Config::load(&main).unwrap().categories.is_empty(), "the directory is optional");

        let directory = root.join("categories");
        std::fs::create_dir(&directory).unwrap();
        let good = "enabled = true\ndescription = \"Invoices and receipts\"\nprobability = 0.7\n";
        std::fs::write(directory.join("my-receipts_2.conf"), good).unwrap();
        std::fs::write(directory.join("mine.conf.rpmnew"), "not toml").unwrap();
        let categories = Config::load(&main).unwrap().categories;
        assert!(categories.len() == 1 && categories[0].name == "my-receipts_2" && categories[0].probability == 0.7);

        for (file, text) in [
            ("bad.conf", good.replace("enabled = true\n", "")),
            ("bad.conf", good.replace("0.7", "0.4")),
            ("bad.conf", good.replace("0.7", "1.5")),
            ("bad.conf", good.replace("Invoices and receipts", " ")),
            ("bad.conf", good.replace("Invoices and receipts", &"long ".repeat(61))),
            ("bad.conf", good.replace("Invoices and", "Invoices\\nand")),
            ("bad.conf", format!("points = 1.0\n{good}")),
            // Would be taken for a header of its own, or for no category.
            ("Bad.conf", good.to_owned()),
            ("a b.conf", good.to_owned()),
            ("other.conf", good.to_owned()),
        ] {
            std::fs::write(directory.join(file), &text).unwrap();
            let error = format!("{:#}", Config::load(&main).unwrap_err());
            assert!(error.contains(file), "{text}: {error}");
            std::fs::remove_file(directory.join(file)).unwrap();
        }
        for number in 0..MAX_CATEGORIES {
            std::fs::write(directory.join(format!("more{number}.conf")), good).unwrap();
        }
        let error = format!("{:#}", Config::load(&main).unwrap_err());
        assert!(error.contains("11 categories are enabled"), "{error}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn shipped_scores_show_all_defaults() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("etc/scores");
        Scores::load(&directory).unwrap();
        for (name, points) in Scores::default().all() {
            let (file, setting) = name.split_once('.').unwrap();
            let text = std::fs::read_to_string(directory.join(format!("{file}.conf"))).unwrap();
            assert!(text.contains(&format!("\n{setting} = {points:.1}\n")), "{name}");
            // The DEB package must know every configuration file.
            assert!(include_str!("../Cargo.toml").contains(&format!("\"/etc/aimilter/scores/{file}.conf\"")), "{file}");
            assert!(include_str!("../etc/scores/README.md").contains(&format!("\n| `{file}.conf` | ")), "{file} in the README");
        }
    }

    #[test]
    fn score_directory_is_read() {
        let root = std::env::temp_dir().join(format!("aimilter-unit-{}-scores", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (main, directory) = (root.join("aimilter.conf"), root.join("scores"));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(&main, MINIMAL).unwrap();
        std::fs::write(directory.join("sender.conf"), "spf_fail = 3.0\n").unwrap();
        std::fs::write(directory.join("links.conf"), "lookalike_letters = 0.0\n").unwrap();
        std::fs::write(directory.join("sender.conf.rpmnew"), "spf_fail = 9.0\n").unwrap();
        let scores = Config::load(&main).unwrap().scores;
        assert_eq!((scores.sender.spf_fail, scores.links.lookalike_letters), (3.0, 0.0));
        assert_eq!(scores.sender.spf_missing, Scores::default().sender.spf_missing, "a missing line means the default");

        for (file, text, expected) in [
            ("model.conf", "spma = 1.0\n", "model.conf"),
            ("model.conf", "spam = -1.0\n", "model.spam"),
            ("model.conf", "spam = nan\n", "model.spam"),
            ("sendr.conf", "spf_fail = 1.0\n", "sendr.conf"),
        ] {
            std::fs::write(directory.join(file), text).unwrap();
            let error = format!("{:#}", Config::load(&main).unwrap_err());
            assert!(error.contains(expected), "{text}: {error}");
            std::fs::remove_file(directory.join(file)).unwrap();
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn blocklist_directory_is_read() {
        let root = std::env::temp_dir().join(format!("aimilter-unit-{}-blocklists", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let main = root.join("aimilter.conf");
        std::fs::write(&main, MINIMAL).unwrap();
        assert!(Config::load(&main).unwrap().blocklists.is_empty(), "the directory is optional");

        let lists = root.join("blocklists");
        std::fs::create_dir(&lists).unwrap();
        let good = "enabled = true\ntype = \"ip\"\nzone = \"list.example\"\npoints = 1.0\n";
        std::fs::write(lists.join("mine.conf"), good).unwrap();
        for ignored in ["mine.conf.rpmnew", "mine.conf.dpkg-dist", "mine.conf~", ".mine.conf", "README"] {
            std::fs::write(lists.join(ignored), "not toml").unwrap();
        }
        let config = Config::load(&main).unwrap();
        assert!(config.blocklists.len() == 1 && config.blocklists[0].name == "mine");

        for bad in [
            good.replace("enabled = true\n", ""),
            good.replace("list.example", "nodot"),
            good.replace("1.0", "-1.0"),
            good.replace("\"ip\"", "\"url\""),
            format!("name = \"x\"\n{good}"),
        ] {
            std::fs::write(lists.join("bad.conf"), &bad).unwrap();
            let error = format!("{:#}", Config::load(&main).unwrap_err());
            assert!(error.contains("bad.conf"), "{error}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn minimal_config_acts_on_mail() {
        let config = Config::parse(MINIMAL).unwrap();
        assert!(!config.dry_run);
        assert_eq!(config.model.on_failure, OnFailure::Continue);
    }

    #[test]
    fn listen_accepts_postfix_and_sendmail_spellings() {
        let parse = |s: &str| Listen::try_from(s.to_owned());
        assert_eq!(parse("inet:127.0.0.1:8896"), parse("inet:8896@127.0.0.1"));
        assert_eq!(parse("inet:[::1]:8896").unwrap(), Listen::Inet("::1".into(), 8896));
        assert!(parse("unix:relative").is_err());
        assert!(parse("inet::8896").is_err());
        assert!(parse("8896").is_err());
    }

    #[test]
    fn mistakes_are_reported() {
        for bad in [
            format!("typo = 1\n{MINIMAL}"),
            format!("{MINIMAL}timeout = \"soon\"\n"),
            format!("{MINIMAL}[actions]\nreject = -1.0\n"),
            format!("{MINIMAL}[actions]\n4.0 = \"reject\"\n"),
            MINIMAL.replace("http://", "ftp://"),
        ] {
            assert!(Config::parse(&bad).is_err(), "accepted: {bad}");
        }
    }
}
