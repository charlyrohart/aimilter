use std::cell::Cell;
use std::io::Read;
use std::net::IpAddr;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::PathBuf;
use std::process::ExitCode;

use aimilter::account::Account;
use aimilter::auth::{Envelope, system_hostname};
use aimilter::blocklist::Answer;
use aimilter::calibrate;
use aimilter::config::Config;
use aimilter::content::with_crlf;
use aimilter::engine::{Action, Engine};
use aimilter::logging;
use aimilter::server::{Server, Sockets};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tracing::{error, info};

/// Antispam milter for Postfix and Sendmail using local decision models
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Configuration file
    #[arg(short, long, global = true, default_value = "/etc/aimilter/aimilter.conf")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the milter
    Run,
    /// Check the configuration, the blocklists and the model
    Check,
    /// Check one message and print the result
    Scan {
        /// Message file, or - for standard input
        file: PathBuf,
        /// Address of the client that sent the message; enables SPF
        #[arg(long)]
        ip: Option<IpAddr>,
        /// Name the client gave in HELO
        #[arg(long, default_value = "")]
        helo: String,
        /// Envelope sender
        #[arg(long, default_value = "")]
        sender: String,
    },
    /// Suggest thresholds from mail you have sorted
    ///
    /// Each folder is a Maildir, a directory of message files or an mbox
    /// file. Nothing is changed. Recent mail gives the best results, because
    /// DNS records of old mail may no longer exist.
    Calibrate {
        /// Good mail
        #[arg(long)]
        ham: PathBuf,
        /// Spam, phishing and scams
        #[arg(long)]
        spam: PathBuf,
        /// Newest messages to use of each kind
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        /// Use the results aimilter stored in the messages when they arrived,
        /// instead of checking them again
        #[arg(long)]
        recorded: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match main_inner(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aimilter: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn main_inner(cli: Cli) -> Result<()> {
    let config = Config::load(&cli.config)?;
    // Only the service writes to its log file: the other commands may be run
    // by root and would create it with the wrong owner.
    if !matches!(cli.command, Command::Run) {
        logging::init(config.log_level, None);
    }
    match cli.command {
        Command::Run => start(config).await,
        Command::Check => {
            println!("configuration: ok");
            let directory = Config::blocklist_directory(&cli.config);
            for list in config.blocklists.iter().filter(|list| !list.enabled) {
                println!("blocklist {}: off", directory.join(&list.name).with_added_extension("conf").display());
            }
            let categories = Config::category_directory(&cli.config);
            for category in &config.categories {
                let file = categories.join(&category.name).with_added_extension("conf");
                println!("category {}: {}", file.display(), if category.enabled { "on" } else { "off" });
            }
            let sorting = config.categories.iter().any(|category| category.enabled);
            let target = format!("{} at {}", config.model.name, config.model.url);
            let engine = Engine::new(config, None)?;
            for (name, answer) in engine.blocklists().self_test().await {
                let file = directory.join(&name).with_added_extension("conf");
                println!("blocklist {}: {}", file.display(), match answer {
                    Answer::Listed => "ok".into(),
                    Answer::NotListed => "NOT WORKING, its test entry is missing: the zone is wrong or this DNS server may not use the list".into(),
                    Answer::Refused(code) => format!("NOT WORKING, it refuses queries from this DNS server ({code})"),
                    Answer::ListsEverything => "NOT WORKING, it lists everything".into(),
                    Answer::Failed => "NOT WORKING, DNS lookup failed".into(),
                });
            }
            let started = std::time::Instant::now();
            let answer = engine
                .llm()
                .ask(&[], |_| "Subject: Meeting\n\nHello, can we move our meeting to 3 pm tomorrow?".into())
                .await
                .with_context(|| format!("model {target}"))?;
            println!("model: ok, {target} answered in {} ms", started.elapsed().as_millis());
            println!("a harmless test message is legitimate with probability {:.2}", answer.opinion.legitimate);
            match &answer.category {
                Ok(_) if sorting => println!("categories: ok"),
                Ok(_) => {}
                Err(error) => println!("categories: NOT WORKING, no message gets one: {error:#}"),
            }
            match engine.llm().check_pictures().await {
                Ok(()) => println!("model: ok, it reads pictures"),
                Err(error) => println!("model: ok, but pictures are not read, only text: {error:#}"),
            }

            // Models have room for different lengths.
            let (full, used) = (Cell::new(0), Cell::new(0));
            let started = std::time::Instant::now();
            let answer = engine.llm().ask(&[], |length| {
                full.set(full.get().max(length));
                used.set(length);
                long_text(length)
            });
            answer.await.with_context(|| format!("model {target}, with a text of {} bytes", used.get()))?;
            if used == full {
                println!("model: ok, the longest text took {} ms", started.elapsed().as_millis());
            } else {
                println!("model: TOO LITTLE ROOM, it refuses a text of {} bytes and got {}", full.get(), used.get());
                if let Some(reason) = engine.llm().refusal(&long_text(full.get())).await {
                    println!("  {reason}");
                }
                println!("  Load the model with a longer context or a larger batch size, or lower max_text");
            }
            Ok(())
        }
        Command::Calibrate { ham, spam, limit, recorded } => {
            let report = calibrate::run(config, &calibrate::Options { ham, spam, limit, recorded }).await?;
            print!("{report}");
            Ok(())
        }
        Command::Scan { file, ip, helo, sender } => {
            let raw = if file.as_os_str() == "-" {
                let mut raw = Vec::new();
                std::io::stdin().read_to_end(&mut raw)?;
                raw
            } else {
                std::fs::read(&file).with_context(|| format!("cannot read {}", file.display()))?
            };
            let raw = with_crlf(&raw);
            let hostname = system_hostname();
            let greylist = config.actions.greylist;
            let engine = Engine::new(config, None)?;
            let envelope = Envelope { ip, helo: &helo, sender: &sender, recipients: &[], hostname: &hostname };
            let verdict = engine.evaluate(&raw, true, &envelope).await;
            let delayed = matches!(verdict.action, Action::Accept | Action::MarkAsSpam)
                && greylist.is_some_and(|from| verdict.score >= from);
            let first = if delayed { "greylist if the sender is unknown, then " } else { "" };
            println!("action:   {first}{}", verdict.action);
            println!("score:    {:.1}", verdict.score);
            println!("findings: {}", verdict.details());
            println!("auth:     {}", verdict.auth.header(&hostname).replace("\n\t", " "));
            match (&verdict.opinion, &verdict.model_error) {
                (Some(o), _) => println!(
                    "model:    legitimate={:.2} newsletter={:.2} spam={:.2} phishing={:.2} scam={:.2} manipulation={:.2} ({} ms)",
                    o.legitimate, o.newsletter, o.spam, o.phishing, o.scam, o.manipulation,
                    verdict.model_time.as_millis()
                ),
                (None, Some(error)) => println!("model:    failed: {error}"),
                (None, None) => println!("model:    not asked, the other findings are sufficient"),
            }
            if let Some(category) = verdict.category() {
                println!("category: {category}");
            }
            if let Some(error) = &verdict.category_error {
                println!("category: failed: {error}");
            }
            if verdict.opinion.is_some() && verdict.pictures > 0 {
                let error = verdict.pictures_error.as_ref().map_or(String::new(), |error| format!(": {error}"));
                println!("pictures: {} of {} read by the model{error}", verdict.pictures_read, verdict.pictures);
            }
            Ok(())
        }
    }
}

/// Text of an ordinary message, repeated.
fn long_text(length: usize) -> String {
    let line = "Order 48213 for Zoë Müller was sent on 3 March. Follow it at https://shop.example/t/9f3a-77. ";
    let mut text = line.repeat(length / line.len() + 1);
    text.truncate(text.floor_char_boundary(length));
    text
}

/// Tells systemd about the state of the service, if it was started by systemd.
fn notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let send = || -> std::io::Result<()> {
        let address = match path.as_bytes().strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(&path)?,
        };
        UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &address)?;
        Ok(())
    };
    if let Err(error) = send() {
        tracing::warn!("cannot notify systemd: {error}");
    }
}

/// Does what needs root, if started by root, and nothing else before the switch
/// to the user aimilter.
async fn start(config: Config) -> Result<()> {
    let account = Account::for_root()?;
    let sockets = Sockets::open(&config.milter, account.as_ref()).await;
    if let Some(account) = &account {
        if let Some(path) = &config.log_file {
            // If this fails, opening the log reports it.
            let _ = account.create_file(path);
        }
        account.switch()?;
    }
    let in_file = logging::init(config.log_level, config.log_file.as_deref());
    let result = async { run(sockets?, config).await }.await;
    result.inspect_err(|error| {
        // main() prints it to standard error only.
        if in_file {
            error!("{error:#}");
        }
    })
}

async fn run(sockets: Sockets, config: Config) -> Result<()> {
    let dry_run = config.dry_run;
    let (stop, stopped) = watch::channel(false);
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    // Would end the program otherwise. Changed settings need a restart.
    let _hangup = signal(SignalKind::hangup())?;
    let server = Server::new(sockets, config)?;
    info!(version = env!("CARGO_PKG_VERSION"), dry_run, database = ?server.database(), "started");
    notify("READY=1");
    tokio::spawn(async move {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
        info!("stopping");
        notify("STOPPING=1");
        let _ = stop.send(true);
    });
    server.run(stopped).await;
    Ok(())
}
