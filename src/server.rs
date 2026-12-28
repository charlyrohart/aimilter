//! Listening sockets.

use std::fs::Permissions;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::account::Account;
use crate::config::{Config, Listen, Milter};
use crate::engine::Engine;
use crate::greylist::Greylist;
use crate::history::History;
use crate::session::{Session, Settings};
use crate::store::Store;

/// Time given to messages being checked when the service stops.
const DRAIN: Duration = Duration::from_secs(20);

enum Listener {
    Unix(UnixListener, PathBuf),
    Tcp(TcpListener),
}

/// The sockets of the service, open but not in use yet.
pub struct Sockets(Vec<Listener>);

impl Sockets {
    /// Opens all sockets, so that a wrong address is reported at startup.
    /// Unix sockets are given to `owner`.
    pub async fn open(milter: &Milter, owner: Option<&Account>) -> Result<Self> {
        let mut listeners = Vec::new();
        for address in &milter.listen {
            listeners.push(match address {
                Listen::Unix(path) => Listener::Unix(bind_unix(path, owner).await?, path.clone()),
                Listen::Inet(host, port) => Listener::Tcp(
                    TcpListener::bind((host.as_str(), *port))
                        .await
                        .with_context(|| format!("cannot listen on {host} port {port}"))?,
                ),
            });
        }
        Ok(Self(listeners))
    }
}

pub struct Server {
    listeners: Vec<Listener>,
    engine: Arc<Engine>,
    settings: Arc<Settings>,
    store: Arc<Store>,
}

impl Server {
    pub fn new(Sockets(listeners): Sockets, config: Config) -> Result<Self> {
        for listener in &listeners {
            // Done here and not by root, who could be led to another file.
            if let Listener::Unix(_, path) = listener {
                std::fs::set_permissions(path, Permissions::from_mode(config.milter.socket_mode))
                    .with_context(|| format!("cannot set permissions of {}", path.display()))?;
            }
        }
        let store = open_store(config.db_file.as_deref());
        let settings = Arc::new(Settings {
            greylist: config.actions.greylist.map(|from| Greylist::new(from, config.greylist_delay, store.clone())),
            dry_run: config.dry_run,
            trusted_networks: config.trusted_networks.clone(),
            max_message_size: config.milter.max_message_size,
            memory: Default::default(),
        });
        let history = Arc::new(History::new(store.clone()));
        Ok(Self { listeners, engine: Arc::new(Engine::new(config, Some(history))?), settings, store })
    }

    /// The file that keeps what is remembered, if one is in use.
    pub fn database(&self) -> Option<&Path> {
        self.store.path()
    }

    /// Address of the first TCP socket, useful when the port was chosen by the system.
    pub fn tcp_address(&self) -> Option<std::net::SocketAddr> {
        self.listeners.iter().find_map(|listener| match listener {
            Listener::Tcp(tcp) => tcp.local_addr().ok(),
            Listener::Unix(..) => None,
        })
    }

    /// Serves until `stop` becomes true, then lets current messages finish.
    pub async fn run(self, stop: watch::Receiver<bool>) {
        let cleaning = tokio::spawn(self.store.keep_clean());
        let mut accepting = JoinSet::new();
        for listener in self.listeners {
            let (engine, settings, stop) = (self.engine.clone(), self.settings.clone(), stop.clone());
            accepting.spawn(serve(listener, engine, settings, stop));
        }
        while accepting.join_next().await.is_some() {}
        cleaning.abort();
    }
}

/// A database that cannot be used is no reason to leave mail unchecked.
fn open_store(path: Option<&Path>) -> Arc<Store> {
    let Some(path) = path else { return Store::in_memory() };
    Store::open(path).unwrap_or_else(|error| {
        warn!("{error:#}; nothing is kept when the service stops");
        Store::in_memory()
    })
}

async fn serve(listener: Listener, engine: Arc<Engine>, settings: Arc<Settings>, mut stop: watch::Receiver<bool>) {
    let mut sessions = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = stop.wait_for(|stop| *stop) => break,
            Some(_) = sessions.join_next() => continue,
            accepted = accept(&listener) => accepted,
        };
        match accepted {
            Ok(stream) => {
                let session = Session::new(stream, engine.clone(), settings.clone());
                let stop = stop.clone();
                sessions.spawn(async move {
                    if let Err(error) = session.run(stop).await {
                        debug!("milter connection ended: {error}");
                    }
                });
            }
            Err(error) => {
                // Typically out of file descriptors: wait for some to be freed.
                tracing::error!("cannot accept connection: {error}");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    if let Listener::Unix(_, path) = &listener {
        // Not allowed in /run. The next start then replaces the socket.
        let _ = std::fs::remove_file(path);
    }
    drop(listener);
    if !sessions.is_empty() {
        info!(sessions = sessions.len(), "waiting for messages being checked");
        let _ = tokio::time::timeout(DRAIN, async { while sessions.join_next().await.is_some() {} }).await;
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

async fn accept(listener: &Listener) -> io::Result<Box<dyn Stream>> {
    Ok(match listener {
        Listener::Unix(unix, _) => Box::new(unix.accept().await?.0),
        Listener::Tcp(tcp) => {
            let (stream, _) = tcp.accept().await?;
            stream.set_nodelay(true)?;
            Box::new(stream)
        }
    })
}

/// Replaces a socket left behind by an earlier run, but nothing else.
async fn bind_unix(path: &Path, owner: Option<&Account>) -> Result<UnixListener> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() {
            bail!("{} exists and is not a socket", path.display());
        }
        if UnixStream::connect(path).await.is_ok() {
            bail!("another process is listening on {}", path.display());
        }
        std::fs::remove_file(path).with_context(|| format!("cannot remove old socket {}", path.display()))?;
    }
    let listener = UnixListener::bind(path).with_context(|| format!("cannot listen on {}", path.display()))?;
    if let Some(owner) = owner {
        owner.give(path).with_context(|| format!("cannot change the owner of {}", path.display()))?;
    }
    Ok(listener)
}
