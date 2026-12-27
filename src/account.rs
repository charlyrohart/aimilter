//! The service is started by root, to create its socket in /run and its log
//! file, and then continues as the user aimilter without any special rights.

use std::fs::OpenOptions;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{OpenOptionsExt, fchown, lchown};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use nix::errno::Errno;
use nix::unistd::{User, geteuid, initgroups, setgid, setuid};

const NAME: &str = "aimilter";

/// The user the service runs as when it was started by root.
pub struct Account(User);

impl Account {
    /// Returns nothing if the program was not started by root: it then keeps
    /// its user.
    pub fn for_root() -> Result<Option<Self>> {
        if !geteuid().is_root() {
            return Ok(None);
        }
        let user = match User::from_name(NAME) {
            Ok(Some(user)) => user,
            // Some sources of users report a missing one as an error.
            Ok(None) | Err(Errno::ENOENT | Errno::ESRCH) => bail!("the user {NAME} does not exist"),
            Err(error) => bail!("cannot look up the user {NAME}: {error}"),
        };
        ensure!(!user.uid.is_root(), "the user {NAME} must not be root");
        Ok(Some(Self(user)))
    }

    /// Creates an empty file for this user. An existing one is left as it is.
    pub fn create_file(&self, path: &Path) -> io::Result<()> {
        match OpenOptions::new().write(true).create_new(true).mode(0o640).open(path) {
            Ok(file) => fchown(&file, Some(self.0.uid.as_raw()), Some(self.0.gid.as_raw())),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub fn give(&self, path: &Path) -> io::Result<()> {
        lchown(path, Some(self.0.uid.as_raw()), Some(self.0.gid.as_raw()))
    }

    /// Gives up the rights of root, for all threads and for good.
    pub fn switch(&self) -> Result<()> {
        let user = &self.0;
        let name = std::ffi::CString::new(user.name.as_str())?;
        initgroups(&name, user.gid)
            .and_then(|()| setgid(user.gid))
            .and_then(|()| setuid(user.uid))
            .with_context(|| format!("cannot continue as the user {NAME}"))?;
        ensure!(geteuid() == user.uid && setuid(0.into()).is_err(), "cannot give up the rights of root");
        Ok(())
    }
}
