//! The log: standard error, which systemd keeps in the journal, or a file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracing::warn;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::{self, time::ChronoLocal};
use tracing_subscriber::prelude::*;

use crate::config::LogLevel;

const TIME: &str = "%Y-%m-%dT%H:%M:%S%.3f%:z";

/// Starts logging and returns whether the log goes to the file. A file that
/// cannot be written is no reason to leave mail unchecked.
pub fn init(level: LogLevel, path: Option<&Path>) -> bool {
    let log = tracing_subscriber::registry().with(Targets::new().with_target("aimilter", level));
    let failed = match path.map(|path| (path, LogFile::open(path))) {
        Some((_, Ok(file))) => {
            let time = ChronoLocal::new(TIME.into());
            log.with(fmt::layer().with_timer(time).with_writer(Mutex::new(file))).init();
            return true;
        }
        Some((path, Err(error))) => Some((path, error)),
        None => None,
    };
    // The journal adds the time to each line.
    log.with(fmt::layer().without_time().with_writer(io::stderr)).init();
    if let Some((path, error)) = failed {
        warn!("cannot write {}: {error}; logging to standard error instead", path.display());
    }
    false
}

/// Continues in the new file after the old one has been renamed, so that
/// logrotate does not have to tell us.
struct LogFile {
    path: PathBuf,
    file: File,
}

impl LogFile {
    fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().append(true).create(true).mode(0o640).open(path)?;
        Ok(Self { path: path.to_owned(), file })
    }

    fn was_moved(&self) -> bool {
        match (fs::metadata(&self.path), self.file.metadata()) {
            (Ok(there), Ok(ours)) => (there.dev(), there.ino()) != (ours.dev(), ours.ino()),
            _ => true,
        }
    }

    fn was_deleted(&self) -> bool {
        self.file.metadata().is_ok_and(|ours| ours.nlink() == 0)
    }
}

impl Write for LogFile {
    /// Called once per log line.
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        // Until logrotate has created the new file, the old one is still good.
        if self.was_moved()
            && let Ok(new) = Self::open(&self.path)
        {
            *self = new;
        }
        if self.was_deleted() || self.file.write_all(line).is_err() {
            io::stderr().write_all(line)?;
        }
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotated_file_is_replaced() {
        let directory = std::env::temp_dir().join(format!("aimilter-test-{}-log", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let (path, rotated) = (directory.join("a.log"), directory.join("a.log.1"));
        fs::write(&path, "earlier\n").unwrap();

        let mut log = LogFile::open(&path).unwrap();
        log.write_all(b"one\n").unwrap();
        fs::rename(&path, &rotated).unwrap();
        // A directory in its place stands for a file that cannot be created yet.
        fs::create_dir(&path).unwrap();
        log.write_all(b"two\n").unwrap();
        fs::remove_dir(&path).unwrap();
        log.write_all(b"three\n").unwrap();

        assert_eq!(fs::read_to_string(&rotated).unwrap(), "earlier\none\ntwo\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "three\n");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o137, 0, "readable by others");
        fs::remove_dir_all(&directory).unwrap();
    }
}
