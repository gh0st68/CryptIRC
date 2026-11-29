//! Web-process startup admission. No migrations, hardening, background work or
//! IPC attachment may run until the listener and this lifetime guard are held.
use std::ffi::OsString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

const HELP: &str = "Usage: cryptirc [--version|-V|--help|-h]\n\nNo arguments: run the web server using CRYPTIRC_* environment settings.\nMetadata commands do not initialize storage or attach to irc-core.";
const VERSION: &str = concat!("CryptIRC v", env!("CARGO_PKG_VERSION"));

/// Parse only the supported invocation forms; never ignore an unknown argument.
/// Deliberately precedes environment parsing, logging and application state.
pub fn metadata(args: impl IntoIterator<Item = OsString>) -> Result<Option<&'static str>, &'static str> {
    let mut args = args.into_iter();
    let Some(arg) = args.next() else { return Ok(None); };
    if args.next().is_some() { return Err("cryptirc: unexpected arguments; use --help"); }
    match arg.to_str() {
        Some("--version" | "-V") => Ok(Some(VERSION)),
        Some("--help" | "-h") => Ok(Some(HELP)),
        _ => Err("cryptirc: unsupported argument; use --help"),
    }
}

/// Advisory, nonblocking lock on the directory inode, held by this owned File.
/// Following a trusted data-directory symlink is intentional: aliases lock the
/// same inode. No lock file, chmod or secret-tree mutation is needed on refusal.
/// Older binaries do not take this lock; never claim legacy-process exclusion.
pub struct StoreGuard { _directory: File }
impl StoreGuard {
    pub fn acquire(path: &Path) -> io::Result<Self> {
        if !path.try_exists()? {
            // The sole permitted bootstrap write before the lock. Existing data
            // directories are not chmod'ed or otherwise modified until admission.
            DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        }
        let directory = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(path)?;
        // SAFETY: this is a live owned directory FD; flock neither borrows memory
        // nor transfers ownership. File close releases the process-lifetime lock.
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(error.kind(), format!(
                "cannot acquire CryptIRC web data-directory lock (another web process may be running): {error}")));
        }
        Ok(Self { _directory: directory })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_accepts_only_explicit_supported_forms() {
        assert_eq!(metadata(Vec::<OsString>::new()).unwrap(), None);
        for flag in ["--version", "-V", "--help", "-h"] {
            assert!(metadata([OsString::from(flag)]).unwrap().is_some());
        }
        for args in [vec!["unknown"], vec!["--version", "extra"], vec!["--help", "--version"]] {
            assert!(metadata(args.into_iter().map(OsString::from)).is_err());
        }
    }
    #[test]
    fn metadata_rejects_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        assert!(metadata([OsString::from_vec(vec![0xff])]).is_err());
    }
}
