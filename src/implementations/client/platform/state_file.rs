//! Crash-safe ownership records for host state.
//!
//! A record stays exclusively locked while its session lives. Content in a file
//! that can be locked therefore proves an owner that died without cleaning up.

use super::traits::PlatformError;
use std::fs::{File, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Duration;

const LOCK_RETRY: Duration = Duration::from_millis(10);

/// One exclusively locked ownership record.
#[derive(Debug)]
pub struct StateFile {
    file: File,
}

impl StateFile {
    /// Open or create the record and take its lock.
    pub fn open(path: &Path) -> Result<Self, PlatformError> {
        let describe = |action: &str, error: std::io::Error| {
            PlatformError::Io(std::io::Error::new(
                error.kind(),
                format!("{action} {}: {error}", path.display()),
            ))
        };
        if let Some(parent) = path.parent() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(parent).map_err(|error| describe("create directory for", error))?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(path).map_err(|error| describe("open", error))?;
        // A child process that is just starting holds copies of all open files
        // until it runs its program, and a lock with them. Such a leftover ends
        // within milliseconds, the lock of a real owner does not.
        let mut attempts = 1_000 / LOCK_RETRY.as_millis();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(TryLockError::WouldBlock) if attempts > 0 => {
                    attempts -= 1;
                    std::thread::sleep(LOCK_RETRY);
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(PlatformError::CommandFailed(format!(
                        "another running QuicFuscate client owns {}",
                        path.display()
                    )))
                }
                Err(TryLockError::Error(error)) => return Err(describe("lock", error)),
            }
        }
    }

    /// Read the whole record.
    pub fn read(&mut self) -> std::io::Result<String> {
        let mut contents = String::new();
        self.file.seek(SeekFrom::Start(0))?;
        self.file.read_to_string(&mut contents)?;
        Ok(contents)
    }

    /// Durably append one line.
    pub fn append_line(&mut self, line: &str) -> std::io::Result<()> {
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(format!("{line}\n").as_bytes())?;
        self.file.sync_data()
    }

    /// Durably drop the content: nothing is owned any more.
    pub fn clear(&mut self) -> std::io::Result<()> {
        self.file.set_len(0)?;
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_owner_blocks_others_and_its_records_outlive_a_crash() {
        let directory =
            std::env::temp_dir().join(format!("quicfuscate-state-file-{}", std::process::id()));
        let path = directory.join("nested").join("record");
        let mut owner = StateFile::open(&path).expect("first owner");
        owner.append_line("one").expect("append");
        owner.append_line("two").expect("append");
        let error = StateFile::open(&path).expect_err("a live owner must keep the lock");
        assert!(error.to_string().contains("another running QuicFuscate client"));

        // Dropping without `clear` is what a crash leaves behind.
        drop(owner);
        let mut successor = StateFile::open(&path).expect("stale record can be taken over");
        assert_eq!(successor.read().expect("read"), "one\ntwo\n");
        successor.clear().expect("clear");
        successor.append_line("three").expect("append after clear");
        assert_eq!(successor.read().expect("read"), "three\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        drop(successor);
        std::fs::remove_dir_all(&directory).expect("remove test directory");
    }

    #[test]
    fn a_lock_that_outlives_its_owner_for_a_moment_is_waited_out() {
        let directory =
            std::env::temp_dir().join(format!("quicfuscate-state-lock-{}", std::process::id()));
        let path = directory.join("record");
        let owner = StateFile::open(&path).expect("first owner");
        // A duplicate shares the lock, like the file of a starting child process.
        let leftover = owner.file.try_clone().expect("duplicate");
        drop(owner);
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(leftover);
        });
        StateFile::open(&path).expect("the leftover lock ends on its own");
        release.join().expect("release thread");
        std::fs::remove_dir_all(&directory).expect("remove test directory");
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_is_refused() {
        let directory = std::env::temp_dir()
            .join(format!("quicfuscate-state-file-link-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("create test directory");
        let target = directory.join("target");
        std::fs::write(&target, "untouched").expect("write target");
        let link = directory.join("record");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        assert!(StateFile::open(&link).is_err());
        assert_eq!(std::fs::read_to_string(&target).expect("read target"), "untouched");
        std::fs::remove_dir_all(&directory).expect("remove test directory");
    }
}
