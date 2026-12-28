//! Private packet key export for the packet-capture AEAD proof. Compiled only with the
//! `wire-proof` feature, so ordinary, release and installed builds cannot export keys.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// One authenticated private owner as installed on the wire path.
pub(super) struct PrivatePacketInstall<'a> {
    pub(super) is_server: bool,
    pub(super) epoch: u32,
    pub(super) family: qf_crypto::PrivateAeadFamily,
    pub(super) write_material: &'a crate::qftls::PrivateKeyMaterial,
    pub(super) read_material: &'a crate::qftls::PrivateKeyMaterial,
    pub(super) write_boundary: u64,
    pub(super) read_boundary: u64,
    pub(super) schedule: &'a crate::qftls::PrivateEpochSchedule,
}

/// Files this process created itself. Nothing else is ever written to.
static OWNED_FILES: Mutex<BTreeMap<PathBuf, File>> = Mutex::new(BTreeMap::new());

/// Record the install in `$QUICFUSCATE_PRIVATE_KEY_DUMP.<role>` when the variable is set.
pub(super) fn record_private_install(install: &PrivatePacketInstall<'_>) {
    let Some(base) = std::env::var_os("QUICFUSCATE_PRIVATE_KEY_DUMP") else {
        return;
    };
    let role = if install.is_server { "server" } else { "client" };
    // The epoch schedule root is needed because the analyzer derives later key-update epochs itself.
    let (root, context_hash) = install.schedule.wire_proof_material();
    let line = format!(
        "format=2 role={role} epoch={} family={} write_key={} write_iv={} read_key={} read_iv={} \
         write_boundary={} read_boundary={} schedule_root={} context_hash={}\n",
        install.epoch,
        install.family.as_str(),
        hex::encode(install.write_material.key.as_slice()),
        hex::encode(install.write_material.iv.as_slice()),
        hex::encode(install.read_material.key.as_slice()),
        hex::encode(install.read_material.iv.as_slice()),
        install.write_boundary,
        install.read_boundary,
        hex::encode(root),
        hex::encode(context_hash),
    );
    let mut path = base;
    path.push(".");
    path.push(role);
    if let Err(error) = append_owned(Path::new(&path), line.as_bytes()) {
        log::error!("wire-proof key record rejected: {error}");
    }
}

/// Append to a file created exclusively by this process. An existing path, including a symlink, is refused.
fn append_owned(path: &Path, record: &[u8]) -> std::io::Result<()> {
    let mut files = OWNED_FILES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !files.contains_key(path) {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        files.insert(path.to_path_buf(), options.open(path)?);
    }
    match files.get_mut(path) {
        Some(file) => file.write_all(record),
        None => Err(std::io::Error::other("wire-proof file is not registered")),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::append_owned;
    use std::os::unix::fs::PermissionsExt;

    fn test_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("qf-wire-proof-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).expect("fresh test directory");
        dir
    }

    #[test]
    fn appends_only_to_its_own_private_file() {
        let dir = test_dir("own");
        let path = dir.join("dump.client");
        append_owned(&path, b"one\n").expect("create");
        append_owned(&path, b"two\n").expect("append");
        assert_eq!(std::fs::read(&path).expect("read"), b"one\ntwo\n");
        assert_eq!(std::fs::metadata(&path).expect("metadata").permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn refuses_existing_files_and_symlinks() {
        let dir = test_dir("foreign");
        let existing = dir.join("existing");
        std::fs::write(&existing, b"keep").expect("write");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&existing, &link).expect("symlink");
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("missing"), &dangling).expect("symlink");
        for path in [&existing, &link, &dangling] {
            assert!(append_owned(path, b"secret").is_err(), "{}", path.display());
        }
        assert_eq!(std::fs::read(&existing).expect("read"), b"keep");
        assert!(!dir.join("missing").exists());
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
