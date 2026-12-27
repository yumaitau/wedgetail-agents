//! Where the shipper gets the host credential, and where enrolment and rotation put it.
//!
//! [`CredentialProvider`] is read before every request; [`CredentialStore`] adds an atomic
//! replace for `enrol` and rotation. [`FileCredential`] is the Linux store; the Windows (DPAPI)
//! and macOS (System keychain) stores live in the CLI crate, next to their OS bindings.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroize;

use crate::buffer::{replace_file, sync_dir};

/// Largest credential file or store entry read.
pub const MAX_STORED_BYTES: u64 = 1024;
/// Maximum retries when a credential file is atomically replaced between `symlink_metadata` and
/// `File::open` (e.g. during credential rotation).
const MAX_OPEN_RETRIES: usize = 3;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A secret string (host credential or enrolment token) that never prints its value and
/// zeroises its buffer in memory on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// Wrap UTF-8 bytes as a [`Secret`], zeroising the buffer if decoding fails.
    pub fn from_utf8(bytes: Vec<u8>) -> Option<Self> {
        match String::from_utf8(bytes) {
            Ok(value) => Some(Self(value)),
            Err(e) => {
                let mut raw = e.into_bytes();
                raw.zeroize();
                None
            }
        }
    }

    /// Zeroise a mutable byte buffer in place.
    pub fn zeroize_bytes(bytes: &mut [u8]) {
        bytes.zeroize();
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Supplies the current host credential (`wgh_<12>_<43>`). Called before every request, so a
/// rotated credential is picked up without a restart.
pub trait CredentialProvider: Send + Sync + fmt::Debug {
    /// `Ok(None)` while the host is not enrolled: events keep buffering and nothing is sent.
    fn credential(&self) -> Result<Option<Secret>, String>;
}

/// A provider that can also replace the credential (enrolment and rotation). Readers see the
/// old or the new credential, never a mix or nothing.
pub trait CredentialStore: CredentialProvider {
    fn store(&self, credential: &Secret) -> Result<(), String>;

    /// Where the credential lives, for messages (never the value).
    fn location(&self) -> String;
}

/// `<prefix>` + 12 of `[a-z0-9]` + `_` + 43 of base64url: the shape of every Wedgetail agent
/// secret (`wge_` enrolment tokens, `wgh_` host credentials).
fn has_secret_shape(value: &str, prefix: &str) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    let Some((id, secret)) = rest.split_once('_') else {
        return false;
    };
    id.len() == 12
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && secret.len() == 43
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `wgh_` + 12 of `[a-z0-9]` + `_` + 43 of base64url.
pub fn is_host_credential(value: &str) -> bool {
    has_secret_shape(value, "wgh_")
}

/// `wge_` + 12 of `[a-z0-9]` + `_` + 43 of base64url.
pub fn is_enrolment_token(value: &str) -> bool {
    has_secret_shape(value, "wge_")
}

/// Parse a stored credential (surrounding whitespace allowed). The error never echoes the value.
pub fn parse_host_credential(text: &str) -> Result<Secret, String> {
    let value = text.trim();
    if is_host_credential(value) {
        Ok(Secret::new(value.to_owned()))
    } else {
        Err("does not hold a host credential".into())
    }
}

/// A fixed credential, for tests and embedding.
#[derive(Debug)]
pub struct StaticCredential(pub Option<Secret>);

impl CredentialProvider for StaticCredential {
    fn credential(&self) -> Result<Option<Secret>, String> {
        Ok(self.0.clone())
    }
}

/// The credential in a file only the agent's account can read (the Linux layout). A missing
/// file means "not enrolled". On Unix the file must be a regular file with no group or other
/// permissions, owned by root or by the owner of its directory (the service account).
#[derive(Debug)]
pub struct FileCredential {
    pub path: PathBuf,
}

impl FileCredential {
    fn dir(&self) -> &Path {
        match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        }
    }
}

impl CredentialProvider for FileCredential {
    fn credential(&self) -> Result<Option<Secret>, String> {
        let display = self.path.display();
        for _ in 0..MAX_OPEN_RETRIES {
            #[cfg_attr(not(unix), allow(unused_variables))]
            let lmeta = match fs::symlink_metadata(&self.path) {
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(format!("{display} is not a regular file"));
                }
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(format!("{display}: {e}")),
            };
            let file = match File::open(&self.path) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{display}: {e}")),
            };
            let meta = file.metadata().map_err(|e| format!("{display}: {e}"))?;
            if !meta.is_file() {
                return Err(format!("{display} is not a regular file"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                if (lmeta.dev(), lmeta.ino()) != (meta.dev(), meta.ino()) {
                    // Atomic replacement (e.g. rotation) changed the file between lstat and open.
                    continue;
                }
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(format!(
                        "{display} must not be readable by group or others (chmod 600)"
                    ));
                }
                let dir_uid = fs::metadata(self.dir())
                    .map_err(|e| format!("{}: {e}", self.dir().display()))?
                    .uid();
                if !owner_allowed(meta.uid(), dir_uid) {
                    return Err(format!(
                        "{display} must be owned by root or by the owner of {}",
                        self.dir().display()
                    ));
                }
            }
            if meta.len() > MAX_STORED_BYTES {
                return Err(format!("{display} is not a credential file"));
            }
            let mut bytes = Vec::new();
            if let Err(e) = file.take(MAX_STORED_BYTES + 1).read_to_end(&mut bytes) {
                Secret::zeroize_bytes(&mut bytes);
                return Err(format!("{display}: {e}"));
            }
            if bytes.len() as u64 > MAX_STORED_BYTES {
                Secret::zeroize_bytes(&mut bytes);
                return Err(format!("{display} is not a credential file"));
            }
            let text = Secret::from_utf8(bytes)
                .ok_or_else(|| format!("{display} does not hold a host credential"))?;
            return parse_host_credential(text.expose())
                .map(Some)
                .map_err(|e| format!("{display} {e}"));
        }
        Err(format!("{display} changed while opening"))
    }
}

impl CredentialStore for FileCredential {
    fn store(&self, credential: &Secret) -> Result<(), String> {
        let name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{} is not a file path", self.path.display()))?;
        let line = Secret::new(format!("{}\n", credential.expose()));
        write_private(self.dir(), name, line.expose().as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", self.path.display()))
    }

    fn location(&self) -> String {
        format!("file {}", self.path.display())
    }
}

/// A file owned by root or by whoever owns the state directory (the agent's service account).
pub fn owner_allowed(file_uid: u32, dir_uid: u32) -> bool {
    file_uid == 0 || file_uid == dir_uid
}

/// Whether a small file can be written in `dir`, asked before a credential is requested that
/// could not be stored. On a full disk an empty file can often still be created.
pub fn check_writable(dir: &Path) -> io::Result<()> {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".write-check.{}.{seq}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    let written = file
        .write_all(&[0; 16 * 1024])
        .and_then(|()| file.sync_all());
    drop(file);
    let removed = fs::remove_file(&probe);
    written.and(removed)
}

/// Give `file`, just created in `dir`, to the owner of `dir`. Only root needs to and can: what it
/// writes in the state directory has to be readable by the service.
pub(crate) fn give_to_owner(dir: &Path, file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = fs::metadata(dir)?;
        if file.metadata()?.uid() != owner.uid() {
            std::os::unix::fs::fchown(file, Some(owner.uid()), Some(owner.gid()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (dir, file);
    Ok(())
}

/// Write `name` in `dir` readable only by its owner: a new temporary file created with mode
/// 0600 (never wider, not even briefly), fsynced, handed to the owner of `dir` (so a credential
/// written by root during `enrol` is readable by the service account), then renamed over the
/// old file. The owner is changed through the open file: by its name, the service account could
/// have root give it another file, by putting a link in its place. On Windows the file inherits the state directory's ACL.
pub fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    // Clean up any legacy `{name}.tmp` left by an older crash.
    let legacy_tmp = dir.join(format!("{name}.tmp"));
    match fs::remove_file(&legacy_tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{name}.{}.{seq}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    // Create the temporary file first; only clean it up if this call created it.
    let mut file = options.open(&tmp)?;
    let write_and_replace = || -> io::Result<()> {
        file.write_all(bytes)?;
        give_to_owner(dir, &file)?;
        file.sync_all()?;
        drop(file);
        replace_file(&tmp, &dir.join(name))?;
        Ok(())
    };
    if let Err(e) = write_and_replace() {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::tests::TempDir;

    const GOOD: &str = "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const OTHER: &str = "wgh_abc123def456_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    #[test]
    fn credential_and_token_shapes() {
        assert!(is_host_credential(GOOD));
        assert!(is_enrolment_token(
            "wge_0123456789az_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO-_"
        ));
        for bad in [
            "",
            "wgh_",
            "wgi_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "wgh_ABC123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "wgh_abc123def45_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nx",
            "wgh_abc123déf456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            " wgh_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(!is_host_credential(bad), "{bad:?}");
            assert!(!is_enrolment_token(bad), "{bad:?}");
        }
        // Each prefix only matches its own kind.
        assert!(!is_enrolment_token(GOOD));
        assert!(!is_host_credential(
            "wge_abc123def456_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
    }

    /// What `sudo wedgetail-agent enrol` writes has to be readable by the service. Only root can
    /// give files away: CI runs this one with sudo.
    #[cfg(unix)]
    #[test]
    fn root_gives_what_it_writes_to_the_owner_of_the_directory() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        const SERVICE: u32 = 54_321;
        let dir = TempDir::new("give");
        fs::create_dir_all(&dir.0).expect("mkdir");
        if std::os::unix::fs::chown(&dir.0, Some(SERVICE), Some(SERVICE)).is_err() {
            eprintln!("not root; skipping");
            return;
        }
        for content in ["first", "second"] {
            write_private(&dir.0, "credential", content.as_bytes()).expect("write");
            let path = dir.0.join("credential");
            let meta = fs::metadata(&path).expect("metadata");
            assert_eq!((meta.uid(), meta.gid()), (SERVICE, SERVICE));
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::read_to_string(&path).expect("read"), content);
        }
        assert_eq!(fs::read_dir(&dir.0).expect("list").count(), 1);
        println!("written as root");
    }

    #[test]
    fn secret_debug_and_display_are_redacted() {
        let secret = Secret::new(GOOD.into());
        assert_eq!(format!("{secret:?}"), "Secret([redacted])");
        assert_eq!(format!("{secret}"), "[redacted]");
        assert!(!format!("{:?}", StaticCredential(Some(secret.clone()))).contains("wgh_"));
        assert!(!format!("{:#?}", Some(secret)).contains("AAAA"));
        let err = parse_host_credential("wgh_not_quite_right").expect_err("bad");
        assert!(!err.contains("wgh_"));
        let mut buf = b"sensitive-bytes".to_vec();
        Secret::zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(
            Secret::from_utf8(GOOD.as_bytes().to_vec())
                .expect("utf8")
                .expose(),
            GOOD
        );
        assert!(Secret::from_utf8(vec![0xff, 0xfe]).is_none());
    }

    #[test]
    fn file_credential_reads_and_checks_permissions() {
        let dir = TempDir::new("cred-read");
        fs::create_dir_all(&dir.0).expect("mkdir");
        let path = dir.0.join("credential");
        let provider = FileCredential { path: path.clone() };
        assert_eq!(provider.credential().expect("missing is ok"), None);
        fs::write(&path, format!("{GOOD}\n")).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for mode in [0o644, 0o640, 0o604, 0o660] {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
                let err = provider.credential().expect_err("too open");
                assert!(err.contains("chmod 600"), "{err}");
                assert!(!err.contains("AAAA"), "{err}");
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert_eq!(
            provider
                .credential()
                .expect("ok")
                .map(|s| s.expose().to_owned()),
            Some(GOOD.to_owned())
        );
        fs::write(&path, "nonsense").expect("write");
        let err = provider.credential().expect_err("not a credential");
        assert!(!err.contains("nonsense"));
        fs::write(&path, [0xff, 0xfe, b'w', b'g', b'h', b'_']).expect("write invalid utf8");
        let err = provider.credential().expect_err("invalid utf8");
        assert!(err.contains("does not hold a host credential"), "{err}");
        assert!(!err.contains("wgh_"), "{err}");
        fs::write(&path, vec![b'a'; 4096]).expect("write");
        assert!(provider.credential().is_err());
    }

    #[test]
    fn file_store_creates_0600_and_replaces_atomically() {
        let dir = TempDir::new("cred-store");
        fs::create_dir_all(&dir.0).expect("mkdir");
        let store = FileCredential {
            path: dir.0.join("credential"),
        };
        // A stale temporary file from a crash is replaced, not appended to or trusted.
        fs::write(dir.0.join("credential.tmp"), "junk").expect("write");
        store.store(&Secret::new(GOOD.into())).expect("store");
        assert_eq!(
            store
                .credential()
                .expect("read")
                .map(|s| s.expose().to_owned()),
            Some(GOOD.to_owned())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&store.path)
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        store.store(&Secret::new(OTHER.into())).expect("replace");
        assert_eq!(
            store
                .credential()
                .expect("read")
                .map(|s| s.expose().to_owned()),
            Some(OTHER.to_owned())
        );
        assert!(!dir.0.join("credential.tmp").exists());
        assert!(store.location().contains("credential"));
    }

    #[cfg(unix)]
    #[test]
    fn file_credential_refuses_symlinks_and_foreign_owners() {
        let dir = TempDir::new("cred-link");
        fs::create_dir_all(&dir.0).expect("mkdir");
        let target = dir.0.join("elsewhere");
        fs::write(&target, GOOD).expect("write");
        std::os::unix::fs::symlink(&target, dir.0.join("credential")).expect("symlink");
        let provider = FileCredential {
            path: dir.0.join("credential"),
        };
        assert!(
            provider
                .credential()
                .expect_err("symlink")
                .contains("not a regular file")
        );
        assert!(owner_allowed(0, 1000));
        assert!(owner_allowed(1000, 1000));
        assert!(!owner_allowed(1001, 1000));
    }

    #[test]
    fn write_private_cleans_up_temp_file_on_failure() {
        let dir = TempDir::new("cred-cleanup");
        fs::create_dir_all(dir.0.join("credential")).expect("mkdir blocking target");
        let err = write_private(&dir.0, "credential", GOOD.as_bytes()).expect_err("rename fails");
        assert_ne!(err.kind(), io::ErrorKind::NotFound);
        let leftovers: Vec<_> = fs::read_dir(&dir.0)
            .expect("readdir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "failed write_private must not leave any secret temp file on disk: {leftovers:?}"
        );
    }
}
