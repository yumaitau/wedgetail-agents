//! Opening a file that a rule matched. [`paths::check_file`] looks at a path, but whoever can
//! write to its directory can put something else there before it is opened. So what was opened is
//! checked too.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use agent_config::paths;

/// Check `path` against the policy of [`agent_config::paths`] and open it for reading.
pub(crate) fn open_checked(
    path: &Path,
    root: &Path,
    protected: &[PathBuf],
) -> Result<File, String> {
    let canonical = paths::check_file(path, root, protected)?;
    open_canonical(&canonical, root, protected).map_err(|e| format!("{}: {e}", path.display()))
}

/// Open `canonical`, a path with no links in it that [`paths::check_file`] returned.
pub(crate) fn open_canonical(
    canonical: &Path,
    root: &Path,
    protected: &[PathBuf],
) -> io::Result<File> {
    let file = open(canonical)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    if let Some(opened) = opened_path(&file)? {
        let forbidden = |dir: &PathBuf| paths::is_within(&opened, &paths::canonical_or_same(dir));
        let inside = std::fs::canonicalize(root).is_ok_and(|r| paths::is_within(&opened, &r));
        if !inside || protected.iter().any(forbidden) {
            return Err(io::Error::other(format!(
                "was replaced by {} while it was opened; refusing to read that",
                opened.display()
            )));
        }
    }
    Ok(file)
}

/// Without waiting, as a pipe would until something writes to it, and without following links.
#[cfg(unix)]
fn open(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // In no part of the path.
    #[cfg(target_os = "macos")]
    const NO_LINKS: i32 = libc::O_NOFOLLOW_ANY;
    // In the last part. `opened_path` tells about the others.
    #[cfg(not(target_os = "macos"))]
    const NO_LINKS: i32 = libc::O_NOFOLLOW;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | NO_LINKS)
        .open(path)
}

#[cfg(not(unix))]
fn open(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Where the kernel says an open file is. `None` if it cannot be asked.
#[cfg(target_os = "linux")]
fn opened_path(file: &File) -> io::Result<Option<PathBuf>> {
    use std::os::fd::AsRawFd;
    Ok(std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok())
}

/// There is nothing else to go by, so a file that has no path is not read. The path that was
/// checked came from the same call.
#[cfg(windows)]
fn opened_path(file: &File) -> io::Result<Option<PathBuf>> {
    crate::os::windows::file_id::final_path(file).map(Some)
}

/// `open` has seen to it.
#[cfg(not(any(target_os = "linux", windows)))]
fn opened_path(_: &File) -> io::Result<Option<PathBuf>> {
    Ok(None)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// What is put in the file's place comes after `check_file` and before the file is opened.
    #[test]
    fn what_replaced_a_file_after_the_check_is_not_read() {
        let name = format!("wt-open-{}", std::process::id());
        let dir = Dir(fs::canonicalize(std::env::temp_dir())
            .expect("temp")
            .join(name));
        let _ = fs::remove_dir_all(&dir.0);
        let (logs, secret) = (dir.0.join("logs"), dir.0.join("secret"));
        fs::create_dir_all(logs.join("app")).expect("mkdir");
        fs::create_dir_all(&secret).expect("mkdir");
        fs::write(secret.join("a.log"), "secret\n").expect("write");
        let path = logs.join("app/a.log");
        fs::write(&path, "log\n").expect("write");

        let protected = [secret.clone()];
        let canonical = paths::check_file(&path, &logs, &protected).expect("check");
        let open = || open_canonical(&canonical, &logs, &protected);
        let text = |mut file: File| io::read_to_string(&mut file).expect("read");
        assert_eq!(text(open().expect("open")), "log\n");
        // A log that is rotated in between is still the log.
        assert!(open_checked(&path, &logs, &protected).is_ok());

        fs::remove_file(&path).expect("remove");
        symlink(secret.join("a.log"), &path).expect("symlink");
        assert!(open().is_err(), "a link in the file's place");

        fs::remove_dir_all(logs.join("app")).expect("remove");
        symlink(&secret, logs.join("app")).expect("symlink");
        assert!(open().is_err(), "a link in the directory's place");

        fs::remove_file(logs.join("app")).expect("remove");
        fs::create_dir(logs.join("app")).expect("mkdir");
        let made = Command::new("mkfifo").arg(&path).status().expect("mkfifo");
        assert!(made.success());
        let (tx, rx) = mpsc::channel();
        let pipe = canonical.clone();
        std::thread::spawn(move || {
            let _ = tx.send(open_canonical(&pipe, &logs, &[]).is_err());
        });
        let refused = rx.recv_timeout(Duration::from_secs(10));
        assert_eq!(refused, Ok(true), "a pipe in the file's place");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::fs;
    use std::process::Command;

    use super::*;

    /// A junction, which any user can make, put in the place of a directory after the check.
    #[test]
    fn a_junction_put_there_after_the_check_is_not_followed() {
        let name = format!("wt-open-{}", std::process::id());
        let dir = fs::canonicalize(std::env::temp_dir())
            .expect("temp")
            .join(name);
        let _ = fs::remove_dir_all(&dir);
        let (logs, secret) = (dir.join("logs"), dir.join("secret"));
        let app = logs.join("app");
        fs::create_dir_all(&app).expect("mkdir");
        fs::create_dir_all(&secret).expect("mkdir");
        fs::write(secret.join("a.log"), "secret\n").expect("write");
        fs::write(app.join("a.log"), "log\n").expect("write");

        let canonical = paths::check_file(&app.join("a.log"), &logs, &[]).expect("check");
        let mut file = open_canonical(&canonical, &logs, &[]).expect("open");
        assert_eq!(io::read_to_string(&mut file).expect("read"), "log\n");
        drop(file);

        fs::remove_dir_all(&app).expect("remove");
        // `mklink` does not take paths that start with `\\?\`.
        let plain = |path: &Path| {
            path.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_owned()
        };
        let made = Command::new("cmd")
            .args(["/C", "mklink", "/J", &plain(&app), &plain(&secret)])
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{made:?}");
        assert_eq!(fs::read(&canonical).expect("read"), b"secret\n");
        let refused = open_canonical(&canonical, &logs, &[]).expect_err("outside the rule's root");
        assert!(refused.to_string().contains("was replaced by"), "{refused}");
        let refused = open_canonical(&canonical, &dir, &[secret]).expect_err("protected");
        assert!(refused.to_string().contains("was replaced by"), "{refused}");
        fs::remove_dir(&app).expect("remove the junction");
        let _ = fs::remove_dir_all(&dir);
    }
}
