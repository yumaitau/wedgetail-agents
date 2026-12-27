//! Who may change the agent's folder in `%ProgramData%`.
//!
//! Windows lets every user create files and folders in the subfolders of `%ProgramData%`, and
//! whoever creates one owns it and can change it. In `rules.d` that would let any user stop the
//! agent, with a rule file that is not valid, or change what it collects. The folder may also
//! have been made by a user before the agent was installed.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::core::{BOOL, PCWSTR, PWSTR, w};

/// Owned by Administrators; SYSTEM and Administrators full control, LocalService and Users
/// read. Protected, so what `%ProgramData%` lets users do is not inherited.
const FOLDER_SDDL: PCWSTR =
    w!("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;LS)(A;OICI;0x1200a9;;;BU)");
/// Owned by Administrators, with only what the folder above passes on.
const INHERIT_SDDL: PCWSTR = w!("O:BAD:");

const SYSTEM: &str = "S-1-5-18";
const LOCAL_SERVICE: &str = "S-1-5-19";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// Make `folder` one that only administrators can change, and create `rules.d` in it. What is in
/// it already and belongs to someone else is taken over, not deleted: the returned notes say so.
pub fn secure(folder: &Path) -> Result<Vec<String>, String> {
    // Without the separator at the end that Windows Installer gives.
    let folder: PathBuf = folder.components().collect();
    refuse_link(&folder)?;
    let mut notes = Vec::new();
    note_owner(&folder, &[], &mut notes)?;
    // From here on nobody else can add anything.
    apply(&folder, FOLDER_SDDL, PROTECTED_DACL_SECURITY_INFORMATION)?;

    let config = folder.join("agent.toml");
    if exists(&config)? {
        take_over(&config, &mut notes)?;
    }
    // The state folder has an access list of its own; the agent writes in it.
    let state = folder.join("state");
    if exists(&state)? && note_owner(&state, &[LOCAL_SERVICE], &mut notes)? {
        refuse_link(&state)?;
        apply(&state, INHERIT_SDDL, OBJECT_SECURITY_INFORMATION(0))?;
    }

    let rules = folder.join("rules.d");
    match fs::create_dir(&rules) {
        Ok(()) => return Ok(notes),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", rules.display())),
    }
    take_over(&rules, &mut notes)?;
    let entries = fs::read_dir(&rules).map_err(|e| format!("{}: {e}", rules.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", rules.display()))?;
        take_over(&entry.path(), &mut notes)?;
    }
    Ok(notes)
}

fn exists(path: &Path) -> Result<bool, String> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Whoever made a link decides where it leads, and changing its access list would change that of
/// its target. Junctions count, which every user can make.
fn refuse_link(path: &Path) -> Result<(), String> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{} is a link: replace it with what it leads to, then install again",
            path.display()
        ));
    }
    Ok(())
}

/// Give `path` to Administrators if it belongs to someone else, who could otherwise change it
/// whatever its access list says. The access list goes too, as they may have written it.
fn take_over(path: &Path, notes: &mut Vec<String>) -> Result<(), String> {
    refuse_link(path)?;
    if note_owner(path, &[], notes)? {
        apply(path, INHERIT_SDDL, UNPROTECTED_DACL_SECURITY_INFORMATION)?;
    }
    Ok(())
}

/// Whether `path` belongs to neither SYSTEM, Administrators nor one of `also`; noted if so.
fn note_owner(path: &Path, also: &[&str], notes: &mut Vec<String>) -> Result<bool, String> {
    let owner = owner(path)?;
    let foreign =
        ![SYSTEM, ADMINISTRATORS].contains(&owner.as_str()) && !also.contains(&owner.as_str());
    if foreign {
        notes.push(format!(
            "warning: {} belonged to {owner}, not to Administrators or the system. It has been \
             given to Administrators: check what it contains",
            path.display()
        ));
    }
    Ok(foreign)
}

fn wide(path: &OsStr) -> Vec<u16> {
    path.encode_wide().chain(Some(0)).collect()
}

/// The SID of the owner of `path`, as text.
fn owner(path: &Path) -> Result<String, String> {
    let name = wide(path.as_os_str());
    let mut sid = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `name` is NUL-terminated; the out pointers are valid locals. `sid` points into
    // `sd`, which is allocated with LocalAlloc and freed below.
    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut sid),
            None,
            None,
            None,
            &mut sd,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(format!(
            "cannot read the owner of {}: Windows error {}",
            path.display(),
            err.0
        ));
    }
    let mut text = PWSTR::null();
    // SAFETY: `sid` is valid while `sd` is; `text` receives a NUL-terminated string allocated
    // with LocalAlloc. Both are freed once, after their last use.
    unsafe {
        let converted = ConvertSidToStringSidW(sid, &mut text)
            .map_err(|e| format!("owner of {}: {e}", path.display()))
            .and_then(|()| {
                text.to_string()
                    .map_err(|e| format!("owner of {}: {e}", path.display()))
            });
        if !text.is_null() {
            LocalFree(Some(HLOCAL(text.0.cast())));
        }
        LocalFree(Some(HLOCAL(sd.0)));
        converted
    }
}

/// Set the owner of `path` from `sddl` and, unless `inheritance` is 0, its access list.
/// Windows passes the inheritable entries on to what `path` contains.
fn apply(
    path: &Path,
    sddl: PCWSTR,
    inheritance: OBJECT_SECURITY_INFORMATION,
) -> Result<(), String> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` is one of the static NUL-terminated strings above; `sd` receives a
    // descriptor allocated with LocalAlloc, freed below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut sd, None)
    }
    .map_err(|e| format!("security descriptor: {e}"))?;
    let result = apply_descriptor(path, sd, inheritance);
    // SAFETY: allocated above, freed once, and not used after `apply_descriptor` returned.
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    result
}

fn apply_descriptor(
    path: &Path,
    sd: PSECURITY_DESCRIPTOR,
    inheritance: OBJECT_SECURITY_INFORMATION,
) -> Result<(), String> {
    let mut owner = PSID::default();
    let mut defaulted = BOOL::default();
    let mut present = BOOL::default();
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd` is a valid self-relative descriptor; the out pointers are valid locals.
    // `owner` and `dacl` point into `sd`, which the caller keeps until we return.
    unsafe {
        GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted)
            .and_then(|()| GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted))
    }
    .map_err(|e| format!("security descriptor: {e}"))?;
    let with_dacl = inheritance.0 != 0;
    // A null access list would let everyone do everything.
    if owner.is_invalid() || (with_dacl && (!present.as_bool() || dacl.is_null())) {
        return Err("security descriptor is incomplete".into());
    }
    let mut what = OWNER_SECURITY_INFORMATION;
    if with_dacl {
        what |= DACL_SECURITY_INFORMATION | inheritance;
    }
    let name = wide(path.as_os_str());
    // SAFETY: `name` is NUL-terminated; `owner` and `dacl` are valid (above).
    let err = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            what,
            Some(owner),
            None,
            with_dacl.then_some(dacl.cast_const()),
            None,
        )
    };
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "cannot set who may change {}: Windows error {}",
            path.display(),
            err.0
        ))
    }
}

/// These need an administrator, as on GitHub's Windows runners, and are skipped otherwise.
#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    /// A folder where the agent's is, removed when dropped.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let data = std::env::var_os("ProgramData").expect("ProgramData");
            let dir = Path::new(&data).join(format!("wt-acl-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).expect("mkdir");
            Self(dir)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn icacls(path: &Path, args: &[&str]) -> Option<String> {
        let out = Command::new("icacls").arg(path).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Give `path` to `sid`. False without the rights of an administrator.
    fn give(path: &Path, sid: &str) -> bool {
        let given = icacls(path, &["/setowner", &format!("*{sid}")]).is_some();
        if !given {
            eprintln!("not an administrator; skipping");
        }
        given
    }

    /// Rights in `icacls` output that let their holder change something: full, modify, write,
    /// write data, append data, change permissions, take ownership.
    fn users_can_change(path: &Path) -> bool {
        let list = icacls(path, &[]).expect("icacls");
        list.lines()
            .filter(|l| l.contains("BUILTIN\\Users:") || l.contains("CREATOR OWNER:"))
            .flat_map(|l| l.split(['(', ')', ',']))
            .any(|right| ["F", "M", "W", "WD", "AD", "WDAC", "WO"].contains(&right))
    }

    #[test]
    fn users_cannot_change_the_folder() {
        let folder = Folder::new("new");
        assert!(users_can_change(&folder.0), "no longer Windows' default?");
        let config = folder.0.join("agent.toml");
        fs::write(&config, "schema_version = 1\n").expect("write");
        if !give(&folder.0, ADMINISTRATORS) || !give(&config, SYSTEM) {
            return;
        }
        let with_separator = format!("{}\\", folder.0.display());
        assert_eq!(secure(Path::new(&with_separator)), Ok(vec![]));
        for name in ["", "agent.toml", "rules.d"] {
            let path = folder.0.join(name);
            assert!(!users_can_change(&path), "{}", path.display());
        }
        assert_eq!(owner(&folder.0).as_deref(), Ok(ADMINISTRATORS));
        // What an administrator adds later is as closed.
        let rule = folder.0.join("rules.d").join("10-a.toml");
        fs::write(&rule, "").expect("write");
        assert!(!users_can_change(&rule));
    }

    #[test]
    fn what_a_user_put_there_is_taken_over_and_named() {
        let folder = Folder::new("planted");
        let rules = folder.0.join("rules.d");
        fs::create_dir(&rules).expect("mkdir");
        let (own, planted) = (rules.join("10-own.toml"), rules.join("20-planted.toml"));
        fs::write(&own, "own").expect("write");
        fs::write(&planted, "planted").expect("write");
        if !give(&folder.0, ADMINISTRATORS) || !give(&own, ADMINISTRATORS) {
            return;
        }
        // Guests stand in for the user, who also wrote an access list.
        for path in [&rules, &planted] {
            icacls(path, &["/grant", "*S-1-5-32-546:F"]).expect("grant");
            assert!(give(path, "S-1-5-32-546"));
        }
        // An administrator's own grant on their own file stays.
        icacls(&own, &["/grant", "*S-1-5-32-551:M"]).expect("grant");

        let notes = secure(&folder.0).expect("secure");
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("rules.d belonged to S-1-5-32-546"));
        assert!(notes[1].contains("20-planted.toml belonged to S-1-5-32-546"));
        for path in [&rules, &own, &planted] {
            assert_eq!(owner(path).as_deref(), Ok(ADMINISTRATORS));
            assert!(!users_can_change(path), "{}", path.display());
            let list = icacls(path, &[]).expect("icacls");
            assert!(!list.contains("Guests"), "{list}");
        }
        assert!(
            icacls(&own, &[])
                .expect("icacls")
                .contains("Backup Operators")
        );
        assert_eq!(fs::read_to_string(&planted).expect("read"), "planted");
        assert_eq!(secure(&folder.0), Ok(vec![]), "named once");
    }

    #[test]
    fn a_link_is_refused() {
        let folder = Folder::new("link");
        let target = Folder::new("target");
        let link = folder.0.join("rules.d");
        // A junction, which needs no privilege.
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([&link, &target.0])
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(made, "mklink");
        let before = icacls(&target.0, &[]);
        if give(&folder.0, ADMINISTRATORS) {
            let refused = secure(&folder.0).expect_err("link");
            assert!(refused.contains("is a link"), "{refused}");
            assert_eq!(icacls(&target.0, &[]), before, "the target is untouched");
        }
        let _ = fs::remove_dir(&link);
    }
}
