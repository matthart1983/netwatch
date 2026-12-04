//! The home folder `sudo` leaves behind (#223).
//!
//! macOS's `sudo`, and Linux's with `-E` or an `env_keep` for it, keeps the
//! caller's `HOME`, so `dirs` would put root's config, cache and state in the
//! caller's home. When the caller ran netwatch first, those folders belong to
//! the caller, and the sandbox refuses to write to a folder this user does not
//! own. When root ran first, they belong to root and the caller is refused.
//!
//! So when `SUDO_UID` names another user and `HOME` is still that user's home,
//! netwatch takes its own home from the account database, as `sudo -H` would.
//! It also drops the XDG base-directory variables that point inside the
//! caller's home. A `HOME` or XDG variable set to anywhere else is left alone,
//! so a test or script that gives root a home of its own keeps it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The XDG variables `dirs` reads for netwatch's folders.
const XDG: [&str; 4] = [
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
];

/// What to change in the environment.
#[derive(Debug, Default, PartialEq, Eq)]
struct Fix {
    home: Option<PathBuf>,
    unset: Vec<&'static str>,
}

/// The change for a process whose own home is `own` and whose `sudo` caller's
/// home is `caller`, reading the environment through `var`.
fn plan(own: &Path, caller: &Path, var: impl Fn(&str) -> Option<OsString>) -> Fix {
    // A caller whose home is `/` would match every path.
    if own == caller || caller.parent().is_none() {
        return Fix::default();
    }
    let inherited = |name: &str| var(name).is_some_and(|v| Path::new(&v).starts_with(caller));
    Fix {
        home: var("HOME")
            .is_some_and(|h| Path::new(&h) == caller)
            .then(|| own.to_path_buf()),
        unset: XDG.into_iter().filter(|v| inherited(v)).collect(),
    }
}

/// Point `HOME` at this user's own home when `sudo` kept the caller's, and
/// drop XDG variables inside the caller's home. Returns the home it chose.
///
/// Call first in `main`, while the process has one thread: it changes the
/// environment, which another thread could be reading.
pub fn use_own_home() -> Option<PathBuf> {
    use nix::unistd::{geteuid, Uid, User};
    let caller = std::env::var("SUDO_UID").ok()?.parse::<u32>().ok()?;
    let euid = geteuid();
    if caller == euid.as_raw() {
        return None;
    }
    let home_of = |uid: Uid| User::from_uid(uid).ok().flatten().map(|u| u.dir);
    let (own, caller) = (home_of(euid)?, home_of(Uid::from_raw(caller))?);
    let fix = plan(&own, &caller, |name| std::env::var_os(name));
    if let Some(home) = &fix.home {
        std::env::set_var("HOME", home);
    }
    for name in fix.unset {
        std::env::remove_var(name);
    }
    fix.home
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn plan_for(env: &[(&str, &str)]) -> Fix {
        let env: HashMap<String, OsString> = env
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        plan(Path::new("/var/root"), Path::new("/Users/ann"), |name| {
            env.get(name).cloned()
        })
    }

    /// The report in #223: `netwatch` as Ann, then `sudo netwatch` without `-H`.
    #[test]
    fn plain_sudo_uses_roots_own_home() {
        let fix = plan_for(&[("HOME", "/Users/ann")]);
        assert_eq!(fix.home.as_deref(), Some(Path::new("/var/root")));
        assert!(fix.unset.is_empty());
        // A trailing slash is the same folder.
        let fix = plan_for(&[("HOME", "/Users/ann/")]);
        assert_eq!(fix.home.as_deref(), Some(Path::new("/var/root")));
    }

    #[test]
    fn a_home_set_on_purpose_is_kept() {
        assert_eq!(plan_for(&[("HOME", "/tmp/netwatch-test")]), Fix::default());
        assert_eq!(plan_for(&[("HOME", "/var/root")]), Fix::default());
        assert_eq!(plan_for(&[]), Fix::default());
        // Inside the caller's home but not the home itself: someone chose it.
        assert_eq!(plan_for(&[("HOME", "/Users/ann/sandbox")]), Fix::default());
    }

    /// `sudo -E` on Linux keeps the XDG variables too.
    #[test]
    fn xdg_variables_inside_the_callers_home_are_dropped() {
        let fix = plan_for(&[
            ("HOME", "/Users/ann"),
            ("XDG_CONFIG_HOME", "/Users/ann/.config"),
            ("XDG_CACHE_HOME", "/srv/cache"),
            ("XDG_STATE_HOME", "/Users/ann/.local/state"),
            // A prefix of the name is not inside the folder.
            ("XDG_DATA_HOME", "/Users/anna/.local/share"),
        ]);
        assert_eq!(fix.unset, ["XDG_CONFIG_HOME", "XDG_STATE_HOME"]);
        // Dropped even when sudo reset HOME and kept them.
        let fix = plan_for(&[
            ("HOME", "/var/root"),
            ("XDG_CACHE_HOME", "/Users/ann/.cache"),
        ]);
        assert_eq!(fix.home, None);
        assert_eq!(fix.unset, ["XDG_CACHE_HOME"]);
    }

    #[test]
    fn nothing_changes_when_the_homes_are_the_same_or_the_caller_has_none() {
        let env = |_: &str| Some(OsString::from("/home/ann"));
        let same = Path::new("/home/ann");
        assert_eq!(plan(same, same, env), Fix::default());
        assert_eq!(
            plan(Path::new("/root"), Path::new("/"), env),
            Fix::default()
        );
    }
}
