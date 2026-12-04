//! Which home directory a root session keeps its files in.
//!
//! Plain `sudo netwatch` on macOS (and `sudo -E`, or an older Ubuntu) leaves
//! `HOME` pointing at the invoking user's home. `dirs` reads `HOME`, so root
//! then found the config, cache and state directories that an earlier
//! unprivileged run had created, the sandbox's ownership check refused them,
//! and netwatch exited (#223). A first run under sudo did the reverse: it
//! created root-owned directories in the user's home, which the user's own
//! later run could not use.
//!
//! [`settle`] runs first in `main`. For root under sudo it points `HOME` at
//! root's own home from the account database, unless netwatch directories
//! under the inherited `HOME` already exist and all belong to root. Those
//! were made by earlier sudo runs and hold that user's config and baselines,
//! so they stay in use.
//!
//! Only under sudo (`SUDO_UID` names another user). Root with a `HOME` it was
//! given on purpose, as in a container, a service unit or a user namespace,
//! keeps it.

#[cfg(unix)]
use std::path::{Path, PathBuf};

/// What an earlier run left under the inherited `HOME`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Existing {
    /// No netwatch directory there.
    None,
    /// Every netwatch directory there belongs to root.
    AllRoot,
    /// At least one belongs to another user.
    SomeoneElse,
}

/// The home a root session under sudo should use instead of `inherited`, or
/// `None` to leave `HOME` alone.
#[cfg(unix)]
fn replacement(
    sudo_root: bool,
    inherited: Option<&Path>,
    account: Option<&Path>,
    existing: Existing,
) -> Option<PathBuf> {
    let account = account?;
    if !sudo_root || inherited == Some(account) || existing == Existing::AllRoot {
        return None;
    }
    Some(account.to_path_buf())
}

#[cfg(unix)]
fn existing(dirs: &[PathBuf]) -> Existing {
    use std::os::unix::fs::MetadataExt;
    let owners: Vec<u32> = dirs
        .iter()
        .filter_map(|dir| std::fs::symlink_metadata(dir).ok())
        .map(|meta| meta.uid())
        .collect();
    if owners.is_empty() {
        Existing::None
    } else if owners.iter().all(|uid| *uid == 0) {
        Existing::AllRoot
    } else {
        Existing::SomeoneElse
    }
}

/// Point a root session under sudo at root's own home. Call before anything reads a
/// path from `dirs` and before any thread starts, since it changes the
/// environment.
pub fn settle() {
    #[cfg(unix)]
    {
        let from_another_user = std::env::var("SUDO_UID")
            .ok()
            .and_then(|uid| uid.parse::<u32>().ok())
            .is_some_and(|uid| uid != 0);
        if !nix::unistd::geteuid().is_root() || !from_another_user {
            return;
        }
        let inherited = std::env::var_os("HOME").map(PathBuf::from);
        let account = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(0))
            .ok()
            .flatten()
            .map(|user| user.dir);
        let netwatch_dirs: Vec<PathBuf> =
            [dirs::config_dir(), dirs::cache_dir(), dirs::state_dir()]
                .into_iter()
                .flatten()
                .map(|dir| dir.join("netwatch"))
                .collect();
        let Some(home) = replacement(
            true,
            inherited.as_deref(),
            account.as_deref(),
            existing(&netwatch_dirs),
        ) else {
            return;
        };
        // An XDG variable kept by `sudo -E` would send `dirs` back into the
        // home being left.
        if let Some(old) = &inherited {
            for name in ["XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"] {
                if std::env::var_os(name).is_some_and(|value| Path::new(&value).starts_with(old)) {
                    std::env::remove_var(name);
                }
            }
        }
        std::env::set_var("HOME", home);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const USER: &str = "/Users/sam";
    const ROOT: &str = "/var/root";

    fn choose(sudo_root: bool, inherited: Option<&str>, existing: Existing) -> Option<PathBuf> {
        replacement(
            sudo_root,
            inherited.map(Path::new),
            Some(Path::new(ROOT)),
            existing,
        )
    }

    /// The #223 sequence: a normal run creates the directories, then plain
    /// `sudo netwatch` inherits the user's HOME.
    #[test]
    fn sudo_after_a_normal_run_uses_roots_home() {
        assert_eq!(
            choose(true, Some(USER), Existing::SomeoneElse),
            Some(PathBuf::from(ROOT))
        );
    }

    /// A first run under sudo must not create root-owned directories in the
    /// user's home, where the user's own later run could not use them.
    #[test]
    fn a_first_run_under_sudo_uses_roots_home() {
        assert_eq!(
            choose(true, Some(USER), Existing::None),
            Some(PathBuf::from(ROOT))
        );
        assert_eq!(
            choose(true, None, Existing::None),
            Some(PathBuf::from(ROOT))
        );
    }

    /// Directories earlier sudo runs made in the user's home hold that
    /// user's config and baselines, so they stay in use.
    #[test]
    fn root_owned_directories_from_earlier_sudo_runs_stay_in_use() {
        assert_eq!(choose(true, Some(USER), Existing::AllRoot), None);
    }

    #[test]
    fn nothing_changes_without_sudo_or_when_home_is_already_roots() {
        assert_eq!(choose(false, Some(USER), Existing::SomeoneElse), None);
        assert_eq!(choose(true, Some(ROOT), Existing::None), None);
        // No account entry to take a home from.
        assert_eq!(
            replacement(true, Some(Path::new(USER)), None, Existing::SomeoneElse),
            None
        );
    }

    #[test]
    fn existing_reads_who_owns_what_is_there() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("nw-root-home-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("absent");
        assert_eq!(existing(std::slice::from_ref(&missing)), Existing::None);
        let mine = std::fs::metadata(&dir).unwrap().uid();
        let expected = if mine == 0 {
            Existing::AllRoot
        } else {
            Existing::SomeoneElse
        };
        assert_eq!(existing(&[missing, dir.clone()]), expected);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
