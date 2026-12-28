//! `pqpn open` and `pqpn launcher`: start a desktop application inside a
//! profile's private network, and generate the "Open with PQPN" menu entry.
//!
//! `pqpn open` is `pqpn run` plus a guard. Many applications (browsers,
//! editors, chat clients) are single-instance: a second launch hands its
//! request to the process that is already running and exits, so the window
//! that appears belongs to a process outside the tunnel. The guard refuses
//! to start when a process of the same executable already runs as this user.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::CliError;

/// Arguments of `pqpn open`.
#[derive(Debug, clap::Args)]
pub struct OpenArgs {
    /// Profile name or path to a client config file.
    pub profile: String,
    /// Start even if the application is already running outside the tunnel.
    #[arg(long)]
    pub force: bool,
    /// Application and arguments.
    #[arg(last = true, required = true)]
    pub command: Vec<std::ffi::OsString>,
}

/// Arguments of `pqpn launcher`.
#[derive(Debug, clap::Args)]
pub struct LauncherArgs {
    /// Profile name or path to a client config file.
    profile: String,
    /// Desktop entry to wrap: its id (`firefox`, `org.gnome.gedit`) or a `.desktop` path.
    app: String,
    /// Write it to `~/.local/share/applications` instead of printing it.
    #[arg(long)]
    install: bool,
}

/// PIDs of this user's processes already running `command`.
///
/// Matches the resolved executable's file name and `argv[0]`'s, so wrapper
/// scripts (`firefox` -> `firefox-bin`) and renamed processes both count.
/// Linux only; elsewhere nothing is detected.
pub fn running_instances(command: &OsStr) -> Vec<u32> {
    let Some(want) = Path::new(command).file_name() else {
        return Vec::new();
    };
    let mut server = want.to_os_string();
    server.push("-server");
    let me = std::process::id();
    let Ok(dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let uid = unsafe { libc::getuid() };
    let mut found = Vec::new();
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == me || !owned_by(&e.path(), uid) {
            continue;
        }
        let exe = fs::read_link(e.path().join("exe")).ok();
        let arg0 = fs::read(e.path().join("cmdline")).ok().and_then(|c| {
            let first = c.split(|b| *b == 0).next()?.to_vec();
            Some(PathBuf::from(String::from_utf8_lossy(&first).into_owned()))
        });
        // Clients such as `gnome-terminal` hand the request to a `<name>-server` daemon.
        let same = |p: &Option<PathBuf>| {
            p.as_deref()
                .and_then(Path::file_name)
                .is_some_and(|n| n == want || n == server.as_os_str())
        };
        if same(&exe) || same(&arg0) {
            found.push(pid);
        }
    }
    found.sort_unstable();
    found
}

fn owned_by(proc_dir: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata(proc_dir).is_ok_and(|m| m.uid() == uid)
}

/// Refuse a launch whose window could come from a process outside the tunnel.
pub fn guard(args: &OpenArgs) -> Result<(), CliError> {
    if args.force {
        return Ok(());
    }
    let pids = running_instances(&args.command[0]);
    if pids.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = pids.iter().take(5).map(u32::to_string).collect();
    Err(format!(
        "{} is already running (pid {}). A second launch usually just asks that process to open a \
         window, so the traffic would not go through `{}`. Close it first, or start a separate \
         instance (for example a new browser profile), or pass --force if you know this \
         application starts independently.",
        args.command[0].to_string_lossy(),
        list.join(", "),
        args.profile
    )
    .into())
}

/// `pqpn launcher`.
pub fn launcher(args: &LauncherArgs) -> Result<(), CliError> {
    let src = find_desktop_file(&args.app)?;
    let text =
        fs::read_to_string(&src).map_err(|e| format!("cannot read {}: {e}", src.display()))?;
    let id = src
        .file_stem()
        .and_then(OsStr::to_str)
        .ok_or("bad desktop file name")?;
    let out = wrap_entry(&text, &args.profile)?;
    if args.install {
        let dir = crate::config::home_dir().join(".local/share/applications");
        fs::create_dir_all(&dir)?;
        let name = format!("pqpn-{}-{id}.desktop", sanitize(&args.profile));
        fs::write(dir.join(&name), out)?;
        println!("Installed {}", dir.join(name).display());
    } else {
        print!("{out}");
    }
    Ok(())
}

fn sanitize(s: &str) -> String {
    let base = Path::new(s)
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or(s);
    base.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn find_desktop_file(app: &str) -> Result<PathBuf, CliError> {
    let direct = PathBuf::from(app);
    if app.contains('/') {
        return direct
            .is_file()
            .then_some(direct)
            .ok_or_else(|| format!("{app} does not exist").into());
    }
    let id = app.strip_suffix(".desktop").unwrap_or(app);
    let mut dirs = vec![crate::config::home_dir().join(".local/share")];
    let data = std::env::var("XDG_DATA_DIRS").unwrap_or_default();
    dirs.extend(
        (if data.is_empty() {
            "/usr/local/share:/usr/share"
        } else {
            &data
        })
        .split(':')
        .map(PathBuf::from),
    );
    dirs.iter()
        .map(|d| d.join("applications").join(format!("{id}.desktop")))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("no {id}.desktop in the XDG application directories").into())
}

/// Rewrite the `[Desktop Entry]` group: run through `pqpn open`, relabel, and
/// drop what would make the wrapper misbehave.
fn wrap_entry(text: &str, profile: &str) -> Result<String, CliError> {
    let mut out = String::new();
    let mut in_main = false;
    let mut saw_exec = false;
    for line in text.lines() {
        if line.starts_with('[') {
            in_main = line == "[Desktop Entry]";
            if !in_main && !line.starts_with("[Desktop Action") {
                continue;
            }
        }
        if !in_main {
            // Actions run the original command outside the tunnel; leave them out.
            continue;
        }
        let key = line.split('=').next().unwrap_or("");
        match key {
            // Translated names/comments and the old identity would be stale or mislead.
            k if k.starts_with("Name[") || k.starts_with("GenericName[") => {}
            "Actions" | "DBusActivatable" | "TryExec" | "StartupWMClass" | "Keywords" => {}
            "Name" => {
                let name = line.split_once('=').map_or("", |x| x.1);
                let _ = writeln!(out, "Name={name} (via {profile})");
            }
            "Exec" => {
                let cmd = line.split_once('=').map_or("", |x| x.1);
                saw_exec = true;
                let _ = writeln!(out, "Exec=pqpn open {} -- {cmd}", quote(profile));
            }
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if !saw_exec {
        return Err("the desktop file has no Exec line".into());
    }
    Ok(out)
}

fn quote(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
    {
        s.to_owned()
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\\\\\").replace('"', "\\\\\""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_wraps_exec_and_drops_outside_actions() {
        let src = "[Desktop Entry]\nName=Web\nName[de]=Netz\nExec=firefox %u\nActions=new\n\
                   DBusActivatable=true\nIcon=firefox\n\n[Desktop Action new]\nExec=firefox -P\n";
        let out = wrap_entry(src, "work").unwrap();
        assert!(out.contains("Name=Web (via work)"), "{out}");
        assert!(out.contains("Exec=pqpn open work -- firefox %u"), "{out}");
        assert!(out.contains("Icon=firefox"), "{out}");
        for gone in ["Name[de]", "Actions=", "DBusActivatable", "firefox -P"] {
            assert!(!out.contains(gone), "{gone} in {out}");
        }
        assert!(wrap_entry("[Desktop Entry]\nName=x\n", "p").is_err());
    }

    #[cfg(target_os = "linux")]
    fn find_sleep_bin() -> Option<PathBuf> {
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join("sleep");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        [Path::new("/usr/bin/sleep"), Path::new("/bin/sleep")]
            .into_iter()
            .find(|p| p.is_file())
            .map(Path::to_path_buf)
    }

    #[cfg(target_os = "linux")]
    fn wait_for_instance(name: &OsStr, pid: u32) -> Vec<u32> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        loop {
            let found = running_instances(name);
            if found.contains(&pid) || std::time::Instant::now() >= deadline {
                return found;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detects_a_running_process_by_executable_name() {
        // Skip gracefully in restricted environments without readable /proc or `sleep`.
        if fs::read("/proc/self/cmdline").is_err() {
            return;
        }
        let Some(sleep_bin) = find_sleep_bin() else {
            return;
        };

        // This test binary is running as this user.
        let exe = std::env::current_exe().unwrap();
        // Not that nothing is found: a child another test is just starting still
        // has this executable until it runs its own.
        assert!(
            !running_instances(exe.as_os_str()).contains(&std::process::id()),
            "own pid is excluded"
        );
        let mut child = std::process::Command::new(&sleep_bin)
            .arg("5")
            .spawn()
            .unwrap();
        let found = wait_for_instance(OsStr::new("sleep"), child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert!(found.contains(&child.id()), "{found:?}");
        // A `<name>-server` daemon counts as a running instance of `<name>`.
        let dir = loop {
            static NEXT_DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "pqpn-open-test-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            match fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create test directory {}: {err}", dir.display()),
            }
        };
        let daemon = dir.join("demo-app-server");
        std::os::unix::fs::symlink(&sleep_bin, &daemon).unwrap();
        let mut child = std::process::Command::new(&daemon)
            .arg("5")
            .spawn()
            .unwrap();
        let found = wait_for_instance(OsStr::new("demo-app"), child.id());
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir_all(&dir);
        assert!(found.contains(&child.id()), "{found:?}");
        assert_eq!(running_instances(OsStr::new("no-such-app-pqpn")).len(), 0);
    }
}
