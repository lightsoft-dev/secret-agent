//! The daemon under an account of its own, so that a program running as you
//! cannot read this computer's key or the daemon's memory.
//!
//! `sudo secret-agent service install` sets it up. Everything is in one
//! directory that only root can change:
//!
//!   owner    the uid of the one person the daemon answers
//!   bin/     the daemon's own copy of this program
//!   run/     its sockets
//!   state/   this computer's key, for the daemon's account only

use std::{
    fs,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{chown, MetadataExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
    time::Duration,
};

use crate::die;

#[cfg(target_os = "macos")]
mod os {
    pub const DIR: &str = "/var/db/secret-agent";
    pub const ACCOUNT: &str = "_secretagent";
    pub const UNIT: &str = "/Library/LaunchDaemons/dev.secret-agent.daemon.plist";
    pub const LOG: &str = "/var/log/secret-agent.log";
}
#[cfg(not(target_os = "macos"))]
mod os {
    pub const DIR: &str = "/var/lib/secret-agent";
    pub const ACCOUNT: &str = "secret-agent";
    pub const UNIT: &str = "/etc/systemd/system/secret-agent.service";
}
use os::*;

/// Set in the daemon that has its own account: whom it answers.
static OWNER: OnceLock<u32> = OnceLock::new();

fn owner() -> Option<u32> {
    let path = Path::new(DIR).join("owner");
    // Only root's word counts.
    (fs::metadata(&path).ok()?.uid() == 0).then(|| fs::read_to_string(&path).ok()?.trim().parse().ok())?
}

pub fn is_daemon() -> bool {
    OWNER.get().is_some()
}

/// Whether requests from this process go to the separate daemon. A home of
/// one's own (tests, a second vault) keeps its own daemon.
pub fn in_use() -> bool {
    is_daemon() || (std::env::var_os("SECRET_AGENT_HOME").is_none() && owner() == Some(unsafe { libc::getuid() }))
}

pub fn state_dir() -> PathBuf {
    Path::new(DIR).join("state")
}

pub fn socket() -> PathBuf {
    Path::new(DIR).join("run/agent.sock")
}

/// Turns this process into the separate daemon.
pub fn become_daemon() {
    let owner = owner().unwrap_or_else(|| die(78, format!("{DIR}/owner is missing: run `sudo secret-agent service install`")));
    OWNER.set(owner).ok();
    // The sockets of commands that ran when an earlier daemon stopped.
    for entry in fs::read_dir(Path::new(DIR).join("run")).into_iter().flatten().flatten() {
        let _ = fs::remove_file(entry.path());
    }
}

/// The mode of a socket. The separate daemon's sockets open to every account,
/// because its owner is another one, and `answers` then checks who it is.
pub fn socket_mode() -> u32 {
    if is_daemon() { 0o666 } else { 0o600 }
}

/// Whether the daemon answers whoever is on the other end.
pub fn answers(stream: &UnixStream) -> bool {
    OWNER.get().map_or(true, |owner| peer(stream) == Some(*owner))
}

#[cfg(target_os = "macos")]
fn peer(stream: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid) = (0, 0);
    (unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
}

#[cfg(not(target_os = "macos"))]
fn peer(stream: &UnixStream) -> Option<u32> {
    let mut who = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let got = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut who as *mut libc::ucred).cast(), &mut len) };
    (got == 0).then_some(who.uid)
}

// ---------------------------------------------------------------- setting up

/// Runs a system tool quietly. Returns its output when it worked.
fn tool(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program).args(args).stdin(Stdio::null()).output().map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn must<T>(result: Result<T, impl ToString>) -> T {
    result.unwrap_or_else(|e| die(74, e.to_string()))
}

fn ids() -> Option<(u32, u32)> {
    let id = |flag| tool("/usr/bin/id", &[flag, ACCOUNT]).ok()?.trim().parse().ok();
    Some((id("-u")?, id("-g")?))
}

#[cfg(target_os = "macos")]
fn make_account() -> Result<(), String> {
    let dscl = |args: &[&str]| tool("/usr/bin/dscl", &[&["."], args].concat());
    let taken: Vec<u32> = [dscl(&["-list", "/Users", "UniqueID"])?, dscl(&["-list", "/Groups", "PrimaryGroupID"])?]
        .iter().flat_map(|list| list.lines()).filter_map(|l| l.split_whitespace().last()?.parse().ok()).collect();
    let id = (300..500).rev().find(|id| !taken.contains(id)).ok_or("no free account number between 300 and 499")?.to_string();
    let (user, group) = (format!("/Users/{ACCOUNT}"), format!("/Groups/{ACCOUNT}"));
    for args in [
        vec!["-create", &group],
        vec!["-create", &group, "PrimaryGroupID", &id],
        vec!["-create", &group, "RealName", "Secret Agent"],
        vec!["-create", &user],
        vec!["-create", &user, "UniqueID", &id],
        vec!["-create", &user, "PrimaryGroupID", &id],
        vec!["-create", &user, "RealName", "Secret Agent"],
        vec!["-create", &user, "NFSHomeDirectory", "/var/empty"],
        vec!["-create", &user, "UserShell", "/usr/bin/false"],
        vec!["-create", &user, "IsHidden", "1"],
    ] {
        dscl(&args)?;
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn make_account() -> Result<(), String> {
    tool("useradd", &["--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", ACCOUNT]).map(drop)
}

fn remove_account() {
    #[cfg(target_os = "macos")]
    for record in ["/Users/", "/Groups/"] {
        let _ = tool("/usr/bin/dscl", &[".", "-delete", &format!("{record}{ACCOUNT}")]);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = tool("userdel", &[ACCOUNT]);
}

#[cfg(target_os = "macos")]
fn unit() -> String {
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.secret-agent.daemon</string>
  <key>ProgramArguments</key><array><string>{DIR}/bin/secret-agent</string><string>daemon</string><string>--service</string></array>
  <key>UserName</key><string>{ACCOUNT}</string>
  <key>GroupName</key><string>{ACCOUNT}</string>
  <key>WorkingDirectory</key><string>/var/empty</string>
  <key>EnvironmentVariables</key><dict><key>HOME</key><string>/var/empty</string></dict>
  <key>Umask</key><integer>63</integer>
  <key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>{LOG}</string>
  <key>StandardErrorPath</key><string>{LOG}</string>
</dict>
</plist>
"#)
}

#[cfg(not(target_os = "macos"))]
fn unit() -> String {
    format!("[Unit]
Description=Secret Agent daemon
Wants=network-online.target
After=network-online.target

[Service]
ExecStart={DIR}/bin/secret-agent daemon --service
User={ACCOUNT}
Group={ACCOUNT}
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths={DIR}/state {DIR}/run
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
")
}

fn stop() {
    #[cfg(target_os = "macos")]
    let _ = tool("/bin/launchctl", &["bootout", "system/dev.secret-agent.daemon"]);
    #[cfg(not(target_os = "macos"))]
    let _ = tool("systemctl", &["disable", "--now", "secret-agent.service"]);
}

#[cfg(target_os = "macos")]
fn start() -> Result<(), String> {
    // launchd may still be putting the last one away.
    let mut result = Ok(());
    for _ in 0..10 {
        result = tool("/bin/launchctl", &["bootstrap", "system", UNIT]).map(drop);
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    result
}

#[cfg(not(target_os = "macos"))]
fn start() -> Result<(), String> {
    tool("systemctl", &["daemon-reload"])?;
    tool("systemctl", &["enable", "--now", "secret-agent.service"]).map(drop)
}

fn need_root(what: &str) {
    if unsafe { libc::geteuid() } != 0 {
        die(77, format!("this needs an administrator: sudo secret-agent service {what}"));
    }
}

/// Sets the daemon up, or updates it: this computer's key stays.
pub fn install() {
    need_root("install");
    let Some(person) = std::env::var("SUDO_UID").ok().and_then(|u| u.parse::<u32>().ok()).filter(|u| *u != 0) else {
        die(64, "run it with sudo from your own account: the daemon answers only the person who installs it");
    };
    if owner().is_some_and(|o| o != person) {
        die(73, "the daemon on this computer already answers another account");
    }
    if cfg!(not(target_os = "macos")) && !Path::new("/run/systemd/system").exists() {
        die(69, "this needs systemd");
    }
    // Read first, and written as new bytes: no attribute of the download comes along.
    let program = must(std::env::current_exe().and_then(fs::read));
    if ids().is_none() {
        must(make_account());
    }
    let (uid, gid) = ids().unwrap_or_else(|| die(74, format!("the account {ACCOUNT} was not made")));

    stop();
    let dir = Path::new(DIR);
    let folder = |name: &str, mode: u32, uid: u32, gid: u32| {
        let path = dir.join(name);
        must(fs::create_dir_all(&path));
        must(chown(&path, Some(uid), Some(gid)));
        must(fs::set_permissions(&path, fs::Permissions::from_mode(mode)));
    };
    folder("", 0o755, 0, 0);
    folder("bin", 0o755, 0, 0);
    folder("run", 0o711, uid, gid);
    folder("state", 0o700, uid, gid);
    let file = |path: &Path, bytes: &[u8], mode: u32| {
        let new = path.with_extension("new");
        must(fs::write(&new, bytes));
        must(fs::set_permissions(&new, fs::Permissions::from_mode(mode)));
        must(fs::rename(&new, path));
    };
    file(&dir.join("bin/secret-agent"), &program, 0o755);
    file(Path::new(UNIT), unit().as_bytes(), 0o644);
    #[cfg(target_os = "macos")]
    {
        must(fs::OpenOptions::new().create(true).append(true).open(LOG));
        must(chown(LOG, Some(uid), Some(gid)));
        must(fs::set_permissions(LOG, fs::Permissions::from_mode(0o600)));
    }
    let first = owner().is_none();
    file(&dir.join("owner"), format!("{person}\n").as_bytes(), 0o644);
    let started = start();
    let up = started.is_ok() && (0..50).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        UnixStream::connect(socket()).is_ok()
    });
    if !up {
        if first {
            // Commands keep using the daemon they had.
            let _ = fs::remove_file(dir.join("owner"));
        }
        die(69, format!("the daemon did not start. {}", started.err().unwrap_or_default()));
    }

    println!("The daemon now runs as {ACCOUNT}, an account of its own. Programs that run as you cannot read its key.");
    if !state_dir().join("device.json").exists() {
        println!("\nPair this computer with your phone next:\n\n  secret-agent pair\n");
        println!("If it was enrolled before, pair it again all the same: programs could read the key it had.");
        println!("Then remove the old entry on the phone (Device roster), and the old key here: ~/.secret-agent/device.json");
    }
}

pub fn uninstall() {
    need_root("uninstall");
    stop();
    for path in [UNIT, #[cfg(target_os = "macos")] LOG] {
        let _ = fs::remove_file(path);
    }
    if let Err(e) = fs::remove_dir_all(DIR) {
        if e.kind() != std::io::ErrorKind::NotFound {
            die(74, format!("cannot remove {DIR}: {e}"));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = tool("systemctl", &["daemon-reload"]);
    remove_account();
    println!("The daemon, its account and this computer's key are gone.\nRemove this computer on the phone too: Device roster.");
}
