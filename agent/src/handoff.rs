//! Hands files to one command: through a pipe (`/dev/fd/N`, never on disk,
//! readable once), or as a private temporary file when a tool needs a real one.

use std::{
    fs,
    io::Write,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::PathBuf,
    sync::atomic::{AtomicI32, Ordering},
};

use secret_agent_core::encoding::random_id;

/// The command that Ctrl-C and a stop signal are passed on to.
static CHILD: AtomicI32 = AtomicI32::new(0);

extern "C" fn pass_on(signal: libc::c_int) {
    // The terminal already sends Ctrl-C to the command as well.
    let child = CHILD.load(Ordering::SeqCst);
    if signal != libc::SIGINT && child > 0 {
        unsafe { libc::kill(child, signal) };
    }
}

/// What a running command reads from. Dropping it closes the pipes and
/// deletes the files.
#[derive(Default)]
pub struct Handoff {
    pipes: Vec<OwnedFd>,
    dir: Option<PathBuf>,
}

impl Handoff {
    /// A pipe that yields `value` once. Returns the path the command opens.
    pub fn pipe(&mut self, value: Vec<u8>) -> std::io::Result<String> {
        let (reader, mut writer) = std::io::pipe()?;
        let fd = OwnedFd::from(reader);
        // Only the reading end goes to the command. Both ends are close-on-exec at first.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // A command that never reads it ends this thread by closing the pipe.
        std::thread::spawn(move || writer.write_all(&zeroize::Zeroizing::new(value)));
        let path = format!("/dev/fd/{}", fd.as_raw_fd());
        self.pipes.push(fd);
        Ok(path)
    }

    /// A 0600 file in a 0700 folder of its own.
    pub fn file(&mut self, name: &str, value: &[u8]) -> std::io::Result<String> {
        let root = crate::home().join("tmp");
        if self.dir.is_none() {
            let private = |p: &PathBuf| fs::DirBuilder::new().recursive(true).mode(0o700).create(p);
            private(&root)?;
            clear_leftovers(&root);
            let dir = root.join(format!("{}-{}", std::process::id(), random_id()));
            private(&dir)?;
            self.dir = Some(dir);
            // Without this a stop signal would end this process before it deletes the files.
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                unsafe { libc::signal(signal, pass_on as extern "C" fn(libc::c_int) as libc::sighandler_t) };
            }
        }
        // One folder per file, so that two items may have the same file name.
        let dir = self.dir.as_ref().expect("made above").join(random_id());
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let path = dir.join(name);
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?.write_all(value)?;
        Ok(path.to_string_lossy().into_owned())
    }

    /// Call once the command runs: it now has its own copy of each pipe.
    pub fn started(&mut self, child: u32) {
        self.pipes.clear();
        CHILD.store(child as i32, Ordering::SeqCst);
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        CHILD.store(0, Ordering::SeqCst);
        if let Some(dir) = &self.dir {
            let _ = fs::remove_dir_all(dir);
            // The MCP server lives on: give it back the usual way to stop.
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                unsafe { libc::signal(signal, libc::SIG_DFL) };
            }
        }
    }
}

/// Deletes the folders of processes that were killed outright.
fn clear_leftovers(root: &PathBuf) {
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(pid) = name.split_once('-').and_then(|(pid, _)| pid.parse::<i32>().ok()) else { continue };
        let gone = unsafe { libc::kill(pid, 0) } != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        if gone {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}
