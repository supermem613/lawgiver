use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use lawgiver_cli::commands::hook::HookWorker;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{timeout_at, Instant};

pub(super) async fn serve(endpoint: &str, worker: &mut HookWorker) -> io::Result<()> {
    let (path, uid) = private_socket(endpoint)?;
    let listener = UnixListener::bind(&path)?;
    let _cleanup = SocketPath {
        identity: socket_identity(&path)?,
        path,
    };
    super::ready()?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        if authenticate(&stream, uid).is_ok() {
            let _ = super::handle(&mut stream, worker).await;
        }
    }
}

pub(super) async fn connect(endpoint: &str, deadline: Instant) -> io::Result<UnixStream> {
    let (path, uid) = private_socket(endpoint)?;
    let stream = timeout_at(deadline, UnixStream::connect(path)).await??;
    authenticate(&stream, uid)?;
    Ok(stream)
}

fn authenticate(stream: &UnixStream, uid: u32) -> io::Result<()> {
    if stream.peer_cred()?.uid() == uid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Wrong hook endpoint user.",
        ))
    }
}

fn private_socket(endpoint: &str) -> io::Result<(PathBuf, u32)> {
    let path = Path::new(endpoint);
    let parent = path
        .parent()
        .filter(|parent| path.is_absolute() && *parent != Path::new("/"))
        .ok_or_else(|| super::invalid("Use an absolute socket path in a private directory."))?;
    let dir = fs::symlink_metadata(parent)?;
    // SAFETY: geteuid takes no arguments and returns the effective user ID.
    let uid = unsafe { libc::geteuid() };
    if !dir.is_dir() || dir.uid() != uid || dir.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Hook socket directory must belong to this user and exclude group and other access.",
        ));
    }
    Ok((path.to_path_buf(), uid))
}

fn socket_identity(path: &Path) -> io::Result<(u64, u64)> {
    let meta = fs::symlink_metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

struct SocketPath {
    path: PathBuf,
    identity: (u64, u64),
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if socket_identity(&self.path).is_ok_and(|identity| identity == self.identity) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
