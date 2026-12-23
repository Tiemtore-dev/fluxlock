//! Shared bounded startup for both the bundled relay and standalone host.
use std::{
    fs::{File, OpenOptions, TryLockError},
    future::Future,
    io,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

fn endpoint_missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

fn endpoint_busy(error: &io::Error) -> bool {
    cfg!(windows) && error.raw_os_error() == Some(231) // ERROR_PIPE_BUSY
}

fn open_launch_lock(path: &Path) -> io::Result<File> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Invalid startup lock",
            ));
        }
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

pub async fn connect_or_launch<T, F, Fut>(
    lock_path: &Path,
    mut connect: F,
    launch: impl FnOnce() -> io::Result<()>,
) -> io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut launch = Some(launch);
    let mut _launch_lock = None;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match connect().await {
                Ok(stream) => return Ok(stream),
                Err(error) if endpoint_missing(&error) => {
                    if launch.is_some() {
                        let file = open_launch_lock(lock_path)?;
                        match file.try_lock() {
                            Ok(()) => {
                                // Another relay may have just finished startup.
                                match connect().await {
                                    Ok(stream) => return Ok(stream),
                                    Err(error) if endpoint_missing(&error) => {
                                        launch.take().expect("launch available")()?;
                                        _launch_lock = Some(file);
                                    }
                                    Err(error) if endpoint_busy(&error) => {}
                                    Err(error) => return Err(error),
                                }
                            }
                            Err(TryLockError::WouldBlock) => {}
                            Err(TryLockError::Error(error)) => return Err(error),
                        }
                    }
                }
                Err(error) if endpoint_busy(&error) => {}
                Err(error) => return Err(error),
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "FluXlock startup timed out"))?
}

pub fn launch_desktop(executable: &Path) -> io::Result<()> {
    if !executable.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Desktop path must be absolute",
        ));
    }
    let metadata = std::fs::symlink_metadata(executable)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Invalid desktop executable",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let relay_owner = std::fs::metadata(std::env::current_exe()?)?.uid();
        let mode = metadata.permissions().mode();
        if (metadata.uid() != 0 && metadata.uid() != relay_owner)
            || mode & 0o022 != 0
            || mode & 0o111 == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Unsafe desktop executable",
            ));
        }
    }
    let mut command = Command::new(std::fs::canonicalize(executable)?);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS: no browser stdio/console.
        command.creation_flags(0x00000200 | 0x00000008);
    }
    let mut child = command.spawn()?;
    // Reap the child if it exits while the relay is still running. Dropping the
    // handle must not terminate the desktop when the browser closes its port.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    fn lock_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "fluxlock-startup-{}-{}.lock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[tokio::test]
    async fn cold_start_launches_once_and_retries_until_endpoint_is_ready() {
        let attempts = Cell::new(0);
        let launches = Cell::new(0);
        let path = lock_path();
        let result = connect_or_launch(
            &path,
            || async {
                attempts.set(attempts.get() + 1);
                if attempts.get() < 4 {
                    Err(io::ErrorKind::NotFound.into())
                } else {
                    Ok(42)
                }
            },
            || {
                launches.set(launches.get() + 1);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(result, 42);
        assert_eq!(launches.get(), 1);
        assert_eq!(attempts.get(), 4);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn running_desktop_and_permission_denials_never_launch() {
        assert_eq!(
            connect_or_launch(
                &lock_path(),
                || async { Ok(42) },
                || panic!("already running")
            )
            .await
            .unwrap(),
            42
        );
        let error = connect_or_launch(
            &lock_path(),
            || async { Err::<(), _>(io::ErrorKind::PermissionDenied.into()) },
            || panic!("permission denied"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn concurrent_relays_share_one_launch_and_connect_to_real_socket() {
    use std::cell::Cell;
    let root = std::env::temp_dir().join(format!("fluxlock-relay-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let lock = root.join("launch.lock");
    let socket = root.join("socket");
    let launches = Cell::new(0);
    let spawn = || {
        launches.set(launches.get() + 1);
        let socket = socket.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let listener = tokio::net::UnixListener::bind(socket).unwrap();
            for _ in 0..2 {
                listener.accept().await.unwrap();
            }
        });
        Ok(())
    };
    let (first, second) = tokio::join!(
        connect_or_launch(&lock, || tokio::net::UnixStream::connect(&socket), spawn),
        connect_or_launch(&lock, || tokio::net::UnixStream::connect(&socket), spawn),
    );
    assert!(first.is_ok() && second.is_ok());
    assert_eq!(launches.get(), 1);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn launch_desktop_starts_an_independent_executable_and_rejects_symlinks() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = std::env::temp_dir().join(format!(
        "fluxlock-launch-fixture-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let executable = root.join("fluxlock-desktop");
    std::fs::write(&executable, b"#!/bin/sh\nprintf started > \"$0.started\"\n").unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    let alias = root.join("alias");
    symlink(&executable, &alias).unwrap();
    assert!(launch_desktop(&alias).is_err());
    launch_desktop(&executable).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if std::fs::read(root.join("fluxlock-desktop.started"))
                .ok()
                .as_deref()
                == Some(b"started")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    std::fs::remove_dir_all(root).unwrap();
}


/// The first Native Messaging envelope alone may request connection without launch.
/// Strip this transport option before sending the ordinary Noise envelope.
pub(crate) fn first_envelope(data: &[u8]) -> io::Result<(Vec<u8>, bool)> {
    let mut value: serde_json::Value = serde_json::from_slice(data).map_err(io::Error::other)?;
    let object = value.as_object_mut().ok_or_else(|| io::Error::other("Invalid envelope"))?;
    let connect_only = match object.remove("connect_only") {
        None => false,
        Some(serde_json::Value::Bool(true)) => true,
        _ => return Err(io::Error::other("Invalid launch policy")),
    };
    if object.len() != 2 || object.get("version").and_then(|v| v.as_u64()) != Some(2)
        || !object.get("frame").is_some_and(|v| v.is_string()) {
        return Err(io::Error::other("Invalid envelope"));
    }
    Ok((serde_json::to_vec(&value).map_err(io::Error::other)?, connect_only))
}


#[cfg(test)]
#[test]
fn connect_only_is_stripped_only_from_the_first_envelope() {
    let (data, connect_only) = first_envelope(br#"{"version":2,"frame":"opaque","connect_only":true}"#).unwrap();
    assert!(connect_only);
    let decoded: serde_json::Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(decoded, serde_json::json!({"version":2,"frame":"opaque"}));
    assert!(!first_envelope(br#"{"version":2,"frame":"opaque"}"#).unwrap().1);
    assert!(first_envelope(br#"{"version":2,"frame":"opaque","connect_only":false}"#).is_err());
    assert!(first_envelope(br#"{"version":2,"frame":"opaque","connect_only":true,"command":"launch"}"#).is_err());
}
