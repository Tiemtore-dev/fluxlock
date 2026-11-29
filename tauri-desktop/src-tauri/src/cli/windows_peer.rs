//! Verify the token user of the OS-reported peer process before credentials pass.
use std::os::windows::io::AsRawHandle;
use windows::Win32::{
    Foundation::{CloseHandle, HANDLE},
    Security::{EqualSid, GetTokenInformation, TokenUser, PSID, TOKEN_QUERY, TOKEN_USER},
    System::{
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
struct User(Vec<usize>);
impl User {
    fn sid(&self) -> PSID {
        unsafe { (*(self.0.as_ptr().cast::<TOKEN_USER>())).User.Sid }
    }
}
fn user(process: HANDLE) -> Result<User, String> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }
        .map_err(|_| "Identité du processus inaccessible")?;
    let token = Handle(token);
    let mut size = 0;
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut size) };
    if size < std::mem::size_of::<TOKEN_USER>() as u32 || size > 1024 * 1024 {
        return Err("Jeton du processus invalide".into());
    }
    let mut buffer = vec![
        0usize;
        (size as usize + std::mem::size_of::<usize>() - 1)
            / std::mem::size_of::<usize>()
    ];
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            size,
            &mut size,
        )
    }
    .map_err(|_| "Identité du processus inaccessible")?;
    Ok(User(buffer))
}
fn verify(pid: u32) -> Result<(), String> {
    let process = Handle(
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .map_err(|_| "Processus du canal inaccessible")?,
    );
    let remote = user(process.0)?;
    let local = user(unsafe { GetCurrentProcess() })?;
    unsafe { EqualSid(remote.sid(), local.sid()) }
        .map_err(|_| "Autre utilisateur système refusé".into())
}
pub fn verify_server(
    pipe: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> Result<(), String> {
    let mut pid = 0;
    unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }
        .map_err(|_| "Serveur du canal inaccessible")?;
    verify(pid)
}
pub fn verify_client(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> Result<(), String> {
    let mut pid = 0;
    unsafe { GetNamedPipeClientProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }
        .map_err(|_| "Client du canal inaccessible")?;
    verify(pid)
}
