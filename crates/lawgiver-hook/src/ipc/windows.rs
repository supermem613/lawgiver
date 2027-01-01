use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use lawgiver_cli::commands::hook::HookWorker;
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use tokio::time::Instant;
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_PIPE_BUSY, HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub(super) async fn serve(endpoint: &str, worker: &mut HookWorker) -> io::Result<()> {
    let user = UserSid::current()?;
    let (pipe, sid) = pipe_path(endpoint, &user)?;
    let mut server = create_pipe(&pipe, &sid)?;
    super::ready()?;
    loop {
        match server.connect().await {
            Ok(()) => {
                let _ = super::handle(&mut server, worker).await;
            }
            Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA as i32) => {}
            Err(err) => return Err(err),
        }
        server.disconnect()?;
    }
}

fn create_pipe(pipe: &str, sid: &str) -> io::Result<NamedPipeServer> {
    let descriptor = private_descriptor(sid)?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: `attributes` and its descriptor stay live until CreateNamedPipe copies them.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(1)
            .create_with_security_attributes_raw(pipe, std::ptr::from_mut(&mut attributes).cast())
    }
}

pub(super) async fn connect(endpoint: &str, deadline: Instant) -> io::Result<NamedPipeClient> {
    let user = UserSid::current()?;
    let (pipe, _) = pipe_path(endpoint, &user)?;
    let path = wide(&pipe);
    loop {
        // ClientOptions defaults to SECURITY_IDENTIFICATION, not impersonation.
        match ClientOptions::new().open(&pipe) {
            Ok(client) => {
                check_pipe_owner(client.as_raw_handle(), &user)?;
                return Ok(client);
            }
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let wait = remaining.as_millis().clamp(1, u128::from(u32::MAX)) as u32;
                // SAFETY: `path` is a NUL-terminated local pipe path that outlives this call.
                if unsafe { WaitNamedPipeW(path.as_ptr(), wait) } == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Err(err) => return Err(err),
        }
    }
}

fn pipe_path(endpoint: &str, user: &UserSid) -> io::Result<(String, String)> {
    if endpoint.is_empty()
        || !endpoint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(super::invalid(
            "Use a local pipe name containing only letters, digits, dots, underscores, or hyphens.",
        ));
    }
    let sid = user.to_text()?;
    Ok((format!(r"\\.\pipe\lawgiver-hook-{sid}-{endpoint}"), sid))
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(Some(0)).collect()
}

struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this pointer was allocated by a Win32 API that requires LocalFree.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn private_descriptor(sid: &str) -> io::Result<LocalMemory> {
    let sddl = wide(&format!("O:{sid}D:P(A;;GA;;;{sid})"));
    let mut descriptor = LocalMemory(null_mut());
    // SAFETY: `sddl` is NUL-terminated and the output pointer is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor.0,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(descriptor)
}

fn check_pipe_owner(pipe: HANDLE, user: &UserSid) -> io::Result<()> {
    let mut descriptor = LocalMemory(null_mut());
    let mut owner = null_mut();
    // SAFETY: `pipe` is a live client handle. The output pointers are writable.
    let status = unsafe {
        GetSecurityInfo(
            pipe,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor.0,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // SAFETY: the owner SID belongs to the live descriptor; `user` owns its SID buffer.
    if owner.is_null() || unsafe { EqualSid(owner, user.as_ptr()) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Wrong hook endpoint user.",
        ));
    }
    Ok(())
}

struct UserSid(Vec<usize>);

impl UserSid {
    fn current() -> io::Result<Self> {
        let mut token = null_mut();
        // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle. `token` is writable.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: OpenProcessToken returned an owned, live token handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let raw = token.as_raw_handle();
        let mut bytes = 0;
        // SAFETY: a null zero-length buffer requests the size of the TokenUser structure.
        let status = unsafe { GetTokenInformation(raw, TokenUser, null_mut(), 0, &mut bytes) };
        let err = io::Error::last_os_error();
        if status != 0 || err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err);
        }
        let mut storage = vec![0usize; (bytes as usize).div_ceil(std::mem::size_of::<usize>())];
        // SAFETY: `storage` is aligned for TOKEN_USER and has at least `bytes` writable bytes.
        if unsafe {
            GetTokenInformation(
                raw,
                TokenUser,
                storage.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(storage))
    }

    fn as_ptr(&self) -> PSID {
        // SAFETY: `current` initializes the aligned buffer as TOKEN_USER and its SID.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn to_text(&self) -> io::Result<String> {
        let mut sid = null_mut();
        // SAFETY: `self` provides a live SID and `sid` is a writable output pointer.
        if unsafe { ConvertSidToStringSidW(self.as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _storage = LocalMemory(sid.cast());
        // SAFETY: the API returned a NUL-terminated wide string, live until `_storage` drops.
        let text = unsafe {
            let len = (0..).take_while(|&i| *sid.add(i) != 0).count();
            std::slice::from_raw_parts(sid.cast_const(), len)
        };
        String::from_utf16(text).map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{GetAce, ACCESS_ALLOWED_ACE, DACL_SECURITY_INFORMATION};

    #[tokio::test(flavor = "current_thread")]
    async fn pipe_acl_grants_access_to_the_current_user_only() {
        let user = UserSid::current().unwrap();
        let (pipe, sid) = pipe_path(&format!("acl-test-{}", std::process::id()), &user).unwrap();
        let _server = create_pipe(&pipe, &sid).unwrap();
        let client = ClientOptions::new().open(&pipe).unwrap();
        check_pipe_owner(client.as_raw_handle(), &user).unwrap();
        let mut descriptor = LocalMemory(null_mut());
        let mut acl = null_mut();
        // SAFETY: the client handle is live and output pointers are writable.
        let status = unsafe {
            GetSecurityInfo(
                client.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor.0,
            )
        };
        assert_eq!(status, 0);
        assert!(!acl.is_null(), "a null DACL would grant everyone access");
        // SAFETY: successful GetSecurityInfo points into the live descriptor.
        assert_eq!(unsafe { (*acl).AceCount }, 1);
        let mut ace = null_mut();
        // SAFETY: the ACL has one entry and `ace` is writable.
        assert_ne!(unsafe { GetAce(acl, 0, &mut ace) }, 0);
        // SAFETY: GetAce returned the one live ACE, whose header is common to all ACE types.
        unsafe {
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            assert_eq!((*ace).Header.AceType, 0, "expected ACCESS_ALLOWED_ACE_TYPE");
            assert_ne!(
                EqualSid(
                    std::ptr::addr_of!((*ace).SidStart).cast_mut().cast(),
                    user.as_ptr()
                ),
                0
            );
        }
    }
}
