//! Saved FTP passwords in Windows Credential Manager: generic credentials under `rustyfiles/ftp/`, never in the settings file.
//! The password is stored in the user's own credential vault, protected by Windows, and read back only for the same target.

use std::io;
use std::ptr;

use windows::Win32::Foundation::ERROR_NOT_FOUND;
use windows::Win32::Security::Credentials::{
    CRED_TYPE_GENERIC, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CredDeleteW, CredFree, CredReadW, CredWriteW,
};
use windows::core::{HRESULT, PCWSTR, PWSTR};

const PREFIX: &str = "rustyfiles/ftp/";
/// Windows' CRED_MAX_CREDENTIAL_BLOB_SIZE (5 * 512 bytes).
const MAX_PASSWORD_BYTES: usize = crate::ftp::MAX_REMEMBERED_PASSWORD;

/// The Credential Manager target name for an FTP connection (`user@host:port`).
fn credential_target(target: &str) -> String {
    format!("{PREFIX}{target}")
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn not_found(e: &windows::core::Error) -> bool {
    e.code() == HRESULT::from_win32(ERROR_NOT_FOUND.0)
}

fn win_err(e: windows::core::Error) -> io::Error {
    io::Error::other(e.to_string())
}

/// Saves `password` for `target` (as `ftp.rs`'s `FtpUrl::target` names it: `ftp://user@host:port`) in Windows Credential
/// Manager. The blob is zeroed on the stack after the call.
pub fn save_ftp_password(target: &str, password: &str) -> io::Result<()> {
    let mut key = wide(&credential_target(target));
    let mut user = wide(target);
    let mut blob = password.as_bytes().to_vec();
    if blob.len() > MAX_PASSWORD_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "password too long"));
    }
    let size = u32::try_from(blob.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "password too long"))?;
    let cred = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(key.as_mut_ptr()),
        CredentialBlobSize: size,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: PWSTR(user.as_mut_ptr()),
        ..Default::default()
    };
    let r = unsafe { CredWriteW(&cred, 0) };
    blob.fill(0);
    r.map_err(win_err)
}

/// The saved password for `target`, if one was remembered.
pub fn load_ftp_password(target: &str) -> io::Result<Option<String>> {
    let key = wide(&credential_target(target));
    let mut pcred: *mut CREDENTIALW = ptr::null_mut();
    match unsafe { CredReadW(PCWSTR(key.as_ptr()), CRED_TYPE_GENERIC, None, &mut pcred) } {
        Ok(()) => {}
        Err(e) if not_found(&e) => return Ok(None),
        Err(e) => return Err(win_err(e)),
    }
    if pcred.is_null() {
        return Ok(None);
    }
    // (the system owns `pcred` and its blob: read them, then free them)
    let result = unsafe {
        let cred = &*pcred;
        let bytes = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize).to_vec()
        };
        CredFree(pcred.cast());
        String::from_utf8(bytes)
    };
    result
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("stored credential is not text: {e}")))
}

/// Removes a remembered password for `target`; no saved one is not an error.
pub fn delete_ftp_password(target: &str) -> io::Result<()> {
    let key = wide(&credential_target(target));
    match unsafe { CredDeleteW(PCWSTR(key.as_ptr()), CRED_TYPE_GENERIC, None) } {
        Ok(()) => Ok(()),
        Err(e) if not_found(&e) => Ok(()),
        Err(e) => Err(win_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_lives_under_the_app_and_ftp_folder() {
        assert_eq!(credential_target("ftp://me@example.com:21"), "rustyfiles/ftp/ftp://me@example.com:21");
        assert_eq!(credential_target("ftps://anonymous@::1:2121"), "rustyfiles/ftp/ftps://anonymous@::1:2121");
    }

    #[test]
    fn wide_ends_in_a_zero() {
        let w = wide("ftp");
        assert_eq!(w.last(), Some(&0));
        assert_eq!(w[..3], [b'f' as u16, b't' as u16, b'p' as u16]);
    }
}
