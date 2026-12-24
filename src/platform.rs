use std::fs::File;
use std::io;
use std::path::Path;

#[cfg(not(windows))]
mod imp {
    use std::ffi::{CStr, CString};
    use std::fs::{self, DirBuilder, File, OpenOptions};
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    pub fn harden_process() {
        // SAFETY: prctl(PR_SET_DUMPABLE, 0, ...) and setrlimit(RLIMIT_CORE, 0) are
        // standard Linux syscalls with valid arguments.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            let lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &lim);
        }
    }

    pub fn home_dir() -> Option<String> {
        std::env::var("HOME")
            .ok()
            .filter(|h| !h.is_empty())
            .or_else(current_user_home)
    }

    fn current_user_home() -> Option<String> {
        // SAFETY: getuid and getpwuid_r are standard POSIX calls with properly sized buffer.
        unsafe {
            let uid = libc::getuid();
            let mut pwd = std::mem::zeroed::<libc::passwd>();
            let mut buf = vec![0u8; 4096];
            let mut res: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            );
            if rc == 0 && !res.is_null() && !pwd.pw_dir.is_null() {
                CStr::from_ptr(pwd.pw_dir).to_str().ok().map(str::to_string)
            } else {
                None
            }
        }
    }

    pub fn user_home(user: &str) -> Option<String> {
        let c_user = CString::new(user).ok()?;
        // SAFETY: getpwnam_r is a standard POSIX call with properly sized buffer.
        unsafe {
            let mut pwd = std::mem::zeroed::<libc::passwd>();
            let mut buf = vec![0u8; 4096];
            let mut res: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwnam_r(
                c_user.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            );
            if rc == 0 && !res.is_null() && !pwd.pw_dir.is_null() {
                CStr::from_ptr(pwd.pw_dir).to_str().ok().map(str::to_string)
            } else {
                None
            }
        }
    }

    pub fn local_app_data() -> Option<String> {
        None
    }

    pub fn create_private_dir(path: &Path) -> io::Result<()> {
        DirBuilder::new().mode(0o700).create(path)
    }

    pub fn create_private_file(path: &Path) -> io::Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::path::Path;

    use windows_sys::Win32::Foundation::S_OK;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags,
    };
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_LocalAppData, FOLDERID_Profile, SHGetKnownFolderPath,
    };
    use windows_sys::core::{GUID, PWSTR};

    pub fn harden_process() {
        // SAFETY: Win32 error-reporting configuration with valid flag constants.
        unsafe {
            let _ = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            let _ = WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
        }
    }

    fn known_folder_path(folder_id: &GUID) -> Option<String> {
        let mut raw: PWSTR = std::ptr::null_mut();
        // SAFETY: valid GUID pointer, null token (current user), out-pointer for PWSTR.
        let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, std::ptr::null_mut(), &mut raw) };
        if raw.is_null() {
            return None;
        }
        let res = if hr == S_OK {
            // SAFETY: SHGetKnownFolderPath returns a NUL-terminated UTF-16 string on S_OK.
            unsafe {
                let mut len = 0usize;
                while *raw.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(raw, len);
                String::from_utf16(slice).ok().filter(|s| !s.is_empty())
            }
        } else {
            None
        };
        // SAFETY: raw was allocated by SHGetKnownFolderPath and must always be freed.
        unsafe {
            CoTaskMemFree(raw.cast());
        }
        res
    }

    pub fn home_dir() -> Option<String> {
        std::env::var("USERPROFILE")
            .ok()
            .filter(|h| !h.is_empty())
            .or_else(|| known_folder_path(&FOLDERID_Profile))
    }

    pub fn user_home(_user: &str) -> Option<String> {
        None
    }

    pub fn local_app_data() -> Option<String> {
        known_folder_path(&FOLDERID_LocalAppData)
            .or_else(|| std::env::var("LOCALAPPDATA").ok().filter(|s| !s.is_empty()))
    }

    pub fn create_private_dir(path: &Path) -> io::Result<()> {
        fs::create_dir(path)
    }

    pub fn create_private_file(path: &Path) -> io::Result<File> {
        OpenOptions::new().write(true).create_new(true).open(path)
    }
}

/// Suppress crash dumps and error dialogs so keys and archive data are not written to disk.
pub fn harden_process() {
    imp::harden_process();
}

/// Return the current user's home directory, if known.
pub fn home_dir() -> Option<String> {
    imp::home_dir()
}

/// Return the named user's home directory (Unix only; `None` on Windows).
pub fn user_home(user: &str) -> Option<String> {
    imp::user_home(user)
}

/// Return the local AppData directory on Windows, or `None` on Linux.
pub fn local_app_data() -> Option<String> {
    imp::local_app_data()
}

/// Create a new directory restricted to the current user (0700 on Unix; inherited ACL on Windows).
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    imp::create_private_dir(path)
}

/// Create a new file restricted to the current user (0600 on Unix; inherited ACL on Windows).
pub fn create_private_file(path: &Path) -> io::Result<File> {
    imp::create_private_file(path)
}
