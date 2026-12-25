//! Process hardening for the apps that hold an unlocked vault.

/// Keep secrets out of core dumps: no core file is written when the process crashes, and
/// other processes of the same user cannot attach a debugger (`PR_SET_DUMPABLE` also
/// blocks `ptrace` and makes `/proc/<pid>/mem` unreadable for them). Call it first thing
/// in `main`. Returns false when the kernel refused, which only weakens the protection.
///
/// On Windows a crash writes no dump and sends no report (see [`no_crash_reports`]). Other
/// processes of the same user can still read this one's memory there.
pub fn disable_core_dumps() -> bool {
    #[cfg(target_os = "linux")]
    {
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain syscalls with valid arguments; they touch no Rust-managed memory.
        let limit = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } == 0;
        let dumpable = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0;
        limit && dumpable
    }
    #[cfg(windows)]
    {
        no_crash_reports()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        false
    }
}

/// End this process at a crash without Windows Error Reporting, which would otherwise save a
/// memory dump and may send it to Microsoft. This also stops the dumps an administrator can
/// switch on for every program (`LocalDumps`), which [`exclude_from_reports`] does not.
/// Processes started from this one inherit the setting unless they are created with
/// `CREATE_DEFAULT_ERROR_MODE`. Lasts until the process ends.
#[cfg(windows)]
pub fn no_crash_reports() -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_NOGPFAULTERRORBOX, SetErrorMode};
    use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
    // SAFETY: these only set flags of this process.
    unsafe {
        SetErrorMode(GetErrorMode() | SEM_NOGPFAULTERRORBOX);
        // For the reports that do not start in this process: about a window that hangs.
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) >= 0
    }
}

/// End this process at an unhandled exception without Windows Error Reporting, whatever its
/// error mode is at that moment. [`no_crash_reports`] alone is not enough in a program with a
/// window: `GetFileVersionInfo` and `PathFileExists` replace the error mode of the whole process
/// for the time of the call, and Direct3D and the graphics drivers call them on their own threads.
/// A fail-fast (`RaiseFailFastException`, `__fastfail`) is no exception in this sense; there only
/// the error mode counts. Processes started from this one stay outside of the job this makes.
/// Lasts until the process ends.
#[cfg(windows)]
pub fn die_on_unhandled_exceptions() -> bool {
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    // SAFETY: `limits` is what this information class takes, with its size. The handle of the job
    // stays open until the process ends.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        !job.is_null()
            && SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size_of_val(&limits) as u32) != 0
            && AssignProcessToJobObject(job, GetCurrentProcess()) != 0
    }
}

/// Ask Windows Error Reporting to leave out programs with this one's file name, for this
/// user, or undo that. Windows also reports windows that hang, and [`no_crash_reports`] does
/// not cover those. **This stays** after the process ended, as a value in the registry key
/// `HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`.
#[cfg(windows)]
pub fn exclude_from_reports(exclude: bool) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::ErrorReporting::{WerAddExcludedApplication, WerRemoveExcludedApplication};
    let Ok(exe) = std::env::current_exe() else { return false };
    let Some(name) = exe.file_name() else { return false };
    let name: Vec<u16> = name.encode_wide().chain([0]).collect();
    // SAFETY: `name` ends with a zero and outlives the call; 0 means for this user only.
    unsafe { (if exclude { WerAddExcludedApplication(name.as_ptr(), 0) } else { WerRemoveExcludedApplication(name.as_ptr(), 0) }) >= 0 }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_os = "linux")]
    fn core_dumps_off() {
        // The setting is per process and harmless for the other tests (nothing in the
        // core reads the owner of /proc/self any more).
        assert!(super::disable_core_dumps());
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        assert_eq!(dumpable, 0);
    }

    #[test]
    #[cfg(windows)]
    fn crashes_are_not_reported() {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_NOGPFAULTERRORBOX};
        assert!(super::die_on_unhandled_exceptions());
        assert!(super::disable_core_dumps());
        assert_ne!(unsafe { GetErrorMode() } & SEM_NOGPFAULTERRORBOX, 0);
    }
}
