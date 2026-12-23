//! Process hardening for the apps that hold an unlocked vault.

/// Keep secrets out of core dumps: no core file is written when the process crashes, and
/// other processes of the same user cannot attach a debugger (`PR_SET_DUMPABLE` also
/// blocks `ptrace` and makes `/proc/<pid>/mem` unreadable for them). Call it first thing
/// in `main`. Returns false when the kernel refused, which only weakens the protection.
pub fn disable_core_dumps() -> bool {
    #[cfg(target_os = "linux")]
    {
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain syscalls with valid arguments; they touch no Rust-managed memory.
        let limit = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } == 0;
        let dumpable = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0;
        limit && dumpable
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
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
}
