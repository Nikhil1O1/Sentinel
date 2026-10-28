//! Freezing and thawing a session's processes. On Unix this is SIGSTOP /
//! SIGCONT, which no process can catch or ignore; on Windows every thread of
//! the process is suspended / resumed. The OS reports accesses
//! after they happen, so a freeze stops what comes next, not the access that
//! triggered it.

#[derive(Debug, thiserror::Error)]
pub enum FreezeError {
    #[error("freezing processes is not supported on this platform yet")]
    Unsupported,
    #[error("no process could be signalled: {0}")]
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Stop,
    Continue,
    Kill,
}

/// Send `signal` to every pid. Succeeds if at least one process received it;
/// processes that already exited are skipped.
pub fn signal_all(pids: &[i32], signal: Signal) -> Result<usize, FreezeError> {
    if pids.is_empty() {
        return Ok(0);
    }
    let mut sent = 0;
    let mut errors = Vec::new();
    for &pid in pids {
        // Never signal init, a process group or ourselves.
        if pid <= 1 || pid == std::process::id() as i32 {
            continue;
        }
        match imp::signal(pid, signal) {
            Ok(()) => sent += 1,
            Err(e) => errors.push(format!("{pid}: {e}")),
        }
    }
    if sent == 0 && !errors.is_empty() {
        return Err(FreezeError::Failed(errors.join(", ")));
    }
    Ok(sent)
}

#[cfg(unix)]
mod imp {
    use super::Signal;

    pub fn signal(pid: i32, signal: Signal) -> Result<(), String> {
        let sig = match signal {
            Signal::Stop => libc::SIGSTOP,
            Signal::Continue => libc::SIGCONT,
            Signal::Kill => libc::SIGKILL,
        };
        // SAFETY: kill(2) has no memory-safety preconditions.
        if unsafe { libc::kill(pid, sig) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::Signal;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenThread, ResumeThread, SuspendThread, TerminateProcess, PROCESS_TERMINATE,
        THREAD_SUSPEND_RESUME,
    };

    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was returned by an Open*/Create* call.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn last_error() -> String {
        std::io::Error::last_os_error().to_string()
    }

    pub fn signal(pid: i32, signal: Signal) -> Result<(), String> {
        signal_twice(pid, signal)
    }

    fn signal_once(pid: i32, signal: Signal) -> Result<(), String> {
        if signal == Signal::Kill {
            // SAFETY: plain Win32 calls; handles are closed by `Handle`.
            unsafe {
                let process = OpenProcess(PROCESS_TERMINATE, 0, pid as u32);
                if process.is_null() {
                    return Err(last_error());
                }
                let process = Handle(process);
                return if TerminateProcess(process.0, 1) != 0 {
                    Ok(())
                } else {
                    Err(last_error())
                };
            }
        }
        // SAFETY: snapshot iteration per the ToolHelp documentation; every
        // handle is wrapped so it is closed.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(last_error());
            }
            let snapshot = Handle(snapshot);
            let mut entry: THREADENTRY32 = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut touched = 0;
            let mut ok = Thread32First(snapshot.0, &mut entry) != 0;
            while ok {
                if entry.th32OwnerProcessID == pid as u32 {
                    let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                    if !thread.is_null() {
                        let thread = Handle(thread);
                        let r = match signal {
                            Signal::Stop => SuspendThread(thread.0),
                            _ => ResumeThread(thread.0),
                        };
                        if r != u32::MAX {
                            touched += 1;
                        }
                    }
                }
                ok = Thread32Next(snapshot.0, &mut entry) != 0;
            }
            if touched > 0 {
                Ok(())
            } else {
                Err(format!("no threads of {pid} could be reached"))
            }
        }
    }

    /// Suspend twice: a thread started between the snapshot and the first
    /// pass is caught by the second. Resuming undoes both.
    pub fn signal_twice(pid: i32, signal: Signal) -> Result<(), String> {
        signal_once(pid, signal)?;
        if matches!(signal, Signal::Stop | Signal::Continue) {
            let _ = signal_once(pid, signal);
        }
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::Signal;

    pub fn signal(_pid: i32, _signal: Signal) -> Result<(), String> {
        Err(super::FreezeError::Unsupported.to_string())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn stop_continue_kill_a_child() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        assert_eq!(signal_all(&[pid], Signal::Stop).unwrap(), 1);
        assert_eq!(signal_all(&[pid], Signal::Continue).unwrap(), 1);
        assert_eq!(signal_all(&[pid], Signal::Kill).unwrap(), 1);
        child.wait().unwrap();
    }

    #[test]
    fn refuses_init_and_self() {
        assert_eq!(
            signal_all(&[1, std::process::id() as i32], Signal::Stop).unwrap(),
            0
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn suspend_resume_kill_a_child() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        assert_eq!(signal_all(&[pid], Signal::Stop).unwrap(), 1);
        assert_eq!(signal_all(&[pid], Signal::Continue).unwrap(), 1);
        assert_eq!(signal_all(&[pid], Signal::Kill).unwrap(), 1);
        child.wait().unwrap();
        assert!(signal_all(&[pid], Signal::Stop).is_err(), "gone");
    }
}
