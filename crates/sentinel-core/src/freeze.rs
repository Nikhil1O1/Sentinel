//! Freezing and thawing a session's processes. On Unix this is SIGSTOP /
//! SIGCONT, which no process can catch or ignore. The OS reports accesses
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

#[cfg(not(unix))]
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
