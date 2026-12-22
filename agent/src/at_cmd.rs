use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::util::MutexExt;

const PORTS: &[&str] = &[
    "/dev/at_mdm0",
    "/dev/at_mdm1",
    "/dev/at_usb0",
    "/dev/smd7",
    "/dev/smd11",
];

/// A full sweep costs one 2 s timeout per existing-but-silent port, so on a
/// device with no responsive AT port it burns ~10 s. Throttle repeat sweeps.
const PROBE_BACKOFF: Duration = Duration::from_secs(60);

enum PortState {
    Unknown,
    Found(String),
    /// Nothing answered; don't sweep again before this instant.
    NotFound(Instant),
}

pub struct AtPort {
    state: Mutex<PortState>,
    lock: Mutex<()>,
}

impl AtPort {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(PortState::Unknown),
            lock: Mutex::new(()),
        }
    }

    pub fn detect(&self) -> Option<String> {
        {
            let state = self.state.safe_lock();
            match &*state {
                PortState::Found(port) => return Some(port.clone()),
                PortState::NotFound(until) if Instant::now() < *until => return None,
                _ => {}
            }
        }

        for &port in PORTS {
            if !std::path::Path::new(port).exists() {
                continue;
            }
            if raw_send(port, "AT", 2)
                .ok()
                .is_some_and(|r| r.contains("OK"))
            {
                *self.state.safe_lock() = PortState::Found(port.to_string());
                return Some(port.to_string());
            }
        }

        *self.state.safe_lock() = PortState::NotFound(Instant::now() + PROBE_BACKOFF);
        None
    }

    /// Detect while holding the port lock, so a probe can't open the tty
    /// underneath an in-flight `send()`.
    pub fn detect_serialized(&self) -> Option<String> {
        let _guard = self.lock.safe_lock();
        self.detect()
    }
}

/// Stops the reader thread when dropped. Without this, an early return between
/// spawning the reader and the explicit stop (e.g. a failed write) leaked a
/// thread that polled at 20 Hz forever, holding the tty fd open.
struct StopGuard(Arc<AtomicBool>);

impl Drop for StopGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn at_response_complete(buf: &str) -> bool {
    // Only consider complete CR/LF-terminated lines so substrings like "NOKIA" or a
    // partially received `+CME ERROR: <code>` never prematurely terminate the read.
    let complete_prefix = match buf.rfind(['\r', '\n']) {
        Some(idx) => &buf[..idx],
        None => return false,
    };
    complete_prefix.lines().any(|line| {
        let trimmed = line.trim();
        matches!(
            trimmed,
            "OK" | "ERROR" | "NO CARRIER" | "NO DIALTONE" | "BUSY"
        ) || trimmed.starts_with("+CME ERROR:")
            || trimmed.starts_with("+CMS ERROR:")
    })
}

fn raw_send(port_path: &str, command: &str, timeout_secs: u64) -> Result<String, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let rd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(port_path)
        .map_err(|e| format!("open read {port_path}: {e}"))?;

    let mut wr = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(port_path)
        .map_err(|e| format!("open write {port_path}: {e}"))?;

    let buffer: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let stop = Arc::new(AtomicBool::new(false));
    // Safety net for every exit path below, including the `?` on the write.
    let _stop_guard = StopGuard(Arc::clone(&stop));

    let buf_clone = buffer.clone();
    let stop_clone = stop.clone();
    let rd_fd = rd.as_raw_fd();
    std::thread::spawn(move || {
        let mut tmp = [0u8; 4096];
        let mut rd = rd;
        loop {
            if stop_clone.load(Ordering::Relaxed) {
                break;
            }
            let mut fds: [libc::pollfd; 1] = [libc::pollfd {
                fd: rd_fd,
                events: libc::POLLIN,
                revents: 0,
            }];
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 1, 50) };
            if n < 0 {
                break;
            }
            if n > 0 && (fds[0].revents & libc::POLLIN) != 0 {
                match rd.read(&mut tmp) {
                    Ok(0) => {}
                    Ok(n) => {
                        let s = String::from_utf8_lossy(&tmp[..n]);
                        let mut buf = buf_clone.lock().unwrap_or_else(|e| e.into_inner());
                        buf.push_str(&s);
                    }
                    Err(_) => {}
                }
            }
        }
    });

    std::thread::sleep(std::time::Duration::from_millis(50));
    // Discard any stale buffered modem output from a previously timed-out command before
    // writing the new command so `at_response_complete` cannot immediately match an old `OK`.
    buffer.lock().unwrap_or_else(|e| e.into_inner()).clear();

    let payload = format!("{command}\r\n");
    let mut written = 0usize;
    let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while written < payload.len() {
        match wr.write(&payload.as_bytes()[written..]) {
            Ok(0) => return Err("write: short write".into()),
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let Some(rem) = write_deadline.checked_duration_since(std::time::Instant::now())
                else {
                    return Err("write: timed out waiting for AT port".into());
                };
                let mut pfd = libc::pollfd {
                    fd: wr.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let wait_ms = rem.as_millis().min(50) as libc::c_int;
                // SAFETY: valid single pollfd on live `wr` fd.
                let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms.max(1)) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::Interrupted {
                        return Err(format!("write poll: {err}"));
                    }
                }
            }
            Err(e) => return Err(format!("write: {e}")),
        }
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.max(1));
    loop {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let buf = buffer.lock().unwrap_or_else(|e| e.into_inner());
        if at_response_complete(&buf) {
            break;
        }
        drop(buf);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    stop.store(true, Ordering::Relaxed);
    std::thread::sleep(std::time::Duration::from_millis(50));

    let response = buffer.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Ok(response)
}

/// Send an AT command and return the raw response text.
/// Serialized via mutex to prevent concurrent serial port access.
pub fn send(at_port: &AtPort, command: &str, timeout_secs: u64) -> Result<String, String> {
    let _guard = at_port.lock.safe_lock();
    let port = at_port.detect().ok_or("no serial port found")?;
    raw_send(&port, command, timeout_secs)
}
