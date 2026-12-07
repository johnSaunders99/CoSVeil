//! Drain both output streams while feeding stdin. A missing EOF (including a
//! provider descendant retaining a pipe) must not keep the workstation busy forever.
use std::{
    io::{self, Read, Write},
    process::{Child, ExitStatus},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(super) const STDOUT_LIMIT: usize = 32 * 1024 * 1024;
const STDERR_LIMIT: usize = 64 * 1024;
const DEADLINE: Duration = Duration::from_secs(30 * 60);
const CLOSE_GRACE: Duration = Duration::from_secs(5);
type Bytes = Zeroizing<Vec<u8>>;

#[cfg(windows)]
mod interrupt {
    use super::*;
    use std::{
        ffi::c_void,
        os::windows::io::{AsHandle, AsRawHandle, OwnedHandle},
    };
    #[link(name = "kernel32")]
    extern "system" {
        fn CancelIoEx(file: *mut c_void, overlapped: *mut c_void) -> i32;
    }
    pub(super) struct Pipes {
        pub(super) stdin: Option<OwnedHandle>,
        stdout: OwnedHandle,
        stderr: OwnedHandle,
    }
    impl Pipes {
        pub(super) fn new(
            stdin: &impl AsHandle,
            stdout: &impl AsHandle,
            stderr: &impl AsHandle,
        ) -> io::Result<Self> {
            // try_clone_to_owned uses DuplicateHandle. These independent, non-inheritable
            // handles remain valid even if a worker has already closed its original.
            Ok(Self {
                stdin: Some(stdin.as_handle().try_clone_to_owned()?),
                stdout: stdout.as_handle().try_clone_to_owned()?,
                stderr: stderr.as_handle().try_clone_to_owned()?,
            })
        }
        pub(super) fn cancel(&self) {
            for h in self.stdin.iter().chain([&self.stdout, &self.stderr]) {
                // SAFETY: h pins this pipe. NULL selects all outstanding requests on
                // it, including Rust's overlapped reads/writes on other threads.
                // ERROR_NOT_FOUND just means none were pending at this instant.
                unsafe {
                    CancelIoEx(h.as_raw_handle(), std::ptr::null_mut());
                }
            }
        }
    }
}

#[cfg(unix)]
fn nonblocking(pipe: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    let fd = pipe.as_raw_fd();
    // SAFETY: F_GETFL (3) takes no argument, F_SETFL (4) takes an int.
    // Only the parent's pipe end is changed, never the child's peer.
    let flags = unsafe { fcntl(fd, 3) };
    if flags < 0 || unsafe { fcntl(fd, 4, flags | crate::unix_flags::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn retry<T>(stop: &AtomicBool, mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match f() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(8))
            }
            result => return result,
        }
    }
}
fn drain(
    mut pipe: impl Read,
    limit: usize,
    stop: &AtomicBool,
    overflow: &'static str,
) -> Result<Bytes, &'static str> {
    let mut bytes = Bytes::default();
    let mut buf = Zeroizing::new([0u8; 8192]);
    loop {
        let n =
            retry(stop, || pipe.read(&mut buf[..])).map_err(|_| "Could not read CLI output.")?;
        if n == 0 {
            return Ok(bytes);
        }
        if n > limit - bytes.len() {
            return Err(overflow);
        }
        bytes.extend_from_slice(&buf[..n]);
    }
}
fn feed(mut pipe: impl Write, mut input: &[u8], stop: &AtomicBool) -> Result<(), &'static str> {
    while !input.is_empty() {
        let n = retry(stop, || pipe.write(&input[..input.len().min(8192)]))
            .map_err(|_| "The CLI did not accept the complete input.")?;
        if n == 0 {
            return Err("The CLI closed its input early.");
        }
        input = &input[n..];
    }
    Ok(()) // drop stdin now, not after waiting for a receipt
}
fn reader<T>(
    tx: mpsc::Sender<Result<(), &'static str>>,
    task: impl FnOnce() -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    let result = task();
    if let Err(e) = &result {
        let _ = tx.send(Err(*e));
    }
    result
}
pub(super) struct Output {
    pub status: ExitStatus,
    pub stdout: Bytes,
    pub stderr: Bytes,
}
pub(super) fn capture(
    child: Child,
    input: &[u8],
    stdout_limit: usize,
) -> Result<Output, &'static str> {
    supervise(child, input, stdout_limit, STDERR_LIMIT, DEADLINE)
}
fn supervise(
    mut child: Child,
    input: &[u8],
    stdout_limit: usize,
    stderr_limit: usize,
    timeout: Duration,
) -> Result<Output, &'static str> {
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    #[cfg(windows)]
    let mut pipes = match interrupt::Pipes::new(&stdin, &stdout, &stderr) {
        Ok(pipes) => pipes,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Could not supervise the CLI pipes.");
        }
    };
    #[cfg(unix)]
    if nonblocking(&stdin)
        .and_then(|_| nonblocking(&stdout))
        .and_then(|_| nonblocking(&stderr))
        .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Could not supervise the CLI pipes.");
    }
    let (tx, rx) = mpsc::channel();
    let stop = AtomicBool::new(false);
    let stop = &stop;
    thread::scope(|s| {
        let a = tx.clone();
        let b = tx.clone();
        let writer = s.spawn(move || {
            let result = feed(stdin, input, stop);
            let _ = a.send(result);
            result
        });
        let output = s.spawn(move || {
            reader(b, || {
                drain(
                    stdout,
                    stdout_limit,
                    stop,
                    "CLI stdout exceeded the local output limit. Narrow the request.",
                )
            })
        });
        let errors = s.spawn(move || {
            reader(tx, || {
                drain(
                    stderr,
                    stderr_limit,
                    stop,
                    "CLI stderr exceeded the 64 KiB diagnostic limit.",
                )
            })
        });
        let mut deadline = Instant::now() + timeout;
        let mut failure = None;
        let mut status = None;
        loop {
            match rx.recv_timeout(Duration::from_millis(25)) {
                Ok(Ok(())) => {
                    // The writer dropped stdin. Drop our duplicate promptly too,
                    // otherwise a CLI waiting for EOF could never return its receipt.
                    #[cfg(windows)]
                    {
                        pipes.stdin.take();
                    }
                }
                Ok(Err(e)) => {
                    failure.get_or_insert(e);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) if status.is_none() => {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(_) => {}
            }
            if status.is_none() {
                match child.try_wait() {
                    Ok(Some(s)) => {
                        status = Some(s);
                        deadline = deadline.min(Instant::now() + CLOSE_GRACE);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        failure.get_or_insert("Could not wait for the CLI.");
                    }
                }
            }
            if Instant::now() >= deadline {
                failure.get_or_insert("The CLI did not finish or close its pipes in time.");
            }
            if failure.is_some() {
                if !stop.swap(true, Ordering::AcqRel) {
                    let _ = child.kill();
                    // Reap the direct child even if another process inherited a pipe.
                    if status.is_none() {
                        status = child.wait().ok();
                    }
                }
                #[cfg(windows)]
                pipes.cancel(); // repeat to cover an I/O submission racing the stop flag
            }
            if (status.is_some() || failure.is_some())
                && writer.is_finished()
                && output.is_finished()
                && errors.is_finished()
            {
                break;
            }
        }
        let sent = writer.join();
        let stdout = output.join();
        let stderr = errors.join();
        if let Some(e) = failure {
            return Err(e);
        }
        // A worker may have queued an error just before the last is_finished().
        sent.map_err(|_| "The CLI did not accept the complete input.")??;
        Ok(Output {
            status: status.ok_or("Missing CLI exit status.")?,
            stdout: stdout.map_err(|_| "Missing CLI output.")??,
            stderr: stderr.map_err(|_| "Missing CLI diagnostics.")??,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env,
        process::{Command, Stdio},
    };
    const FIXTURE: &str = "COSVEIL_TEST_PIPE_FIXTURE";
    const LARGE: usize = 256 * 1024;

    // A native test child, not a command interpreter. It intentionally writes
    // more than a pipeful before reading stdin, as a real CLI is free to do.
    #[test]
    fn native_pipe_fixture() {
        let Ok(mode) = env::var(FIXTURE) else { return };
        match mode.as_str() {
            "both" => {
                io::stdout().write_all(&vec![b'x'; LARGE]).unwrap();
                io::stderr().write_all(&[b'e'; 8192]).unwrap();
                let mut input = Vec::new();
                io::stdin().read_to_end(&mut input).unwrap();
                assert_eq!(input, vec![b'i'; LARGE]);
            }
            "stdout" => {
                io::stdout().write_all(&[b'x'; 4096]).unwrap();
            }
            "stderr" => {
                io::stderr().write_all(&[b'e'; 4096]).unwrap();
            }
            "hold" => thread::sleep(Duration::from_secs(10)),
            #[cfg(windows)]
            "leave-pipes-open" => inherited::spawn_holder(),
            #[cfg(windows)]
            "silent-holder" => thread::sleep(Duration::from_secs(30)), // backstop if the test harness itself exits
            _ => panic!("unknown test fixture"),
        }
    }
    fn fixture_command(mode: &str) -> Command {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "runner::pipes::tests::native_pipe_fixture",
                "--nocapture",
            ])
            .env(FIXTURE, mode);
        command
    }
    fn fixture(mode: &str) -> Child {
        fixture_command(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
    #[test]
    fn concurrent_pipes_accept_backpressure_and_refuse_either_overflow() {
        let cap = LARGE + 16 * 1024;
        let wait = Duration::from_secs(10);
        let result = supervise(fixture("both"), &vec![b'i'; LARGE], cap, 8192, wait).unwrap();
        assert!(result.status.success());
        assert_eq!(result.stderr.len(), 8192);
        assert!(result.stdout.len() >= LARGE);
        for (mode, out, err) in [("stdout", 2048, cap), ("stderr", cap, 2048)] {
            let e = supervise(fixture(mode), &[], out, err, wait)
                .err()
                .expect("overrun accepted");
            assert!(e.contains(mode) && e.contains("limit"));
        }
    }
    #[test]
    fn stalled_child_is_stopped_instead_of_waiting_forever() {
        let start = Instant::now();
        let out = supervise(
            fixture("hold"),
            &[],
            32 * 1024,
            8192,
            Duration::from_millis(180),
        );
        assert!(matches!(out, Err(e) if e.contains("in time")));
        assert!(start.elapsed() < Duration::from_secs(8));
    }

    #[cfg(windows)]
    mod inherited {
        use super::*;
        use std::{
            ffi::c_void,
            fs,
            os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
            path::PathBuf,
        };
        const SLOT: &str = "COSVEIL_TEST_HOLDER_SLOT";
        const OWNER: &str = "COSVEIL_TEST_HOLDER_OWNER";
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn OpenProcess(access: u32, inherit: i32, id: u32) -> *mut c_void;
            fn DuplicateHandle(
                src_process: *mut c_void,
                src: *mut c_void,
                dst_process: *mut c_void,
                dst: *mut *mut c_void,
                access: u32,
                inherit: i32,
                options: u32,
            ) -> i32;
            fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
            fn TerminateProcess(process: *mut c_void, code: u32) -> i32;
        }
        // Transfer the precise process handle, not a PID that could be recycled.
        // The direct fixture exits immediately; its parent owns cleanup from then on.
        fn transfer(holder: &Child) -> io::Result<()> {
            let slot = PathBuf::from(env::var_os(SLOT).unwrap());
            let owner: u32 = env::var(OWNER).unwrap().parse().unwrap();
            // SAFETY: our test parent supplied its PID and stays alive while receiving.
            let raw = unsafe { OpenProcess(0x40, 0, owner) }; // PROCESS_DUP_HANDLE
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let parent = unsafe { OwnedHandle::from_raw_handle(raw) };
            let mut remote = std::ptr::null_mut();
            // SAFETY: both processes and the source handle are live. The new handle is
            // valid in the parent only, with SYNCHRONIZE | PROCESS_TERMINATE access.
            if unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    holder.as_raw_handle(),
                    parent.as_raw_handle(),
                    &mut remote,
                    0x0010_0001,
                    0,
                    0,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            fs::write(slot, (remote as usize).to_string())
        }
        pub(super) fn spawn_holder() {
            let mut holder = fixture_command("silent-holder")
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            if let Err(e) = transfer(&holder) {
                let _ = holder.kill();
                let _ = holder.wait();
                panic!("could not transfer fixture process: {e}");
            }
        }
        struct Holder(OwnedHandle);
        impl Drop for Holder {
            fn drop(&mut self) {
                // SAFETY: this owned handle identifies only our synthetic grandchild.
                unsafe {
                    TerminateProcess(self.0.as_raw_handle(), 0);
                    assert_eq!(
                        WaitForSingleObject(self.0.as_raw_handle(), 5_000),
                        0,
                        "fixture did not exit"
                    );
                }
            }
        }
        #[test]
        fn exited_child_with_live_inherited_pipes_returns_at_close_grace() {
            let temp = tempfile::tempdir().unwrap();
            let slot = temp.path().join("holder");
            let mut child = fixture_command("leave-pipes-open")
                .env(SLOT, &slot)
                .env(OWNER, std::process::id().to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // try_wait (unlike wait) doesn't take stdin. The direct child is
            // already gone before supervision; killing it cannot unblock these readers.
            let setup = Instant::now();
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                assert!(
                    setup.elapsed() < Duration::from_secs(10),
                    "fixture startup timeout"
                );
                thread::sleep(Duration::from_millis(10));
            }
            let raw: usize = fs::read_to_string(slot).unwrap().parse().unwrap();
            // SAFETY: our completed fixture duplicated this handle into this test process.
            let holder = Holder(unsafe { OwnedHandle::from_raw_handle(raw as *mut c_void) });
            thread::scope(|s| {
                let start = Instant::now();
                let (tx, rx) = mpsc::channel();
                s.spawn(move || {
                    let _ = tx.send(capture(child, &[], STDOUT_LIMIT));
                });
                let result = rx.recv_timeout(CLOSE_GRACE + Duration::from_secs(4));
                let elapsed = start.elapsed();
                let still_open = unsafe { WaitForSingleObject(holder.0.as_raw_handle(), 0) } == 258; // WAIT_TIMEOUT
                drop(holder); // unblock even a regressed implementation before joining it
                assert!(still_open, "the holder exited before cancellation");
                assert!(
                    matches!(result, Ok(Err(e)) if e.contains("in time")),
                    "supervisor missed the pipe-close deadline"
                );
                assert!(elapsed >= CLOSE_GRACE);
            });
        }
    }
}
