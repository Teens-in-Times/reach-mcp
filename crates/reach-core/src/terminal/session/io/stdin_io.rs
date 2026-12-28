// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Non-blocking / overlapped piped `stdin` writer with `10s` stall timeout and zero-EOF abort.
//!
//! Safety invariants:
//! - On Windows (`#[cfg(windows)]`), `write_all_handle_overlapped_timeout` allocates a dedicated
//!   manual-reset event (`CreateEventW(NULL, TRUE, FALSE, NULL)`) for `ov.hEvent` (**never**
//!   passing `hEvent == NULL` to `WriteFile` or `GetOverlappedResult(..., TRUE)`), writes in
//!   `8 KiB` chunks refreshing the stall deadline after each chunk, and on timeout/cancel/shutdown
//!   **always** executes `CancelIoEx(handle, &ov)` followed by a synchronous blocking
//!   `GetOverlappedResult(handle, &ov, &mut partial, TRUE)` drain (enforced by an RAII unwind
//!   guard) before stack `OVERLAPPED`, `io_event`, or slice memory can be released.
//! - On stall or write failure, the underlying pipe write handle/fd is **kept open** so the child
//!   process never receives a spurious `EOF` that could execute a half-written shell command.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

const STDIN_WRITE_CHUNK_BYTES: usize = 8 * 1024;

#[derive(Debug)]
pub(in crate::terminal::session) enum StdinFailureKind {
    StallTimeout,
    Cancelled,
    Io(io::Error),
}

#[derive(Debug)]
pub(in crate::terminal::session) struct StdinWriteFailure {
    pub(in crate::terminal::session) bytes_written: usize,
    pub(in crate::terminal::session) total: usize,
    pub(in crate::terminal::session) delivery_uncertain: bool,
    pub(in crate::terminal::session) kind: StdinFailureKind,
}

impl StdinWriteFailure {
    pub(in crate::terminal::session) fn should_desync_session(&self) -> bool {
        (self.bytes_written > 0 && self.bytes_written < self.total)
            || self.delivery_uncertain
            || matches!(self.kind, StdinFailureKind::StallTimeout)
    }
}

/// Per-session manual-reset shutdown signal used to abort in-flight piped `stdin` writes cleanly
/// when a session closes.
pub(in crate::terminal::session) struct StdinShutdownSignal {
    flag: AtomicBool,
    #[cfg(windows)]
    event: win_impl::WinEvent,
}

impl StdinShutdownSignal {
    pub(in crate::terminal::session) fn new() -> Self {
        Self {
            flag: AtomicBool::new(false),
            #[cfg(windows)]
            event: win_impl::WinEvent::new_manual_reset()
                .unwrap_or_else(|_| win_impl::WinEvent::null()),
        }
    }

    pub(in crate::terminal::session) fn signal(&self) {
        self.flag.store(true, Ordering::Release);
        #[cfg(windows)]
        self.event.set();
    }

    #[cfg_attr(windows, allow(dead_code))]
    pub(in crate::terminal::session) fn is_signaled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    #[cfg(windows)]
    pub(in crate::terminal::session) fn raw_event(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.event.raw()
    }
}

#[cfg(windows)]
mod win_impl {
    use super::{
        STDIN_WRITE_CHUNK_BYTES, StdinFailureKind, StdinShutdownSignal, StdinWriteFailure,
    };
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, HANDLE, INVALID_HANDLE_VALUE,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Storage::FileSystem::WriteFile,
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Threading::{
                CreateEventW, RegisterWaitForSingleObject, ResetEvent, SetEvent, UnregisterWaitEx,
                WT_EXECUTEONLYONCE, WaitForMultipleObjects, WaitForSingleObject,
            },
        },
    };

    pub(super) struct WinEvent(HANDLE);

    // SAFETY: Win32 event kernel `HANDLE`s are process-wide kernel object handles safe to share
    // and signal across threads.
    unsafe impl Send for WinEvent {}
    unsafe impl Sync for WinEvent {}

    impl WinEvent {
        pub(super) const fn null() -> Self {
            Self(std::ptr::null_mut())
        }

        pub(super) fn new_manual_reset() -> io::Result<Self> {
            // SAFETY: `CreateEventW` with null security/name creates an anonymous manual-reset
            // (`bManualReset = 1`), initially non-signaled (`bInitialState = 0`) event handle.
            let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(h))
        }

        pub(super) fn raw(&self) -> HANDLE {
            self.0
        }

        pub(super) fn set(&self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a live event handle owned by `self`.
                unsafe {
                    let _ = SetEvent(self.0);
                }
            }
        }

        pub(super) fn reset(&self) -> io::Result<()> {
            if self.0.is_null() {
                return Err(io::Error::other("null Win32 event handle"));
            }
            // SAFETY: `self.0` is a live manual-reset event handle owned by `self`.
            if unsafe { ResetEvent(self.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for WinEvent {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `CreateEventW` and is closed once here.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Unwind-safe guard ensuring an `ERROR_IO_PENDING` overlapped operation is cancelled and
    /// synchronously drained via `GetOverlappedResult(..., TRUE)` before `OVERLAPPED` or the
    /// backing byte slice leaves stack scope.
    struct PendingOverlappedDrainGuard {
        handle: HANDLE,
        ov: *mut OVERLAPPED,
        armed: bool,
    }

    impl PendingOverlappedDrainGuard {
        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for PendingOverlappedDrainGuard {
        fn drop(&mut self) {
            if self.armed {
                let mut dummy: u32 = 0;
                // SAFETY: `self.handle` is borrowed from the caller's live pipe `File`, and
                // `self.ov` points to a stack `OVERLAPPED` whose `hEvent` is a valid manual-reset
                // event created before this guard (and therefore dropped after this guard).
                unsafe {
                    let _ = CancelIoEx(self.handle, self.ov.cast());
                    let _ = GetOverlappedResult(self.handle, self.ov, &mut dummy, 1);
                }
            }
        }
    }

    struct SyncCancelWatchdog {
        wait_handle: HANDLE,
        slot: Arc<Mutex<Option<usize>>>,
    }

    unsafe extern "system" fn sync_cancel_callback(ctx: *mut std::ffi::c_void, _timed_out: bool) {
        // SAFETY: `ctx` is an `Arc::as_ptr` to `Mutex<Option<usize>>` kept alive until
        // `UnregisterWaitEx(..., INVALID_HANDLE_VALUE)` returns in `SyncCancelWatchdog::drop`.
        let slot = unsafe { &*(ctx as *const Mutex<Option<usize>>) };
        if let Ok(guard) = slot.lock()
            && let Some(raw) = *guard
        {
            unsafe {
                let _ = CancelIoEx(raw as HANDLE, std::ptr::null());
            }
        }
    }

    impl SyncCancelWatchdog {
        fn register(handle: HANDLE, wait_event: HANDLE, timeout_ms: u32) -> Option<Self> {
            if wait_event.is_null() {
                return None;
            }
            let slot = Arc::new(Mutex::new(Some(handle as usize)));
            let mut wait_handle: HANDLE = std::ptr::null_mut();
            let ctx = Arc::as_ptr(&slot) as *mut std::ffi::c_void;
            // SAFETY: `wait_event` is a valid manual-reset event; `slot` outlives the registered
            // wait because `Drop` calls `UnregisterWaitEx(..., INVALID_HANDLE_VALUE)`.
            let ok = unsafe {
                RegisterWaitForSingleObject(
                    &mut wait_handle,
                    wait_event,
                    Some(sync_cancel_callback),
                    ctx,
                    timeout_ms,
                    WT_EXECUTEONLYONCE,
                )
            };
            if ok == 0 {
                return None;
            }
            Some(Self { wait_handle, slot })
        }
    }

    impl Drop for SyncCancelWatchdog {
        fn drop(&mut self) {
            if let Ok(mut g) = self.slot.lock() {
                *g = None;
            }
            if !self.wait_handle.is_null() {
                // SAFETY: `INVALID_HANDLE_VALUE` makes `UnregisterWaitEx` block until any
                // in-flight callback execution finishes before `self.slot` is dropped.
                unsafe {
                    let _ = UnregisterWaitEx(self.wait_handle, INVALID_HANDLE_VALUE);
                }
            }
        }
    }

    /// Write `data` in `8 KiB` chunks using Win32 overlapped I/O with a per-chunk stall timeout.
    fn write_all_handle_overlapped_timeout(
        handle: HANDLE,
        data: &[u8],
        stall_timeout: Duration,
        cancel: &AtomicBool,
        shutdown_event: HANDLE,
    ) -> Result<(), StdinWriteFailure> {
        if data.is_empty() {
            return Ok(());
        }
        let io_event = WinEvent::new_manual_reset().map_err(|e| StdinWriteFailure {
            bytes_written: 0,
            total: data.len(),
            delivery_uncertain: false,
            kind: StdinFailureKind::Io(e),
        })?;
        debug_assert!(!io_event.raw().is_null(), "ov.hEvent must never be NULL");

        let mut written = 0usize;
        while written < data.len() {
            let shutdown_now = !shutdown_event.is_null()
                && unsafe { WaitForSingleObject(shutdown_event, 0) } == WAIT_OBJECT_0;
            if cancel.load(Ordering::Acquire) || shutdown_now {
                return Err(StdinWriteFailure {
                    bytes_written: written,
                    total: data.len(),
                    delivery_uncertain: false,
                    kind: StdinFailureKind::Cancelled,
                });
            }
            if let Err(e) = io_event.reset() {
                return Err(StdinWriteFailure {
                    bytes_written: written,
                    total: data.len(),
                    delivery_uncertain: false,
                    kind: StdinFailureKind::Io(e),
                });
            }

            let chunk_end = (written + STDIN_WRITE_CHUNK_BYTES).min(data.len());
            let chunk = &data[written..chunk_end];
            let chunk_len = chunk.len() as u32;
            let stall_deadline = Instant::now() + stall_timeout;
            let watchdog_ms =
                u32::try_from(stall_timeout.as_millis().clamp(1, u128::from(u32::MAX - 1)))
                    .unwrap_or(10_000);

            // Declare `ov` before `drain_guard` and `watchdog` so both guards drop first.
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = io_event.raw();
            let mut drain_guard = PendingOverlappedDrainGuard {
                handle,
                ov: &mut ov,
                armed: false,
            };
            let mut immediate: u32 = 0;
            let watchdog = SyncCancelWatchdog::register(handle, shutdown_event, watchdog_ms);

            // SAFETY: `chunk` is valid for `chunk_len` bytes, `ov` lives on the stack with a valid
            // manual-reset `ov.hEvent != NULL`, and `drain_guard` guarantees synchronous retirement.
            let ok =
                unsafe { WriteFile(handle, chunk.as_ptr(), chunk_len, &mut immediate, &mut ov) };
            drop(watchdog);

            if ok != 0 {
                let mut transferred: u32 = 0;
                // SAFETY: `WriteFile` completed synchronously; `bWait = 0` reads `ov.InternalHigh`.
                let ok_res = unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 0) };
                let step = if ok_res != 0 {
                    transferred as usize
                } else {
                    immediate as usize
                };
                if step == 0 {
                    return Err(StdinWriteFailure {
                        bytes_written: written,
                        total: data.len(),
                        delivery_uncertain: true,
                        kind: StdinFailureKind::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "WriteFile reported 0 bytes written",
                        )),
                    });
                }
                written += step;
                continue;
            }

            let err = io::Error::last_os_error();
            let raw_code = err.raw_os_error().unwrap_or(0) as u32;
            if raw_code != ERROR_IO_PENDING {
                let mut partial: u32 = 0;
                let _ = unsafe { GetOverlappedResult(handle, &ov, &mut partial, 0) };
                written += (partial as usize).min(chunk.len());
                if raw_code == ERROR_OPERATION_ABORTED {
                    let timed_out = Instant::now() >= stall_deadline;
                    return Err(StdinWriteFailure {
                        bytes_written: written,
                        total: data.len(),
                        delivery_uncertain: false,
                        kind: if timed_out {
                            StdinFailureKind::StallTimeout
                        } else {
                            StdinFailureKind::Cancelled
                        },
                    });
                }
                return Err(StdinWriteFailure {
                    bytes_written: written,
                    total: data.len(),
                    delivery_uncertain: true,
                    kind: StdinFailureKind::Io(err),
                });
            }

            // Overlapped write is in flight in the kernel: arm unwind-safe drain guard immediately.
            drain_guard.armed = true;
            let mut abort_kind: Option<StdinFailureKind> = None;
            loop {
                if cancel.load(Ordering::Acquire) {
                    abort_kind = Some(StdinFailureKind::Cancelled);
                    break;
                }
                let now = Instant::now();
                if now >= stall_deadline {
                    abort_kind = Some(StdinFailureKind::StallTimeout);
                    break;
                }
                let rem_ms = stall_deadline
                    .saturating_duration_since(now)
                    .as_millis()
                    .clamp(1, 25) as u32;
                let wait_rc = if !shutdown_event.is_null() {
                    let handles = [io_event.raw(), shutdown_event];
                    // SAFETY: Both `io_event` and `shutdown_event` are valid manual-reset events.
                    unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, rem_ms) }
                } else {
                    // SAFETY: `io_event` is a valid manual-reset event.
                    unsafe { WaitForSingleObject(io_event.raw(), rem_ms) }
                };
                if wait_rc == WAIT_OBJECT_0 {
                    break;
                }
                if !shutdown_event.is_null() && wait_rc == WAIT_OBJECT_0 + 1 {
                    abort_kind = Some(StdinFailureKind::Cancelled);
                    break;
                }
                if wait_rc != WAIT_TIMEOUT {
                    abort_kind = Some(StdinFailureKind::Io(io::Error::last_os_error()));
                    break;
                }
            }

            if let Some(reason) = abort_kind {
                // Wave 1 memory-safety rule: cancel this specific `OVERLAPPED` and synchronously
                // block in `GetOverlappedResult(..., TRUE)` until the kernel retires the IRP
                // BEFORE disarming `drain_guard` or dropping `ov`/`chunk`.
                unsafe {
                    let _ = CancelIoEx(handle, (&ov as *const OVERLAPPED).cast());
                }
                let mut partial: u32 = 0;
                // SAFETY: `ov.hEvent` is `io_event.raw() != NULL`, so `bWait = 1` waits strictly
                // on `io_event` (never on the file handle itself).
                let ok2 = unsafe { GetOverlappedResult(handle, &ov, &mut partial, 1) };
                let last_os = if ok2 != 0 {
                    0u32
                } else {
                    io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
                };
                drain_guard.disarm();
                let step = (partial as usize).min(chunk.len());
                written += step;
                let completed = ok2 != 0 && step == chunk.len();
                if completed && written == data.len() {
                    return Ok(());
                }
                if completed && !matches!(reason, StdinFailureKind::Cancelled) {
                    continue;
                }
                let delivery_uncertain = !completed && last_os != ERROR_OPERATION_ABORTED;
                return Err(StdinWriteFailure {
                    bytes_written: written,
                    total: data.len(),
                    delivery_uncertain,
                    kind: reason,
                });
            }

            let mut transferred: u32 = 0;
            // SAFETY: `io_event` signaled (`WAIT_OBJECT_0`); `bWait = 1` with `ov.hEvent != NULL`
            // finalizes completion and disarms `drain_guard`.
            let ok2 = unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 1) };
            let final_err = if ok2 != 0 {
                None
            } else {
                Some(io::Error::last_os_error())
            };
            drain_guard.disarm();
            let step = (transferred as usize).min(chunk.len());
            written += step;
            if let Some(e) = final_err {
                return Err(StdinWriteFailure {
                    bytes_written: written,
                    total: data.len(),
                    delivery_uncertain: true,
                    kind: StdinFailureKind::Io(e),
                });
            }
            if step == 0 {
                return Err(StdinWriteFailure {
                    bytes_written: written,
                    total: data.len(),
                    delivery_uncertain: true,
                    kind: StdinFailureKind::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Overlapped WriteFile transferred 0 bytes",
                    )),
                });
            }
        }
        Ok(())
    }

    pub(in crate::terminal::session) struct PipedStdinWriter {
        file: File,
    }

    impl PipedStdinWriter {
        pub(in crate::terminal::session) fn new(file: File) -> Self {
            Self { file }
        }

        pub(in crate::terminal::session) fn write_all_timeout(
            &mut self,
            data: &[u8],
            stall_timeout: Duration,
            cancel: &AtomicBool,
            shutdown: &StdinShutdownSignal,
        ) -> Result<(), StdinWriteFailure> {
            let raw: HANDLE = self.file.as_raw_handle().cast();
            write_all_handle_overlapped_timeout(
                raw,
                data,
                stall_timeout,
                cancel,
                shutdown.raw_event(),
            )
        }
    }
}

#[cfg(not(windows))]
mod unix_impl {
    use super::{
        STDIN_WRITE_CHUNK_BYTES, StdinFailureKind, StdinShutdownSignal, StdinWriteFailure,
    };
    use std::ffi::{c_int, c_short, c_void};
    use std::io;
    use std::os::unix::io::AsRawFd;
    use std::process::ChildStdin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const F_GETFL: c_int = 3;
    const F_SETFL: c_int = 4;
    const POLLOUT: c_short = 0x0004;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NONBLOCK: c_int = 0o4000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    const O_NONBLOCK: c_int = 0x0004;

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    type Nfds = std::ffi::c_ulong;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    type Nfds = std::ffi::c_uint;

    unsafe extern "C" {
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn poll(fds: *mut PollFd, nfds: Nfds, timeout: c_int) -> c_int;
    }

    pub(in crate::terminal::session) struct PipedStdinWriter {
        stdin: ChildStdin,
        nonblocking_ready: bool,
    }

    impl PipedStdinWriter {
        pub(in crate::terminal::session) fn new(stdin: ChildStdin) -> Self {
            Self {
                stdin,
                nonblocking_ready: false,
            }
        }

        fn ensure_nonblocking(&mut self) -> io::Result<()> {
            if self.nonblocking_ready {
                return Ok(());
            }
            let fd = self.stdin.as_raw_fd();
            if fd < 0 {
                return Err(io::Error::from_raw_os_error(9));
            }
            // SAFETY: `fd >= 0` is owned by `self.stdin` (parent's exclusive pipe write-end file
            // description; setting `O_NONBLOCK` here does not alter the child's read-end file
            // description).
            let flags = unsafe { fcntl(fd, F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if (flags & O_NONBLOCK) == 0 && unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
            self.nonblocking_ready = true;
            Ok(())
        }

        pub(in crate::terminal::session) fn write_all_timeout(
            &mut self,
            data: &[u8],
            stall_timeout: Duration,
            cancel: &AtomicBool,
            shutdown: &StdinShutdownSignal,
        ) -> Result<(), StdinWriteFailure> {
            if data.is_empty() {
                return Ok(());
            }
            if let Err(e) = self.ensure_nonblocking() {
                return Err(StdinWriteFailure {
                    bytes_written: 0,
                    total: data.len(),
                    delivery_uncertain: false,
                    kind: StdinFailureKind::Io(e),
                });
            }
            let fd = self.stdin.as_raw_fd();
            if fd < 0 {
                return Err(StdinWriteFailure {
                    bytes_written: 0,
                    total: data.len(),
                    delivery_uncertain: false,
                    kind: StdinFailureKind::Io(io::Error::from_raw_os_error(9)),
                });
            }
            let mut written = 0usize;
            let mut stall_deadline = Instant::now() + stall_timeout;

            while written < data.len() {
                if cancel.load(Ordering::Acquire) || shutdown.is_signaled() {
                    return Err(StdinWriteFailure {
                        bytes_written: written,
                        total: data.len(),
                        delivery_uncertain: false,
                        kind: StdinFailureKind::Cancelled,
                    });
                }
                let chunk_end = (written + STDIN_WRITE_CHUNK_BYTES).min(data.len());
                let slice = &data[written..chunk_end];
                // SAFETY: `fd` is valid and `slice` is readable for `slice.len()` bytes.
                let rc = unsafe { write(fd, slice.as_ptr().cast(), slice.len()) };
                if rc > 0 {
                    written += rc as usize;
                    stall_deadline = Instant::now() + stall_timeout;
                    continue;
                }
                if rc == 0 {
                    return Err(StdinWriteFailure {
                        bytes_written: written,
                        total: data.len(),
                        delivery_uncertain: true,
                        kind: StdinFailureKind::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "pipe write returned 0",
                        )),
                    });
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() != io::ErrorKind::WouldBlock {
                    return Err(StdinWriteFailure {
                        bytes_written: written,
                        total: data.len(),
                        delivery_uncertain: true,
                        kind: StdinFailureKind::Io(err),
                    });
                }

                // Pipe buffer is full (`EAGAIN` / `EWOULDBLOCK`): poll `POLLOUT` in <= 25ms slices
                // until writable, cancelled, shut down, or `stall_deadline` expires.
                loop {
                    if cancel.load(Ordering::Acquire) || shutdown.is_signaled() {
                        return Err(StdinWriteFailure {
                            bytes_written: written,
                            total: data.len(),
                            delivery_uncertain: false,
                            kind: StdinFailureKind::Cancelled,
                        });
                    }
                    let now = Instant::now();
                    if now >= stall_deadline {
                        return Err(StdinWriteFailure {
                            bytes_written: written,
                            total: data.len(),
                            delivery_uncertain: false,
                            kind: StdinFailureKind::StallTimeout,
                        });
                    }
                    let wait_ms = stall_deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .clamp(1, 25) as c_int;
                    let mut pfd = PollFd {
                        fd,
                        events: POLLOUT,
                        revents: 0,
                    };
                    // SAFETY: `pfd` is a single valid stack `PollFd` entry.
                    let prc = unsafe { poll(&mut pfd, 1, wait_ms) };
                    if prc > 0 {
                        break;
                    }
                    if prc < 0 {
                        let perr = io::Error::last_os_error();
                        if perr.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(StdinWriteFailure {
                            bytes_written: written,
                            total: data.len(),
                            delivery_uncertain: true,
                            kind: StdinFailureKind::Io(perr),
                        });
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(not(windows))]
pub(in crate::terminal::session) use unix_impl::PipedStdinWriter;
#[cfg(windows)]
pub(in crate::terminal::session) use win_impl::PipedStdinWriter;
