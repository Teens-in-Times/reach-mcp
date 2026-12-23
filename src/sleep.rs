//! Reference-counted active-task sleep inhibitor (leaf module with zero internal dependencies).
//!
//! On Windows, holds a `PowerRequestSystemRequired` power request while at least one
//! active job or `CodeMode` cell is running so the host does not suspend mid-task.
//! All Win32 failures are fail-open (logged once to stderr without interrupting work).
//!
//! Adapted from the Windows power-request lifecycle pattern in `openai/codex` (Apache-2.0).

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

#[cfg(windows)]
const POWER_REQUEST_CONTEXT_VERSION: u32 = 0;

trait SleepBackend: Send + Sync + 'static {
    type Token: Send + 'static;

    fn acquire(&self) -> Option<Self::Token>;
    fn release(&self, token: Self::Token);
}

struct InhibitorState<T> {
    count: usize,
    token: Option<T>,
}

struct ActiveSleepInhibitor<B: SleepBackend> {
    backend: B,
    state: Mutex<InhibitorState<B::Token>>,
}

impl<B: SleepBackend> ActiveSleepInhibitor<B> {
    fn new(backend: B) -> Self {
        Self {
            backend,
            state: Mutex::new(InhibitorState {
                count: 0,
                token: None,
            }),
        }
    }

    fn acquire_ref(&self) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.count == 0 {
            st.token = self.backend.acquire();
        }
        st.count = st.count.saturating_add(1);
    }

    fn release_ref(&self) {
        let token_to_release = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.count == 0 {
                return;
            }
            st.count -= 1;
            if st.count == 0 { st.token.take() } else { None }
        };
        if let Some(token) = token_to_release {
            self.backend.release(token);
        }
    }

    #[cfg(test)]
    fn active_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .count
    }
}

#[cfg(windows)]
struct OsSleepBackend;

#[cfg(windows)]
impl SleepBackend for OsSleepBackend {
    type Token = usize;

    fn acquire(&self) -> Option<Self::Token> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
            System::{
                Power::{PowerCreateRequest, PowerRequestSystemRequired, PowerSetRequest},
                Threading::{
                    POWER_REQUEST_CONTEXT_SIMPLE_STRING, REASON_CONTEXT, REASON_CONTEXT_0,
                },
            },
        };

        // Keep the UTF-16 buffer alive on the stack for the full duration of PowerCreateRequest.
        let mut reason: Vec<u16> = "Reach active task\0".encode_utf16().collect();
        let context = REASON_CONTEXT {
            Version: POWER_REQUEST_CONTEXT_VERSION,
            Flags: POWER_REQUEST_CONTEXT_SIMPLE_STRING,
            Reason: REASON_CONTEXT_0 {
                SimpleReasonString: reason.as_mut_ptr(),
            },
        };
        // SAFETY: `context` and the `reason` buffer it points to remain valid and live
        // across the synchronous `PowerCreateRequest` call.
        let handle = unsafe { PowerCreateRequest(&context) };
        drop(reason);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            eprintln!(
                "Warning: PowerCreateRequest failed (continuing without sleep inhibition): {}",
                std::io::Error::last_os_error()
            );
            return None;
        }
        // SAFETY: `handle` is a valid owned power request handle returned by `PowerCreateRequest`.
        let ok = unsafe { PowerSetRequest(handle, PowerRequestSystemRequired) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `handle` is owned and must be closed once on failure.
            unsafe {
                CloseHandle(handle);
            }
            eprintln!(
                "Warning: PowerSetRequest failed (continuing without sleep inhibition): {err}"
            );
            return None;
        }
        Some(handle as usize)
    }

    fn release(&self, token: Self::Token) {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, HANDLE},
            System::Power::{PowerClearRequest, PowerRequestSystemRequired},
        };

        let handle: HANDLE = token as HANDLE;
        // SAFETY: `handle` was acquired by `PowerCreateRequest` with `PowerSetRequest`
        // succeeded, and is released and closed exactly once when refcount hits zero.
        unsafe {
            if PowerClearRequest(handle, PowerRequestSystemRequired) == 0 {
                eprintln!(
                    "Warning: PowerClearRequest failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            CloseHandle(handle);
        }
    }
}

#[cfg(not(windows))]
struct OsSleepBackend;

#[cfg(not(windows))]
impl SleepBackend for OsSleepBackend {
    type Token = ();

    fn acquire(&self) -> Option<Self::Token> {
        Some(())
    }

    fn release(&self, _token: Self::Token) {}
}

type GlobalInhibitor = ActiveSleepInhibitor<OsSleepBackend>;

fn global_inhibitor() -> &'static Arc<GlobalInhibitor> {
    static GLOBAL: OnceLock<Arc<GlobalInhibitor>> = OnceLock::new();
    GLOBAL.get_or_init(|| Arc::new(ActiveSleepInhibitor::new(OsSleepBackend)))
}

/// RAII guard keeping the host awake while an active task or `CodeMode` cell runs.
pub(crate) struct SleepGuard {
    inhibitor: Arc<GlobalInhibitor>,
}

impl Drop for SleepGuard {
    fn drop(&mut self) {
        self.inhibitor.release_ref();
    }
}

/// Acquire a reference-counted sleep inhibition guard for the lifetime of an active task.
pub(crate) fn acquire() -> SleepGuard {
    let inhibitor = Arc::clone(global_inhibitor());
    inhibitor.acquire_ref();
    SleepGuard { inhibitor }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockBackend {
        acquires: AtomicUsize,
        releases: AtomicUsize,
        fail_next: AtomicBool,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                acquires: AtomicUsize::new(0),
                releases: AtomicUsize::new(0),
                fail_next: AtomicBool::new(false),
            }
        }
    }

    impl SleepBackend for Arc<MockBackend> {
        type Token = usize;

        fn acquire(&self) -> Option<Self::Token> {
            let n = self.acquires.fetch_add(1, Ordering::SeqCst) + 1;
            if self.fail_next.swap(false, Ordering::SeqCst) {
                None
            } else {
                Some(n)
            }
        }

        fn release(&self, _token: Self::Token) {
            self.releases.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn refcount_transitions_zero_one_two_one_zero() {
        let mock = Arc::new(MockBackend::new());
        let inhibitor = ActiveSleepInhibitor::new(Arc::clone(&mock));
        assert_eq!(inhibitor.active_count(), 0);
        assert_eq!(mock.acquires.load(Ordering::SeqCst), 0);

        inhibitor.acquire_ref();
        assert_eq!(inhibitor.active_count(), 1);
        assert_eq!(mock.acquires.load(Ordering::SeqCst), 1);
        assert_eq!(mock.releases.load(Ordering::SeqCst), 0);

        inhibitor.acquire_ref();
        assert_eq!(inhibitor.active_count(), 2);
        assert_eq!(mock.acquires.load(Ordering::SeqCst), 1);
        assert_eq!(mock.releases.load(Ordering::SeqCst), 0);

        inhibitor.release_ref();
        assert_eq!(inhibitor.active_count(), 1);
        assert_eq!(mock.releases.load(Ordering::SeqCst), 0);

        inhibitor.release_ref();
        assert_eq!(inhibitor.active_count(), 0);
        assert_eq!(mock.releases.load(Ordering::SeqCst), 1);

        // Second cycle re-acquires and releases cleanly.
        inhibitor.acquire_ref();
        assert_eq!(mock.acquires.load(Ordering::SeqCst), 2);
        inhibitor.release_ref();
        assert_eq!(mock.releases.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn backend_acquire_failure_is_fail_open_and_skips_release() {
        let mock = Arc::new(MockBackend::new());
        mock.fail_next.store(true, Ordering::SeqCst);
        let inhibitor = ActiveSleepInhibitor::new(Arc::clone(&mock));

        inhibitor.acquire_ref();
        assert_eq!(inhibitor.active_count(), 1);
        assert_eq!(mock.acquires.load(Ordering::SeqCst), 1);

        inhibitor.release_ref();
        assert_eq!(inhibitor.active_count(), 0);
        assert_eq!(mock.releases.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn concurrent_acquire_and_release_returns_to_zero() {
        let mock = Arc::new(MockBackend::new());
        let inhibitor = Arc::new(ActiveSleepInhibitor::new(Arc::clone(&mock)));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let inh = Arc::clone(&inhibitor);
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    inh.acquire_ref();
                    std::thread::yield_now();
                    inh.release_ref();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(inhibitor.active_count(), 0);
        assert_eq!(
            mock.acquires.load(Ordering::SeqCst),
            mock.releases.load(Ordering::SeqCst)
        );
        assert!(mock.acquires.load(Ordering::SeqCst) >= 1);
    }
}
