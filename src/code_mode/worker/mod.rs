//! Out-of-process V8 worker supervisor, lazy warm/reusable pool, and child entry point.
//!
//! Each Code Mode V8 cell runs in a fresh `v8::Isolate` inside a clean-environment `reach __v8-worker`
//! child process (on Windows: `DETACHED_PROCESS`, `KILL_ON_JOB_CLOSE` Job Object, `ActiveProcessLimit = 1`,
//! 384 MiB commit ceiling).
//!
//! Performance & memory model:
//! - Lazy pool (`min_idle = 0` at boot): consumes 0 MB until V8 is actually used, then keeps 1
//!   standby worker (bursting up to 4) and decays back to 0 after 120s of inactivity.
//! - Same-principal serial reuse: a worker that completes a cell cleanly destroys its `v8::Isolate`,
//!   pre-warms a fresh `v8::Isolate` + `helpers.js`, and returns to the pool tagged with its
//!   `owner: principal.id` (up to 32 cells / 5 min). Workers are NEVER shared across principals and
//!   are immediately terminated on JS error, OOM, panic, timeout, or explicit cancellation.
mod child;
mod pool;
mod protocol;

pub use child::run_worker;
pub(crate) use pool::{WorkerPool, spawn_worker};
pub(crate) use protocol::{ParentMsg, WriterCmd};

/// Hidden first CLI argument that starts a V8 worker before config/runtime init.
pub const WORKER_ARG: &str = "__v8-worker";

pub(super) const PROTOCOL_VERSION: u32 = 3;
pub(super) const MAX_IPC_FRAME_BYTES: usize = 24 * 1024 * 1024;
pub(super) const MAX_INIT_FRAME_BYTES: usize = 32 * 1024 * 1024;
pub(super) const PIPE_BUF_CAP: usize = 64 * 1024;
pub(super) const MAX_WORKER_REUSE_CELLS: usize = 32;

#[cfg(test)]
mod tests {
    use super::protocol::{
        ParentMsg, STATUS_BREAKPOINT, STATUS_NO_MEMORY, WorkerMsg, classify_worker_exit,
        read_frame_with_buf, write_frame_buf,
    };

    #[test]
    fn classify_worker_exit_prioritizes_oom_over_ipc_protocol_error() {
        let msg_bp = classify_worker_exit(Some(STATUS_BREAKPOINT), "", Some("truncated frame"));
        assert!(msg_bp.contains("memory limit"), "{msg_bp}");

        let msg_nm = classify_worker_exit(Some(STATUS_NO_MEMORY), "", Some("unexpected eof"));
        assert!(msg_nm.contains("memory limit"), "{msg_nm}");

        let msg_stderr = classify_worker_exit(
            Some(134),
            "FATAL ERROR: Reached heap limit Allocation failed",
            Some("broken pipe"),
        );
        assert!(msg_stderr.contains("memory limit"), "{msg_stderr}");

        let msg_proto = classify_worker_exit(Some(1), "normal stderr", Some("bad json"));
        assert!(msg_proto.contains("IPC protocol error"), "{msg_proto}");
    }

    #[test]
    fn worker_protocol_tags_execution_frames_with_cell_seq_and_scoped_terminate() {
        let mut wire = Vec::new();
        let mut buf = Vec::new();
        write_frame_buf(
            &mut wire,
            &mut buf,
            &WorkerMsg::OutputText {
                cell_seq: 42,
                text: "ok".into(),
            },
        )
        .expect("write OutputText");
        write_frame_buf(
            &mut wire,
            &mut buf,
            &WorkerMsg::Ready {
                protocol: super::PROTOCOL_VERSION,
                version: env!("CARGO_PKG_VERSION").into(),
            },
        )
        .expect("write Ready");

        let mut cursor = std::io::Cursor::new(wire);
        let mut rbuf = Vec::new();
        let (msg1, _) = read_frame_with_buf::<_, WorkerMsg>(&mut cursor, &mut rbuf, 1024)
            .expect("read 1")
            .expect("some 1");
        assert_eq!(msg1.cell_seq(), Some(42));
        let (msg2, _) = read_frame_with_buf::<_, WorkerMsg>(&mut cursor, &mut rbuf, 1024)
            .expect("read 2")
            .expect("some 2");
        assert_eq!(msg2.cell_seq(), None);

        let term_scoped = serde_json::to_string(&ParentMsg::Terminate { cell_seq: Some(99) })
            .expect("serialize scoped terminate");
        let parsed: ParentMsg = serde_json::from_str(&term_scoped).expect("deserialize");
        assert!(matches!(
            parsed,
            ParentMsg::Terminate { cell_seq: Some(99) }
        ));

        let term_global = serde_json::to_string(&ParentMsg::Terminate { cell_seq: None })
            .expect("serialize global terminate");
        let parsed_g: ParentMsg = serde_json::from_str(&term_global).expect("deserialize");
        assert!(matches!(parsed_g, ParentMsg::Terminate { cell_seq: None }));
    }
}
