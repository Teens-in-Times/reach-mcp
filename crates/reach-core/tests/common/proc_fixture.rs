//! Cross-platform binary-safe subprocess script builders and loopback synchronization gates.
//!
//! Avoids two classic Windows CI flakes:
//! 1. Text-mode stdout CRT `\n` -> `\r\n` translation (`msvcrt.setmode(fd, os.O_BINARY)` preamble).
//! 2. POSIX-only `select.select([0], ...)` on anonymous/named pipes (`PeekNamedPipe` on Windows).

use reach_core::types::ProcOpenArgs;
use serde_json::{Value, json};
use std::net::{Ipv4Addr, TcpListener, TcpStream};

/// Cross-platform Python interpreter binary name (`python` on Windows, `python3` on Unix).
pub fn python_bin() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

/// Out-of-band loopback TCP barrier so a child process whose `stdin` pipe is intentionally
/// saturated/stalled (e.g. `stdin_desynced` tests) can block with 0% CPU and zero `time.sleep`
/// races until the parent explicitly drops or signals the connection.
pub struct LoopbackGate {
    listener: TcpListener,
    port: u16,
    accepted: Option<TcpStream>,
}

impl LoopbackGate {
    pub fn bind() -> Self {
        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind LoopbackGate listener");
        let port = listener.local_addr().expect("LoopbackGate addr").port();
        Self {
            listener,
            port,
            accepted: None,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Accept the child's connection (proving the child reached the barrier) and hold it open.
    pub fn accept_and_hold(&mut self) {
        if self.accepted.is_none() {
            let (stream, _) = self.listener.accept().expect("accept LoopbackGate child");
            self.accepted = Some(stream);
        }
    }

    /// Release the child immediately by closing the held TCP socket (child `sock.recv(1)` sees `b""`).
    pub fn release(&mut self) {
        if self.accepted.is_none() {
            let (stream, _) = self.listener.accept().expect("accept LoopbackGate child");
            drop(stream);
        } else {
            self.accepted = None;
        }
    }
}

/// Builder for cross-platform binary-safe Python subprocess test scripts.
pub struct PythonProcBuilder {
    body: String,
}

impl Default for PythonProcBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PythonProcBuilder {
    pub fn new() -> Self {
        // Put fds 0, 1, 2 into O_BINARY on Windows so raw `os.write` / `os.read` never double `\r\n`
        // or stop on `0x1A` Ctrl-Z bytes.
        let preamble = concat!(
            "import os, socket, sys, time\n",
            "if os.name == 'nt':\n",
            "    import msvcrt\n",
            "    for _fd in (0, 1, 2):\n",
            "        try:\n",
            "            msvcrt.setmode(_fd, os.O_BINARY)\n",
            "        except OSError:\n",
            "            pass\n",
        );
        Self {
            body: preamble.to_owned(),
        }
    }

    /// Append a raw Python snippet line/block.
    pub fn raw_py(mut self, code: &str) -> Self {
        self.body.push_str(code);
        if !code.ends_with('\n') {
            self.body.push('\n');
        }
        self
    }

    /// Write exact raw bytes to fd `1` (stdout) without text-mode `\r\n` translation.
    pub fn write_stdout_bytes(mut self, bytes: &[u8]) -> Self {
        self.body
            .push_str(&format!("os.write(1, b\"{}\")\n", escape_py_bytes(bytes)));
        self
    }

    /// Write exact raw bytes to fd `2` (stderr) without text-mode `\r\n` translation.
    pub fn write_stderr_bytes(mut self, bytes: &[u8]) -> Self {
        self.body
            .push_str(&format!("os.write(2, b\"{}\")\n", escape_py_bytes(bytes)));
        self
    }

    /// Emit a readiness line (e.g. `"READY\n"`) on stdout.
    pub fn emit_ready(self, marker_line: &str) -> Self {
        let mut bytes = marker_line.as_bytes().to_vec();
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        self.write_stdout_bytes(&bytes)
    }

    /// Deterministically block until the parent sends a newline on `stdin` (or closes `stdin`).
    pub fn wait_stdin_fence(mut self) -> Self {
        self.body.push_str("_ = sys.stdin.buffer.readline()\n");
        self
    }

    /// Block forever until `stdin` hits EOF or the process is killed (`close: true`), zero `sleep`.
    pub fn park_until_stdin_eof(mut self) -> Self {
        self.body.push_str("while os.read(0, 4096): pass\n");
        self
    }

    /// Connect to `gate_port` on `127.0.0.1`, optionally emit `ready_marker` on stdout, and block
    /// until the parent closes the `LoopbackGate` connection (0% CPU, zero `time.sleep`, does not touch `stdin`).
    pub fn wait_loopback_gate(mut self, gate_port: u16, ready_marker: Option<&str>) -> Self {
        self.body.push_str(&format!(
            "_gate = socket.create_connection(('127.0.0.1', {gate_port}))\n"
        ));
        if let Some(marker) = ready_marker {
            let mut bytes = marker.as_bytes().to_vec();
            if !bytes.ends_with(b"\n") {
                bytes.push(b'\n');
            }
            self.body
                .push_str(&format!("os.write(1, b\"{}\")\n", escape_py_bytes(&bytes)));
        }
        self.body
            .push_str("while _gate.recv(16): pass\n_gate.close()\n");
        self
    }

    /// Cross-platform non-blocking drain of `stdin` pipe buffer (Win32 `PeekNamedPipe` on Windows,
    /// `select.select` on Unix) that prints `NO_EOF_DRAINED=<n>\n` if the pipe handle is still open
    /// or `GOT_UNEXPECTED_EOF=<n>\n` if the write side was closed.
    pub fn drain_and_check_pipe_open(mut self) -> Self {
        self.body.push_str(concat!(
            "_drained = 0\n",
            "if os.name == 'nt':\n",
            "    import ctypes, msvcrt\n",
            "    _k32 = ctypes.WinDLL('kernel32', use_last_error=True)\n",
            "    _h = ctypes.c_void_p(msvcrt.get_osfhandle(0))\n",
            "    _avail = ctypes.c_ulong(0)\n",
            "    while True:\n",
            "        _ok = _k32.PeekNamedPipe(_h, None, 0, None, ctypes.byref(_avail), None)\n",
            "        if not _ok:\n",
            "            _err = ctypes.get_last_error()\n",
            "            os.write(1, f'GOT_UNEXPECTED_EOF={_drained}_ERR={_err}\\n'.encode())\n",
            "            break\n",
            "        if _avail.value == 0:\n",
            "            os.write(1, f'NO_EOF_DRAINED={_drained}\\n'.encode())\n",
            "            break\n",
            "        _chunk = os.read(0, min(_avail.value, 65536))\n",
            "        if len(_chunk) == 0:\n",
            "            os.write(1, f'GOT_UNEXPECTED_EOF={_drained}\\n'.encode())\n",
            "            break\n",
            "        _drained += len(_chunk)\n",
            "else:\n",
            "    import select\n",
            "    while True:\n",
            "        _r, _, _ = select.select([0], [], [], 0.02)\n",
            "        if not _r:\n",
            "            os.write(1, f'NO_EOF_DRAINED={_drained}\\n'.encode())\n",
            "            break\n",
            "        _chunk = os.read(0, 65536)\n",
            "        if len(_chunk) == 0:\n",
            "            os.write(1, f'GOT_UNEXPECTED_EOF={_drained}\\n'.encode())\n",
            "            break\n",
            "        _drained += len(_chunk)\n",
        ));
        self
    }

    pub fn sleep_ms(mut self, ms: u64) -> Self {
        self.body
            .push_str(&format!("time.sleep({:.3})\n", ms as f64 / 1000.0));
        self
    }

    pub fn exit(mut self, code: i32) -> Self {
        self.body.push_str(&format!("sys.exit({code})\n"));
        self
    }

    pub fn script(&self) -> &str {
        &self.body
    }

    pub fn into_json_args(self, pty: bool) -> Value {
        json!({
            "argv": [python_bin(), "-u", "-c", self.body],
            "pty": pty,
        })
    }

    pub fn into_proc_open_args(self, pty: bool) -> ProcOpenArgs {
        serde_json::from_value(self.into_json_args(pty)).expect("valid ProcOpenArgs")
    }
}

/// Fast native line-echo-and-quit child command (`BYE:<line>`, exits 0 on `QUIT`) that exits
/// in <1ms without .NET CLR teardown overhead on Windows (`cmd.exe` vs `powershell.exe`).
pub fn fast_line_echo_quit_args() -> ProcOpenArgs {
    #[cfg(windows)]
    let v = json!({
        "argv": [
            "cmd.exe",
            "/d",
            "/s",
            "/q",
            "/v:on",
            "/c",
            "for /l %i in (1,0,2) do @(set l=& set /p l=& if not defined l (exit 0) else (echo BYE:!l!& if [!l!]==[QUIT] exit 0))"
        ],
        "pty": false,
    });
    #[cfg(not(windows))]
    let v = json!({
        "argv": [
            "sh",
            "-c",
            "while IFS= read -r l; do printf 'BYE:%s\\n' \"$l\"; if [ \"$l\" = QUIT ]; then exit 0; fi; done"
        ],
        "pty": false,
    });
    serde_json::from_value(v).expect("valid fast_line_echo_quit_args")
}

fn escape_py_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 4);
    for &b in bytes {
        match b {
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7E => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    s
}
