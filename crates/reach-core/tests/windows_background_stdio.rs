#![cfg(windows)]

use std::{
    io::Read,
    net::TcpListener,
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

struct StopGuard {
    bin: PathBuf,
    config: PathBuf,
}

impl Drop for StopGuard {
    fn drop(&mut self) {
        for _ in 0..10 {
            let ok = Command::new(&self.bin)
                .args(["--config"])
                .arg(&self.config)
                .arg("stop")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
    }
}

#[test]
fn serve_background_does_not_leak_piped_stdio_handles() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_reach"));
    let dir = tempfile::tempdir().expect("tempdir");
    let private_dir = dir.path().join("private");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("create workspace");

    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
        listener.local_addr().expect("local_addr").port()
    };
    let listen = format!("127.0.0.1:{port}");

    let init = Command::new(&bin)
        .args(["init", "--directory"])
        .arg(&private_dir)
        .args(["--cwd"])
        .arg(&workspace)
        .args(["--listen", &listen, "--no-admin"])
        .stdin(Stdio::null())
        .output()
        .expect("run reach init");
    assert!(
        init.status.success(),
        "reach init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let config = private_dir.join("config.json");
    let _guard = StopGuard {
        bin: bin.clone(),
        config: config.clone(),
    };

    let mut child = Command::new(&bin)
        .args(["--config"])
        .arg(&config)
        .args(["serve", "--background"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn reach serve --background");

    let mut stdout = child.stdout.take().expect("stdout pipe");
    let mut stderr = child.stderr.take().expect("stderr pipe");

    let (tx_out, rx_out) = mpsc::channel();
    let out_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout.read_to_end(&mut buf).map(|_| buf);
        let _ = tx_out.send(res);
    });
    let (tx_err, rx_err) = mpsc::channel();
    let err_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stderr.read_to_end(&mut buf).map(|_| buf);
        let _ = tx_err.send(res);
    });

    let status = child.wait().expect("wait for parent reach process");

    // Both piped streams must reach EOF promptly without waiting for `reach stop`.
    let out_bytes = rx_out
        .recv_timeout(Duration::from_secs(5))
        .expect("stdout pipe hung waiting for EOF (daemon leaked inherited stdio handle)")
        .expect("read stdout");
    let err_bytes = rx_err
        .recv_timeout(Duration::from_secs(5))
        .expect("stderr pipe hung waiting for EOF (daemon leaked inherited stdio handle)")
        .expect("read stderr");
    let _ = out_thread.join();
    let _ = err_thread.join();

    let out_text = String::from_utf8_lossy(&out_bytes);
    let err_text = String::from_utf8_lossy(&err_bytes);
    assert!(
        status.success(),
        "serve --background exited with {status}; stdout={out_text:?}, stderr={err_text:?}"
    );
    assert!(
        out_text.contains("Reach started in background") && out_text.contains("(listening)"),
        "unexpected stdout={out_text:?}, stderr={err_text:?}"
    );

    let stop = Command::new(&bin)
        .args(["--config"])
        .arg(&config)
        .arg("stop")
        .stdin(Stdio::null())
        .output()
        .expect("run reach stop");
    assert!(
        stop.status.success(),
        "reach stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
}
