//! Join previews and declines do not create files or network connections.

use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Stdio};

#[test]
fn preview_and_decline_leave_no_files_or_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let token = "oneTimeSecret";
    let invite = format!(
        "pqpn://join?server={address}&peer={}&token={token}",
        "ab".repeat(32)
    );
    let dir = std::env::temp_dir().join(format!(
        "pqpn-declined-{}-{}",
        std::process::id(),
        address.port()
    ));

    let run = |args: &[&str], input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pqpn"))
            .arg("join")
            .args(args)
            .arg("--dir")
            .arg(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Fails if the command refuses its arguments before it reads.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    };

    let preview = run(&["--preview"], &format!("{invite}\n"));
    assert!(preview.status.success());
    let json: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(json["server"], address.to_string());
    assert_eq!(json["server_peer_id"], "ab".repeat(32));
    assert!(json["routing_scope"].is_null());
    assert!(!String::from_utf8_lossy(&preview.stdout).contains(token));
    assert_eq!(preview.stderr.len(), 0);

    let result = run(&[], &format!("{invite}\nno\n"));
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("join cancelled"));
    assert!(!stderr.contains(token));

    let refused = run(&[&invite], "yes\n");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("command line"), "{stderr}");
    assert!(!stderr.contains(token), "{stderr}");
    assert!(!dir.exists());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
