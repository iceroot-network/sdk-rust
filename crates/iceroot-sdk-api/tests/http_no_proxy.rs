//! A request goes to the relay the client was made for, never to a proxy the environment names.
//! This file holds one test because it sets environment variables, which are process-wide.

#![cfg(feature = "http")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use iceroot_sdk_api::{HttpClient, Relay};
use std::io::{Read, Write};
use std::net::TcpListener;

/// A server on a free loopback port that counts connections and answers each with a 404. It runs
/// on a thread of its own, so the test may block on a child process.
fn counting() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    std::thread::spawn(move || {
        while let Ok((mut socket, _)) = listener.accept() {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
            );
        }
    });
    (port, count)
}

/// Run by the test below in a child process whose environment names a proxy: one request to the
/// relay the environment variable `RELAY_PORT` names.
#[tokio::test(flavor = "current_thread")]
#[ignore = "run by the_environments_proxy_is_never_used in a child process"]
async fn the_child() {
    let port = std::env::var("RELAY_PORT").unwrap();
    let relay = Relay::parse(&format!("http://127.0.0.1:{port}/api")).unwrap();
    let client = HttpClient::new(vec![relay.clone()]).unwrap();
    let _ = client.network_list_v2(&relay).await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_environments_proxy_is_never_used() {
    let (relay_port, relay_seen) = counting();
    let (proxy_port, proxy_seen) = counting();
    let proxy = format!("http://127.0.0.1:{proxy_port}");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--ignored", "--exact", "the_child"])
        .env("RELAY_PORT", relay_port.to_string())
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        child.env(name, &proxy);
    }
    let output = child.output().unwrap();
    assert!(output.status.success(), "the child test ran");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    assert!(
        relay_seen.load(Ordering::SeqCst) >= 1,
        "the relay got the request"
    );
    assert_eq!(proxy_seen.load(Ordering::SeqCst), 0, "the proxy got none");
}
