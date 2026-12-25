//! The reqwest transport sending the calls of the v2 client to a scripted local server, with the
//! recorded fixtures of the v2 client as the answers: the request on the wire, the pinned chain,
//! the typed rate limit and the single wait the transport allows itself.

#![cfg(feature = "http")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iceroot_sdk_api::v2::{
    ChainMismatch, ChainPin, Error, ErrorCode, Hash32, Paging, Submission, Unchecked,
};
use iceroot_sdk_api::{
    Backoff, CheckedRelay, HttpClient, HttpOptions, RateLimit, Relay, V2SendError,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";

/// The text of a fixture file.
fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2");
    String::from_utf8(fs::read(path.join(name)).unwrap()).unwrap()
}

/// Serves the scripted answers in order, one per connection, and records each request (head and
/// body as received).
async fn server(answers: Vec<(u16, String)>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        for (status, body) in answers {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 8192];
            loop {
                let n = socket.read(&mut buffer).await.unwrap();
                request.extend_from_slice(&buffer[..n]);
                let text = String::from_utf8_lossy(&request).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if request.len() >= end + 4 + length || n == 0 {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&request).to_string());
            let answer = format!(
                "HTTP/1.1 {status} Answer\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(answer.as_bytes()).await.unwrap();
            socket.shutdown().await.ok();
        }
    });
    (url, seen)
}

/// A relay URL on which nothing listens, its port held by a socket that never listens.
fn dead_relay() -> (String, TcpSocket) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let url = format!("http://{}/api", socket.local_addr().unwrap());
    (url, socket)
}

fn options(retries: u32) -> HttpOptions {
    HttpOptions {
        timeout: Duration::from_secs(5),
        rate_limit: RateLimit::REFERENCE_DEFAULT,
        backoff: Backoff {
            initial: Duration::from_millis(10),
            max: Duration::from_millis(20),
            max_retries: retries,
        },
        ..HttpOptions::default()
    }
}

fn pin() -> ChainPin {
    ChainPin::new(
        Some(27668),
        Some(*Hash32::from_hex(GENESIS).unwrap().as_bytes()),
    )
    .unwrap()
}

fn unchecked() -> Unchecked {
    Unchecked::new(pin(), "iceroot-devnet").unwrap()
}

fn client(url: &str, retries: u32) -> (HttpClient, Relay) {
    let relay = Relay::parse(url).unwrap();
    (
        HttpClient::with_options(vec![relay.clone()], options(retries)).unwrap(),
        relay,
    )
}

/// The head of a recorded request and its body.
fn parts(request: &str) -> (&str, &str) {
    request.split_once("\r\n\r\n").unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn a_checked_relay_is_asked_and_then_read_as_a_post_of_the_json_body() {
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (200, fixture("network-status.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 0);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    assert_eq!(checked.api().hrp(), "tice");
    let status = client.send_v2(&checked, |api| api.status()).await.unwrap();
    assert_eq!(status.metadata.chain_id, 27668);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for (request, route) in seen
        .iter()
        .zip(["/api/network/configuration", "/api/network/status"])
    {
        let (head, body) = parts(request);
        assert!(
            head.starts_with(&format!("POST {route} HTTP/1.1")),
            "{head}"
        );
        let head = head.to_ascii_lowercase();
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(head.contains("accept: application/json"), "{head}");
        let sent: Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            sent,
            serde_json::from_str::<Value>(&fixture("request-common.json")).unwrap()
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_relay_of_another_chain_is_never_made_a_client() {
    for (answer, expected) in [
        (
            "network-configuration.other-genesis.answer.json",
            "genesis hash",
        ),
        (
            "network-configuration.other-chain-id.answer.json",
            "chain id",
        ),
        ("network-configuration.other-network.answer.json", "network"),
    ] {
        let (url, seen) = server(vec![(200, fixture(answer))]).await;
        let (client, relay) = client(&url, 0);
        let error = client.connect_v2(&relay, &unchecked()).await.unwrap_err();
        assert_eq!(error.code(), "WrongChain", "{answer}");
        let V2SendError::Answer(Error::WrongChain(mismatch)) = error else {
            panic!("{answer}: not a wrong chain");
        };
        let named = match mismatch {
            ChainMismatch::GenesisHash { .. } => "genesis hash",
            ChainMismatch::ChainId { .. } => "chain id",
            ChainMismatch::Network { .. } => "network",
            _ => "another reason",
        };
        assert_eq!(named, expected, "{answer}");
        // Nothing else was asked of the relay.
        assert_eq!(seen.lock().unwrap().len(), 1, "{answer}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_checked_client_holds_every_answer_to_the_pinned_chain_again() {
    let (url, _) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (200, fixture("network-status.other-genesis.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 0);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let error = client
        .send_v2(&checked, |api| api.status())
        .await
        .unwrap_err();
    assert_eq!(error.code(), "WrongChain");
}

#[tokio::test(flavor = "current_thread")]
async fn a_submission_goes_out_as_the_fixture_request_and_its_verdict_is_typed() {
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (200, fixture("transaction-submit.answer.json")),
        (422, fixture("transaction-submit.none-accepted.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 0);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let submissions = [
        Submission::signed(&[1, 2, 3, 4, 5]).unwrap(),
        Submission::signed(&[6, 7, 8, 9]).unwrap(),
    ];
    let verdict = client
        .send_v2(&checked, |api| api.submit(&submissions).unwrap())
        .await
        .unwrap();
    assert_eq!(verdict.accepted.len(), 1);
    assert_eq!(verdict.invalid.len(), 1);
    // The same call again: this time the node accepts none, with the status 422 that goes with it.
    let none = client
        .send_v2(&checked, |api| api.submit(&submissions).unwrap())
        .await
        .unwrap();
    assert!(none.accepted.is_empty());

    let seen = seen.lock().unwrap();
    let (head, body) = parts(&seen[1]);
    assert!(head.starts_with("POST /api/transaction/submit HTTP/1.1"));
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        serde_json::from_str::<Value>(&fixture("transaction-submit.request.json")).unwrap()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_node_error_is_returned_as_the_typed_value() {
    let (url, _) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (404, fixture("error-block-not-found.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 0);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let V2SendError::Answer(Error::Node(error)) = client
        .send_v2(&checked, |api| api.mempool(Paging::first()))
        .await
        .unwrap_err()
    else {
        panic!("not a node error");
    };
    assert_eq!(error.code, ErrorCode::BlockNotFound);
    assert_eq!(error.retriable, ErrorCode::BlockNotFound.retriable());
}

#[tokio::test(flavor = "current_thread")]
async fn a_rate_limit_is_waited_for_once_and_the_call_sent_again() {
    // The node names no wait: the client's own first wait (10 ms here) applies.
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (429, fixture("error-rate-limited-no-wait.answer.json")),
        (200, fixture("network-status.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 3);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let status = client.send_v2(&checked, |api| api.status()).await.unwrap();
    assert_eq!(status.metadata.round, 2);
    // The status route was asked twice, with the same body.
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_eq!(parts(&seen[1]), parts(&seen[2]));
}

#[tokio::test(flavor = "current_thread")]
async fn the_wait_the_node_names_is_kept() {
    // The stored rate-limit answer with one plain number edited in memory (the wait, 60 to 1
    // second): it carries no key, signature, proof, hash or encoded bytes.
    let one_second = fixture("rate-limited.answer.json")
        .replace("\"retry_after_seconds\": 60", "\"retry_after_seconds\": 1");
    assert!(one_second.contains("\"retry_after_seconds\": 1"));
    let (url, _) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (429, one_second),
        (200, fixture("network-status.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 3);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let started = Instant::now();
    client.send_v2(&checked, |api| api.status()).await.unwrap();
    assert!(started.elapsed() >= Duration::from_secs(1));
}

#[tokio::test(flavor = "current_thread")]
async fn a_second_rate_limit_is_the_error_with_the_wait_asked_for() {
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (429, fixture("error-rate-limited-no-wait.answer.json")),
        (429, fixture("error-rate-limited-no-wait.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 3);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let error = client
        .send_v2(&checked, |api| api.status())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        V2SendError::Answer(Error::RateLimited { retry_after: None })
    );
    assert_eq!(seen.lock().unwrap().len(), 3);
}

/// One client of two relays, both checked, with `rate_limit`.
async fn two_relays(
    first: Vec<(u16, String)>,
    second: Vec<(u16, String)>,
    rate_limit: RateLimit,
) -> (HttpClient, CheckedRelay, CheckedRelay) {
    let configuration = || (200, fixture("network-configuration.answer.json"));
    let (a, _) = server([vec![configuration()], first].concat()).await;
    let (b, _) = server([vec![configuration()], second].concat()).await;
    let (a, b) = (Relay::parse(&a).unwrap(), Relay::parse(&b).unwrap());
    let options = HttpOptions {
        rate_limit,
        ..options(3)
    };
    let client = HttpClient::with_options(vec![a.clone(), b.clone()], options).unwrap();
    let on_a = client.connect_v2(&a, &unchecked()).await.unwrap();
    let on_b = client.connect_v2(&b, &unchecked()).await.unwrap();
    (client, on_a, on_b)
}

#[tokio::test(flavor = "current_thread")]
async fn the_rate_limit_of_one_relay_does_not_hold_back_the_calls_to_another() {
    // The wait of the stored answer, edited in memory from 60 to 2 seconds.
    let limited = fixture("rate-limited.answer.json")
        .replace("\"retry_after_seconds\": 60", "\"retry_after_seconds\": 2");
    let status = || (200, fixture("network-status.answer.json"));
    let (client, on_a, on_b) = two_relays(
        vec![(429, limited), status()],
        vec![status()],
        RateLimit::REFERENCE_DEFAULT,
    )
    .await;
    let started = Instant::now();
    let to_a = async {
        client.send_v2(&on_a, |api| api.status()).await.unwrap();
        started.elapsed()
    };
    let to_b = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.send_v2(&on_b, |api| api.status()).await.unwrap();
        started.elapsed()
    };
    let (a, b) = tokio::join!(to_a, to_b);
    assert!(
        a >= Duration::from_secs(2),
        "the wait of A was cut to {a:?}"
    );
    assert!(b < Duration::from_millis(1_500), "B was held back to {b:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn each_relay_has_an_allowance_of_its_own() {
    let status = || (200, fixture("network-status.answer.json"));
    let limit = RateLimit {
        requests: 3,
        window: Duration::from_secs(2),
    };
    let (client, on_a, on_b) =
        two_relays(vec![status(), status(), status()], vec![status()], limit).await;
    let started = Instant::now();
    for _ in 0..2 {
        client.send_v2(&on_a, |api| api.status()).await.unwrap();
    }
    client.send_v2(&on_b, |api| api.status()).await.unwrap();
    let b = started.elapsed();
    assert!(
        b < Duration::from_secs(1),
        "B waited for A's allowance: {b:?}"
    );
    // The configuration and the two calls used up A's allowance.
    client.send_v2(&on_a, |api| api.status()).await.unwrap();
    let a = started.elapsed();
    assert!(
        a >= Duration::from_secs(1),
        "A's allowance was not kept: {a:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_wait_over_a_minute_is_not_waited_for() {
    // The stored rate-limit answer with one plain number edited in memory (the wait, 60 to 61
    // seconds, one over the longest the client keeps): it carries no key, signature, proof, hash
    // or encoded bytes.
    let long = fixture("rate-limited.answer.json")
        .replace("\"retry_after_seconds\": 60", "\"retry_after_seconds\": 61");
    assert!(long.contains("\"retry_after_seconds\": 61"));
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (429, long),
    ])
    .await;
    let (client, relay) = client(&url, 3);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let started = Instant::now();
    let error = client
        .send_v2(&checked, |api| api.status())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        V2SendError::Answer(Error::RateLimited {
            retry_after: Some(Duration::from_secs(61))
        })
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_client_that_allows_no_retry_does_not_wait() {
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (429, fixture("error-rate-limited-no-wait.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 0);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let error = client
        .send_v2(&checked, |api| api.status())
        .await
        .unwrap_err();
    assert_eq!(error.code(), "RateLimited");
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_relay_that_cannot_be_reached_is_a_transport_error() {
    let (dead, _held) = dead_relay();
    let (client, relay) = client(&dead, 0);
    let error = client.connect_v2(&relay, &unchecked()).await.unwrap_err();
    assert!(matches!(
        error,
        V2SendError::Transport(iceroot_sdk_api::ApiError::NodeUnavailable { .. })
    ));
    assert_eq!(error.code(), "NodeUnavailable");
}

#[tokio::test(flavor = "current_thread")]
async fn only_a_relay_of_the_client_is_sent_to() {
    let (url, _) = server(vec![]).await;
    let (client, _) = client(&url, 0);
    let other = Relay::parse("http://127.0.0.1:1/api").unwrap();
    let error = client
        .configuration_v2(&other, &unchecked())
        .await
        .unwrap_err();
    assert_eq!(error.code(), "InvalidRequest");
}

#[tokio::test(flavor = "current_thread")]
async fn a_call_goes_to_the_relay_that_was_checked_and_to_no_other() {
    // Two relays of one client; only A is checked. A call built from A's client is sent to A and
    // B's log stays empty; B, which was not checked, can only be asked for its network and its
    // configuration.
    let (url_a, seen_a) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (200, fixture("network-status.answer.json")),
    ])
    .await;
    let (url_b, seen_b) = server(vec![(200, fixture("network-list.answer.json"))]).await;
    let relay_a = Relay::parse(&url_a).unwrap();
    let relay_b = Relay::parse(&url_b).unwrap();
    let client =
        HttpClient::with_options(vec![relay_a.clone(), relay_b.clone()], options(0)).unwrap();
    let checked_a = client.connect_v2(&relay_a, &unchecked()).await.unwrap();
    assert_eq!(checked_a.relay(), &relay_a);
    client
        .send_v2(&checked_a, |api| api.status())
        .await
        .unwrap();
    assert_eq!(seen_a.lock().unwrap().len(), 2);
    assert!(seen_b.lock().unwrap().is_empty());

    // The one request B may be sent without a check: the name of its network.
    let list = client.network_list_v2(&relay_b).await.unwrap();
    assert_eq!(list.network_identifiers.len(), 1);
    assert_eq!(seen_b.lock().unwrap().len(), 1);

    // Any other route to B is refused before anything leaves the client.
    let call = checked_a.api().mempool(Paging::first());
    let error = client
        .exchange_v2_unchecked(&relay_b, call.request(), |response| call.decode(response))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "InvalidRequest");
    assert_eq!(seen_b.lock().unwrap().len(), 1);
    assert_eq!(seen_a.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_host_that_keeps_calls_in_another_form_gets_the_same_wait_and_sees_every_answer() {
    let (url, _) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (429, fixture("error-rate-limited-no-wait.answer.json")),
        (200, fixture("network-status.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 3);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let call = checked.api().status();
    let answers = Mutex::new(Vec::new());
    let tip = client
        .exchange_v2(&checked, call.request(), |response| {
            answers.lock().unwrap().push(response.status());
            call.decode(response)
                .map(|status| status.current_block_identifier.index)
        })
        .await
        .unwrap();
    assert_eq!(tip, 2);
    assert_eq!(*answers.lock().unwrap(), [429, 200]);
}

#[tokio::test(flavor = "current_thread")]
async fn the_extra_headers_are_sent_and_their_values_are_never_shown() {
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (200, fixture("network-status.answer.json")),
    ])
    .await;
    let secret = "Bearer s3cret-t0ken";
    let with_token = HttpOptions {
        headers: vec![("authorization".to_owned(), secret.to_owned())],
        ..options(0)
    };
    assert!(!format!("{with_token:?}").contains("s3cret"));
    let relay = Relay::parse(&url).unwrap();
    let client = HttpClient::with_options(vec![relay.clone()], with_token).unwrap();
    assert!(!format!("{client:?}").contains("s3cret"));
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    client.send_v2(&checked, |api| api.status()).await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for request in seen.iter() {
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer s3cret-t0ken")
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unconfigured_history_preserves_the_exact_request_bodies() {
    let capture = |n| {
        fixture(&format!("sealed-v1/unchanged-off/api-{n}"))
            .split_once('\n')
            .unwrap()
            .1
            .to_owned()
    };
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (200, capture(1)),
        (200, capture(7)),
        (200, capture(8)),
    ])
    .await;
    let (client, relay) = client(&url, 1);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let options = client.send_v2(&checked, |api| api.options()).await.unwrap();
    assert_eq!(options.history_versions, None);
    let at = iceroot_sdk_api::v2::PartialBlockIdentifier {
        index: Some(2),
        hash: None,
    };
    let block = client
        .send_v2(&checked, |api| api.block_with_history(at, true, Some(1)))
        .await
        .unwrap()
        .block;
    let tx = block.transactions[0].transaction_identifier.hash;
    let found = client
        .send_v2(&checked, |api| {
            api.block_transaction(block.block_identifier, tx, true)
        })
        .await
        .unwrap();
    assert_eq!(found.transaction, block.transactions[0]);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    let prefix = r#"{"network_identifier":{"blockchain":"iceroot","network":"iceroot-devnet"}"#;
    assert_eq!(parts(&seen[1]).1, format!("{prefix}}}"));
    assert_eq!(
        parts(&seen[2]).1,
        format!(r#"{prefix},"block_identifier":{{"index":2}},"include_raw":true}}"#)
    );
    assert_eq!(
        parts(&seen[3]).1,
        format!(
            r#"{prefix},"block_identifier":{{"index":2,"hash":"{}"}},"transaction_identifier":{{"hash":"{}"}},"include_raw":true}}"#,
            block.block_identifier.hash.to_hex(),
            tx.to_hex()
        )
    );
}

#[tokio::test(flavor = "current_thread")]
async fn history_refresh_is_scoped_to_the_server_and_unknown_field_clears_without_retry() {
    let (url, seen) = server(vec![
        (200, fixture("network-configuration.answer.json")),
        (
            400,
            fixture("sealed-v1/error-history-version-required.json"),
        ),
        (200, fixture("sealed-v1/options.history.relay.json")),
        (200, fixture("sealed-v1/block.sealed.json")),
        (200, fixture("sealed-v1/block-transaction.sealed.json")),
        (400, fixture("sealed-v1/error-unknown-field.json")),
        (200, fixture("block-two.answer.json")),
    ])
    .await;
    let (client, relay) = client(&url, 2);
    let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
    let at = iceroot_sdk_api::v2::PartialBlockIdentifier {
        index: Some(2),
        hash: None,
    };
    let block = client
        .send_v2(&checked, |api| api.block(at, true))
        .await
        .unwrap()
        .block;
    let tx = block.transactions[0].transaction_identifier.hash;
    let read = client
        .send_v2(&checked.clone(), |api| {
            api.block_transaction(block.block_identifier, tx, true)
        })
        .await
        .unwrap();
    assert_eq!(read.transaction, block.transactions[0]);
    let err = client
        .send_v2(&checked, |api| api.block(at, false))
        .await
        .unwrap_err();
    assert!(
        matches!(err, V2SendError::Answer(Error::Node(node)) if node.is_unknown_field() && node.field.as_deref() == Some("history_version"))
    );
    assert_eq!(checked.api().history_version(), None);
    client
        .send_v2(&checked, |api| api.block(at, false))
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 7);
    assert!(seen[2].starts_with("POST /api/network/options "));
    for (i, request) in seen.iter().enumerate() {
        let body: Value = serde_json::from_str(parts(request).1).unwrap();
        assert_eq!(
            body.get("history_version"),
            (3..=5).contains(&i).then_some(&Value::from(1))
        );
    }
    assert_eq!(
        parts(&seen[3]).1,
        parts(&seen[1]).1.replace(
            r#""include_raw":true"#,
            r#""include_raw":true,"history_version":1"#
        )
    );
}

#[tokio::test(flavor = "current_thread")]
async fn history_and_rate_limits_share_one_retry_and_other_refusals_are_terminal() {
    let required = (
        400,
        fixture("sealed-v1/error-history-version-required.json"),
    );
    let enabled = (200, fixture("sealed-v1/options.history.relay.json"));
    let disabled = (200, fixture("sealed-v1/options.unconfigured.relay.json"));
    let limited = (429, fixture("error-rate-limited-no-wait.answer.json"));
    for responses in [
        vec![required.clone(), enabled.clone(), required.clone()],
        vec![required.clone(), enabled.clone(), limited.clone()],
        vec![limited, required.clone()],
        vec![required, disabled],
        vec![(400, fixture("error-invalid-request.answer.json"))],
    ] {
        let count = 1 + responses.len();
        let mut script = vec![(200, fixture("network-configuration.answer.json"))];
        script.extend(responses);
        script.push((200, fixture("block-two.answer.json")));
        let (url, seen) = server(script).await;
        let (client, relay) = client(&url, 3);
        let checked = client.connect_v2(&relay, &unchecked()).await.unwrap();
        let err = client
            .send_v2(&checked, |api| api.block(Default::default(), false))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            V2SendError::Answer(Error::Node(_) | Error::RateLimited { .. })
        ));
        assert_eq!(seen.lock().unwrap().len(), count);
    }
}
