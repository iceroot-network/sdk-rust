//! The indexer's event stream through the bindings' handle: the request, the head of the
//! response, the chunks of the body in any cutting, the resumption of a dropped connection with
//! no gap and no duplicate, and the stream's own errors as values.
//!
//! `indexer-events.stream.txt` (ten events, event 3 is the specification's example frame, the
//! rest hand written from the specification's tables) is read whole, a byte at a time and in
//! other cuttings; the `hello` and `reset` events are written by the tests from the table of the
//! stream's events. Only recorded, well-formed frames are fed in: a refusal is shown by reading
//! a recorded stream at a position the client did not hold, never an edited frame.

// Tests may panic on a broken fixture: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use iceroot_sdk::Profile;
use iceroot_sdk_bindings::BindingError;
use iceroot_sdk_bindings::id::indexer::IndexerSession;
use iceroot_sdk_bindings::id::stream::IndexerStream;
use iceroot_sdk_bindings::profile;
use serde_json::{Value, json};

const GENESIS: &str = "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb";
const EPOCH: &str = "0123456789abcdef";
const OTHER_EPOCH: &str = "fedcba9876543210";

fn fixture(name: &str) -> String {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../iceroot-sdk-api/tests/fixtures/v2");
    std::fs::read_to_string(dir.join(name)).unwrap()
}

fn pinned() -> Profile {
    profile::from_json(
        &json!({
            "id": "id-devnet",
            "backend": "iceroot",
            "api": { "relays": ["http://127.0.0.1:4003/api"] },
            "chain": { "chainId": "27668", "genesisHash": GENESIS },
            "keyScheme": "slip10-mldsa65",
            "coinType": 1,
        })
        .to_string(),
    )
    .unwrap()
}

fn session() -> IndexerSession {
    let mut session = IndexerSession::new(&pinned(), "iceroot-devnet").unwrap();
    session
        .accept_configuration(
            200,
            "",
            fixture("network-configuration.answer.json").as_bytes(),
        )
        .unwrap();
    session
        .accept_status(200, "", fixture("indexer-status.answer.json").as_bytes())
        .unwrap();
    session.accept().unwrap();
    session
}

fn recorded() -> String {
    fixture("indexer-events.stream.txt")
}

fn blocks(recording: &str) -> Vec<String> {
    recording
        .split_inclusive("\n\n")
        .map(str::to_owned)
        .collect()
}

fn block_id(block: &str) -> Option<u64> {
    block
        .lines()
        .find_map(|line| line.strip_prefix("id: "))
        .map(|id| id.parse().unwrap())
}

fn from_event(first: u64) -> String {
    let all = blocks(&recorded());
    let start = all
        .iter()
        .position(|block| block_id(block) == Some(first))
        .unwrap();
    all[start..].concat()
}

fn through_event(last: u64) -> String {
    let all = blocks(&recorded());
    let end = all
        .iter()
        .position(|block| block_id(block) == Some(last))
        .unwrap();
    all[..=end].concat()
}

fn hello(epoch: &str, oldest: u64, newest: u64) -> String {
    format!(
        "event: hello\ndata: {{\"epoch\":\"{epoch}\",\"oldest_id\":{oldest},\"newest_id\":{newest}}}\n\n"
    )
}

fn reset(oldest: u64, newest: u64) -> String {
    format!("event: reset\ndata: {{\"oldest_id\":{oldest},\"newest_id\":{newest}}}\n\n")
}

fn fresh_connection() -> String {
    format!("{}{}", hello(EPOCH, 0, 0), recorded())
}

const STREAM_HEAD: &str = r#"[["Content-Type","text/event-stream"]]"#;

/// Opens the stream on a response of status 200 whose head is an event stream's.
fn open(stream: &mut IndexerStream) {
    stream.open(200, STREAM_HEAD, b"").unwrap();
}

/// Feeds `data` in chunks of `chunk` bytes (all at once when 0); stops at the first error.
fn feed(stream: &mut IndexerStream, data: &str, chunk: usize) -> (Vec<Value>, Option<Value>) {
    let mut outputs = Vec::new();
    let pieces: Vec<&[u8]> = if chunk == 0 {
        vec![data.as_bytes()]
    } else {
        data.as_bytes().chunks(chunk).collect()
    };
    for piece in pieces {
        let pushed: Value = serde_json::from_str(&stream.push(piece)).unwrap();
        outputs.extend(pushed["outputs"].as_array().unwrap().clone());
        if !pushed["error"].is_null() {
            return (outputs, Some(pushed["error"].clone()));
        }
    }
    (outputs, None)
}

fn events(outputs: &[Value]) -> Vec<&Value> {
    outputs
        .iter()
        .filter(|output| output["kind"] == "event")
        .collect()
}

fn ids(outputs: &[Value]) -> Vec<String> {
    events(outputs)
        .iter()
        .filter_map(|event| event["id"].as_str().map(str::to_owned))
        .collect()
}

fn numbers(range: std::ops::RangeInclusive<u64>) -> Vec<String> {
    range.map(|id| id.to_string()).collect()
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn fails<T: std::fmt::Debug>(result: Result<T, BindingError>) -> BindingError {
    result.unwrap_err()
}

// ---- the request ----

#[test]
fn a_first_connection_asks_for_the_newest_event_with_an_empty_epoch() {
    let stream = session().event_stream("").unwrap();
    let request = json_of(&stream.request());
    assert_eq!(request["method"], "GET");
    assert_eq!(request["path"], "/events");
    assert_eq!(request["query"], json!([["epoch", ""]]));
    assert_eq!(request["target"], "/events?epoch=");
    assert_eq!(
        request["headers"],
        json!([
            ["Accept", "text/event-stream"],
            ["Cache-Control", "no-cache"]
        ])
    );
    assert_eq!(
        json_of(&stream.cursor()),
        json!({ "lastId": null, "epoch": null })
    );
    // `{}` is a stream not yet opened as well.
    assert_eq!(
        session().event_stream("{}").unwrap().request(),
        stream.request()
    );
}

#[test]
fn a_resuming_connection_names_the_last_event_in_the_query_and_the_header() {
    let cursor = json!({ "lastId": "5", "epoch": EPOCH }).to_string();
    let stream = session().event_stream(&cursor).unwrap();
    let request = json_of(&stream.request());
    assert_eq!(request["target"], format!("/events?after=5&epoch={EPOCH}"));
    assert_eq!(request["query"], json!([["after", "5"], ["epoch", EPOCH]]));
    assert!(
        request["headers"]
            .as_array()
            .unwrap()
            .contains(&json!(["Last-Event-ID", "5"]))
    );
    // The id may be given as a number too; the cursor writes it as a decimal string.
    let by_number = session()
        .event_stream(&json!({ "lastId": 5, "epoch": EPOCH }).to_string())
        .unwrap();
    assert_eq!(by_number.request(), stream.request());
    assert_eq!(
        json_of(&stream.cursor()),
        json!({ "lastId": "5", "epoch": EPOCH })
    );
    // The largest exact number, and the next id as a string.
    let largest = session()
        .event_stream(r#"{"lastId":9007199254740991}"#)
        .unwrap();
    assert_eq!(
        json_of(&largest.cursor()),
        json!({ "lastId": "9007199254740991", "epoch": null })
    );
    let above = session()
        .event_stream(r#"{"lastId":"9007199254740993"}"#)
        .unwrap();
    assert_eq!(json_of(&above.cursor())["lastId"], "9007199254740993");
    // No epoch is held yet: the id alone resumes.
    let alone = session().event_stream(r#"{"lastId":"0"}"#).unwrap();
    assert_eq!(
        json_of(&alone.request())["target"],
        "/events?after=0&epoch="
    );
}

#[test]
fn a_cursor_names_a_position_the_indexer_could_hold_and_nothing_else() {
    let session = session();
    for cursor in [
        r#"{"lastId":"x"}"#,
        r#"{"lastId":"01"}"#,
        r#"{"lastId":"-1"}"#,
        r#"{"lastId":"18446744073709551615"}"#,
        // A number above 2^53 - 1 has lost digits before it got here: it must be a string.
        r#"{"lastId":9007199254740993}"#,
        r#"{"lastId":1.5}"#,
        r#"{"lastId":"5","epoch":"0123"}"#,
        r#"{"lastId":"5","epoch":"0123456789ABCDEF"}"#,
        // An epoch without a position.
        r#"{"epoch":"0123456789abcdef"}"#,
        r#"{"lastId":"5","extra":1}"#,
        "[]",
        "nonsense",
    ] {
        assert_eq!(
            fails(session.event_stream(cursor)).code(),
            "InvalidArgument",
            "{cursor}"
        );
    }
}

// ---- the head of the response ----

#[test]
fn the_head_of_the_response_must_be_an_event_stream() {
    let session = session();
    let mut stream = session.event_stream("").unwrap();
    stream
        .open(
            200,
            r#"[["Content-Type","text/event-stream; charset=utf-8"]]"#,
            b"",
        )
        .unwrap();
    // Anything else on a 200 is not used, and the body is not read.
    for headers in ["", r#"[["Content-Type","application/json"]]"#] {
        let mut stream = session.event_stream("").unwrap();
        let error = fails(stream.open(200, headers, b"{}"));
        assert_eq!(error.code(), "BadResponse", "{headers}");
        let (outputs, error) = feed(&mut stream, &fresh_connection(), 0);
        assert!(outputs.is_empty());
        assert_eq!(error.unwrap()["details"]["problem"], "not-opened");
    }
}

#[test]
fn a_refusal_of_the_route_is_the_nodes_error_and_a_wait_is_advice() {
    let session = session();
    let mut stream = session.event_stream("").unwrap();
    let error = fails(stream.open(
        400,
        "",
        fixture("indexer-events.invalid-epoch.answer.json").as_bytes(),
    ));
    assert_eq!(error.code(), "Node");
    assert_eq!(error.details()["code"], 1000);
    assert_eq!(error.details()["refusal"], "bad_hex");
    assert_eq!(error.details()["field"], "epoch");

    let mut stream = session.event_stream("").unwrap();
    let error = fails(stream.open(
        503,
        r#"[["Retry-After","12"]]"#,
        fixture("indexer-events.unavailable.answer.json").as_bytes(),
    ));
    assert_eq!(error.code(), "Node");
    assert_eq!(error.details()["retriable"], true);
    // The wait the indexer named is a value for the host to decide on.
    assert_eq!(json_of(&stream.reconnect())["delayMs"], 12_000);

    let mut stream = session.event_stream("").unwrap();
    let error = fails(stream.open(429, r#"[["Retry-After","7"]]"#, b""));
    assert_eq!(error.code(), "RateLimited");
    assert_eq!(error.details()["retryAfterSeconds"], 7);
    assert_eq!(json_of(&stream.reconnect())["delayMs"], 7_000);
    assert_eq!(
        json_of(&stream.error().unwrap())["details"]["problem"],
        "not-opened"
    );
}

// ---- the chunks ----

#[test]
fn every_recorded_event_comes_out_typed_with_its_data_unchanged() {
    let mut stream = session().event_stream("").unwrap();
    open(&mut stream);
    let (outputs, error) = feed(&mut stream, &fresh_connection(), 0);
    assert_eq!(error, None);
    let listed: Vec<(Option<String>, String)> = events(&outputs)
        .iter()
        .map(|event| {
            (
                event["id"].as_str().map(str::to_owned),
                event["name"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let mut expected = vec![(None, "hello".to_owned())];
    for (id, name) in (1..=10).zip([
        "block.applied",
        "transaction.applied",
        "block.applied",
        "block.applied",
        "transaction.applied",
        "transaction.reverted",
        "block.reverted",
        "block.applied",
        "block.finalized",
        "peer.seen",
    ]) {
        expected.push((Some(id.to_string()), name.to_owned()));
    }
    assert_eq!(listed, expected);
    // The data is the node's JSON; an unknown event's data is its text.
    let hello = events(&outputs)[0];
    assert_eq!(
        hello["data"],
        json!({ "epoch": EPOCH, "oldest_id": 0, "newest_id": 0 })
    );
    let third = events(&outputs)[3];
    assert_eq!(third["data"]["block_identifier"]["index"], 2);
    assert_eq!(third["data"]["timestamp"], 1_767_225_608_000_u64);
    assert_eq!(third["data"]["number_of_transactions"], 0);
    let transaction = events(&outputs)[2];
    assert_eq!(transaction["data"]["type_name"], "GENESIS_ISSUE");
    assert_eq!(transaction["data"]["position"], 0);
    let unknown = events(&outputs)[10];
    assert_eq!(unknown["data"], json!(r#"{"count":1}"#));
    // The keepalive comment of the recording is an output of its own, in its place.
    assert_eq!(
        outputs
            .iter()
            .filter(|output| output["kind"] == "keepalive")
            .count(),
        1
    );
    // The recording ends at event 10, with the reconnection time the indexer named.
    let cursor = json_of(&stream.cursor());
    assert_eq!(cursor, json!({ "lastId": "10", "epoch": EPOCH }));
    let advice = json_of(&stream.reconnect());
    assert_eq!(advice["delayMs"], 5000);
    assert_eq!(advice["cursor"], cursor);
    assert_eq!(
        advice["request"]["target"],
        format!("/events?after=10&epoch={EPOCH}")
    );
}

#[test]
fn the_result_does_not_depend_on_how_the_bytes_were_cut() {
    let all = fresh_connection();
    let mut whole = session().event_stream("").unwrap();
    let (reference, error) = feed(&mut whole, &all, 0);
    assert_eq!(error, None);
    for chunk in [1usize, 2, 3, 7, 17, 64, 1000] {
        let mut stream = session().event_stream("").unwrap();
        let (outputs, error) = feed(&mut stream, &all, chunk);
        assert_eq!(error, None, "{chunk}");
        assert_eq!(outputs, reference, "{chunk}");
        assert_eq!(stream.cursor(), whole.cursor(), "{chunk}");
    }
    // Two chunks, cut at every position of the first events.
    let head: String = all.chars().take(1500).collect();
    for at in 0..=head.len() {
        let mut stream = session().event_stream("").unwrap();
        let first = json_of(&stream.push(head.as_bytes()[..at].as_ref()));
        let second = json_of(&stream.push(head.as_bytes()[at..].as_ref()));
        let mut joined = first["outputs"].as_array().unwrap().clone();
        joined.extend(second["outputs"].as_array().unwrap().clone());
        let mut once = session().event_stream("").unwrap();
        let reference = json_of(&once.push(head.as_bytes()));
        assert_eq!(&joined, reference["outputs"].as_array().unwrap(), "{at}");
        assert!(first["error"].is_null() && second["error"].is_null());
    }
}

// ---- resumption ----

#[test]
fn a_resumed_stream_continues_with_no_gap_and_no_duplicate() {
    let session = session();
    let mut whole = session.event_stream("").unwrap();
    let (all, error) = feed(&mut whole, &fresh_connection(), 0);
    assert_eq!(error, None);
    let all_events: Vec<Value> = events(&all)
        .into_iter()
        .filter(|event| !event["id"].is_null())
        .cloned()
        .collect();
    for chunk in [0usize, 1, 3, 17] {
        // The connection drops in the middle of the frame of event 6.
        let sent = format!("{}{}", hello(EPOCH, 0, 0), through_event(5));
        let next = from_event(6);
        let cut_at = next.find("data: ").unwrap() + 10;
        let mut one = session.event_stream("").unwrap();
        let (mut got, error) = feed(&mut one, &format!("{sent}{}", &next[..cut_at]), chunk);
        assert_eq!(error, None);
        assert_eq!(json_of(&one.cursor())["lastId"], "5", "{chunk}");
        let end = json_of(&one.end());
        assert_eq!(end["partialDropped"], true);
        assert_eq!(end["reconnect"]["delayMs"], 3000);
        assert_eq!(
            end["reconnect"]["request"]["target"],
            format!("/events?after=5&epoch={EPOCH}")
        );
        assert!(
            end["reconnect"]["request"]["headers"]
                .as_array()
                .unwrap()
                .contains(&json!(["Last-Event-ID", "5"]))
        );
        // The indexer sends what follows event 5, event 6 again in full.
        let cursor = end["reconnect"]["cursor"].to_string();
        let mut two = session.event_stream(&cursor).unwrap();
        assert_eq!(json_of(&two.request()), end["reconnect"]["request"]);
        let (more, error) = feed(&mut two, &format!("{}{next}", hello(EPOCH, 1, 10)), chunk);
        assert_eq!(error, None, "{chunk}");
        got.extend(more);
        let joined: Vec<Value> = events(&got)
            .into_iter()
            .filter(|event| !event["id"].is_null())
            .cloned()
            .collect();
        assert_eq!(joined, all_events, "{chunk}");
        assert_eq!(ids(&got), numbers(1..=10), "{chunk}");
        assert_eq!(json_of(&two.cursor())["lastId"], "10");
        assert_eq!(json_of(&two.end())["partialDropped"], false);
    }
}

#[test]
fn a_connection_that_drops_before_the_first_event_loses_no_position() {
    let session = session();
    // The log held events 1 to 3 when the client opened the stream: it goes on after event 3.
    let mut stream = session.event_stream("").unwrap();
    let (outputs, error) = feed(&mut stream, &hello(EPOCH, 1, 3), 0);
    assert_eq!(error, None);
    assert_eq!(events(&outputs).len(), 1);
    assert_eq!(
        json_of(&stream.cursor()),
        json!({ "lastId": "3", "epoch": EPOCH })
    );
    let again = json_of(&stream.end())["reconnect"].clone();
    assert_eq!(
        again["request"]["target"],
        format!("/events?after=3&epoch={EPOCH}")
    );
    // The next connection is sent event 4 onwards.
    let mut next = session.event_stream(&again["cursor"].to_string()).unwrap();
    let data = format!("{}{}", hello(EPOCH, 1, 10), from_event(4));
    let (outputs, error) = feed(&mut next, &data, 5);
    assert_eq!(error, None);
    assert_eq!(ids(&outputs), numbers(4..=10));
}

#[test]
fn a_stream_of_another_epoch_begins_with_a_reset_and_the_ids_start_again() {
    let session = session();
    let cursor = json!({ "lastId": "10", "epoch": EPOCH }).to_string();
    let mut stream = session.event_stream(&cursor).unwrap();
    // The file was built again: another epoch, a reset, and the ids go on after its newest.
    let data = format!(
        "{}{}{}",
        hello(OTHER_EPOCH, 1, 2),
        reset(1, 2),
        from_event(3)
    );
    let (outputs, error) = feed(&mut stream, &data, 0);
    assert_eq!(error, None);
    let names: Vec<&str> = events(&outputs)
        .iter()
        .map(|event| event["name"].as_str().unwrap())
        .take(2)
        .collect();
    assert_eq!(names, ["hello", "reset"]);
    assert_eq!(ids(&outputs), numbers(3..=10));
    assert_eq!(
        json_of(&stream.cursor()),
        json!({ "lastId": "10", "epoch": OTHER_EPOCH })
    );
}

// ---- the rules of the stream, as values ----

#[test]
fn events_that_skip_or_repeat_stop_the_stream_with_a_value_and_keep_the_position() {
    let session = session();
    // A client that saw only event 1 reads the recording from event 3: event 2 is missing.
    let cursor = json!({ "lastId": "1", "epoch": EPOCH }).to_string();
    let mut stream = session.event_stream(&cursor).unwrap();
    let data = format!("{}{}", hello(EPOCH, 1, 10), from_event(3));
    let (outputs, error) = feed(&mut stream, &data, 0);
    let error = error.unwrap();
    assert_eq!(error["code"], "EventStream");
    assert_eq!(
        error["details"],
        json!({ "problem": "gap", "expected": "2", "got": "3" })
    );
    assert!(error["message"].is_string());
    assert!(ids(&outputs).is_empty());
    assert_eq!(json_of(&stream.cursor())["lastId"], "1");
    // It stays stopped and says why again, and the advice still resumes after event 1.
    let again = json_of(&stream.push(b": keepalive\n\n"));
    assert_eq!(again["error"], error);
    assert_eq!(again["outputs"], json!([]));
    assert_eq!(json_of(&stream.error().unwrap()), error);
    let advice = json_of(&stream.reconnect());
    assert_eq!(
        advice["request"]["target"],
        format!("/events?after=1&epoch={EPOCH}")
    );
    assert!(advice["delayMs"].as_u64().unwrap() >= 3000);

    // A client that saw event 3 reads the recording from event 3 again.
    let cursor = json!({ "lastId": "3", "epoch": EPOCH }).to_string();
    let mut stream = session.event_stream(&cursor).unwrap();
    let data = format!("{}{}", hello(EPOCH, 1, 10), from_event(3));
    let (outputs, error) = feed(&mut stream, &data, 1);
    assert_eq!(
        error.unwrap()["details"],
        json!({ "problem": "duplicate", "expected": "4", "got": "3" })
    );
    assert!(ids(&outputs).is_empty());
    assert_eq!(json_of(&stream.cursor())["lastId"], "3");
}

#[test]
fn a_stream_that_does_not_begin_with_hello_is_not_used() {
    let session = session();
    let mut stream = session.event_stream("").unwrap();
    let (_, error) = feed(&mut stream, &recorded(), 0);
    assert_eq!(error.unwrap()["details"]["problem"], "hello-missing");
    assert_eq!(json_of(&stream.reconnect())["delayMs"], 3000);
}

#[test]
fn the_stream_exists_only_on_an_accepted_indexer() {
    let session = IndexerSession::new(&pinned(), "iceroot-devnet").unwrap();
    assert_eq!(fails(session.event_stream("")).code(), "RelayNotChecked");
}

#[test]
fn each_output_names_the_cursor_right_after_it_whatever_the_cutting() {
    let session = session();
    let data = fresh_connection();
    // One byte at a time: an output arrives alone, so the cursor of the handle after the push is
    // the cursor of that output.
    let mut slow = session.event_stream("").unwrap();
    let mut slow_cursors = Vec::new();
    for byte in data.as_bytes() {
        let pushed = json_of(&slow.push(std::slice::from_ref(byte)));
        let outputs = pushed["outputs"].as_array().unwrap();
        assert!(outputs.len() <= 1);
        for output in outputs {
            assert_eq!(output["cursor"], json_of(&slow.cursor()));
            slow_cursors.push(output["cursor"].clone());
        }
    }
    assert!(!slow_cursors.is_empty());
    for chunk in [0usize, 3, 17, 64, 1000] {
        let mut stream = session.event_stream("").unwrap();
        let (outputs, error) = feed(&mut stream, &data, chunk);
        assert_eq!(error, None, "{chunk}");
        let cursors: Vec<Value> = outputs
            .iter()
            .map(|output| output["cursor"].clone())
            .collect();
        assert_eq!(cursors, slow_cursors, "{chunk}");
        assert_eq!(cursors.last(), Some(&json_of(&stream.cursor())), "{chunk}");
    }
}

#[test]
fn resuming_from_the_cursor_of_the_last_output_handled_delivers_the_rest_once() {
    let session = session();
    let mut stream = session.event_stream("").unwrap();
    let (outputs, error) = feed(&mut stream, &fresh_connection(), 0);
    assert_eq!(error, None);
    // The handle has counted the whole chunk; the host handled the hello and events 1 to 3.
    assert_eq!(json_of(&stream.cursor())["lastId"], "10");
    let handled = outputs
        .iter()
        .position(|output| output["kind"] == "event" && output["id"] == "3")
        .unwrap();
    let cursor = outputs[handled]["cursor"].clone();
    assert_eq!(cursor, json!({ "lastId": "3", "epoch": EPOCH }));
    let mut two = session.event_stream(&cursor.to_string()).unwrap();
    assert_eq!(
        json_of(&two.request())["target"],
        format!("/events?after=3&epoch={EPOCH}")
    );
    let (more, error) = feed(
        &mut two,
        &format!("{}{}", hello(EPOCH, 1, 10), from_event(4)),
        0,
    );
    assert_eq!(error, None);
    let mut delivered = ids(&outputs[..=handled]);
    delivered.extend(ids(&more));
    assert_eq!(delivered, numbers(1..=10));
}
