//! The indexer's event stream (`GET /events`, `text/event-stream`) as a handle the host feeds.
//!
//! One [`IndexerStream`] is one connection. The host sends [`IndexerStream::request`] (a `GET`
//! with the headers `Accept: text/event-stream` and, when it resumes, `Last-Event-ID`), hands the
//! status and headers of the response to [`IndexerStream::open`], then every chunk of the body it
//! reads, in whatever size, to [`IndexerStream::push`]. When the connection ends or fails it asks
//! [`IndexerStream::end`] or [`IndexerStream::reconnect`] and opens the next connection from the
//! cursor it gets, after a wait it decides on. Nothing here waits, reads a clock or does I/O.
//!
//! What crosses is JSON. Values the bindings make (the ids of events, the cursor, the delay) are
//! camelCase, with the ids as decimal strings; the `data` of an event is the node's own JSON.
//!
//! | Value | Form |
//! |---|---|
//! | cursor | `{ "lastId": "<decimal>" or null, "epoch": 16 lowercase hex digits or null }` |
//! | request | `{ "method": "GET", "path", "query": [[name, value]], "target", "headers": [[name, value]] }` |
//! | output | `{ "kind": "event", "id": "<decimal>" or null, "name", "data", "cursor" }`, `{ "kind": "keepalive", "cursor" }` or `{ "kind": "comment", "text", "cursor" }` |
//! | pushed | `{ "outputs": [output], "error": null or { "code": "EventStream", "message", "details" } }` |
//! | reconnect | `{ "delayMs", "cursor", "request" }` |
//! | end | `{ "partialDropped", "reconnect" }` |
//!
//! The `cursor` of an output is the cursor right after that output, so a host that stops partway
//! through a chunk resumes from the `cursor` of the last output it handled; the cursor of the
//! handle ([`IndexerStream::cursor`]) has already counted every output of the chunk pushed.
//!
//! `details.problem` of a stream error is one of `framing` (with `reason`: `line-too-long`,
//! `event-too-large`, `not-utf8`), `bad-id`, `missing-id`, `unexpected-id` (with `event`),
//! `bad-event` (with `event` and `reason`), `other-network`, `chain` (with `mismatch`, the
//! `WrongChain` details of the genesis block's hash), `gap` and `duplicate` (with `expected` and `got`, decimal strings), `hello-missing`,
//! `hello-late`, `reset-missing`, `reset-unexpected`, `bad-range` and `not-opened`.

use iceroot_sdk::api::v2::{
    EventStream, Indexer, SseError, StreamCursor, StreamError, StreamOutput, StreamRequest,
};
use serde_json::{Value, json};

use super::api::mismatch_details;
use super::problem_details;
use crate::api::response;
use crate::error::{BindingError, Result};
use crate::json;

/// The largest integer a JavaScript number holds exactly.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// One connection of the event stream.
#[derive(Debug)]
pub struct IndexerStream {
    stream: EventStream,
}

impl IndexerStream {
    pub(super) fn new(indexer: &Indexer, cursor: &str) -> Result<IndexerStream> {
        Ok(IndexerStream {
            stream: indexer.event_stream(cursor_of(cursor)?),
        })
    }

    /// The request that opens this connection, in JSON.
    pub fn request(&self) -> String {
        request_value(self.stream.request()).to_string()
    }

    /// Reads the head of the response to [`IndexerStream::request`], before any byte of the body
    /// is pushed: the status, the response headers as a JSON array of `[name, value]` pairs and
    /// the body of an error answer (empty for a stream). A refusal of the route is the node's error
    /// of its table (`Node`, `RateLimited`), a `200` that is no event stream is `BadResponse`; the
    /// `Retry-After` of a refusal becomes the delay of the next [`IndexerStream::reconnect`]. After
    /// an error the stream reads no body.
    pub fn open(&mut self, status: u16, headers: &str, body: &[u8]) -> Result<()> {
        let response = response(status, headers, body)?;
        self.stream.open(&response)?;
        Ok(())
    }

    /// Reads the next chunk of the response body (any size, down to one byte), in JSON: the
    /// outputs it completed in order (each with the `cursor` right after it), and the error that
    /// stopped the stream, if one did. The
    /// outputs before an error are as good as any other and counted into the cursor; after an
    /// error the host closes the connection and reconnects.
    pub fn push(&mut self, chunk: &[u8]) -> String {
        let pushed = self.stream.push(chunk);
        json!({
            "outputs": pushed
                .outputs
                .iter()
                .zip(&pushed.cursors)
                .map(|(output, cursor)| output_value(output, cursor))
                .collect::<Vec<_>>(),
            "error": pushed.error.as_ref().map(error_value),
        })
        .to_string()
    }

    /// The connection ended (the host read to the end of the body, or it dropped), in JSON:
    /// `{ partialDropped, reconnect }`.
    pub fn end(&self) -> String {
        let end = self.stream.end();
        json!({
            "partialDropped": end.partial_dropped,
            "reconnect": reconnect_value(&end.reconnect),
        })
        .to_string()
    }

    /// The advice for the next connection, in JSON: `{ delayMs, cursor, request }`. The delay is a
    /// value for the host to decide on: the indexer's last `retry` (1,000 to 300,000 ms), or 3,000
    /// ms, and at least 3,000 after a failure.
    pub fn reconnect(&self) -> String {
        reconnect_value(&self.stream.reconnect()).to_string()
    }

    /// Where a new connection resumes: after the last event this connection read. It has counted
    /// every output of the chunks pushed; a host that handled fewer resumes from the `cursor` of
    /// the last output it handled.
    pub fn cursor(&self) -> String {
        cursor_value(self.stream.cursor()).to_string()
    }

    /// The error that stopped the stream, if one did, in the form of `push`'s `error`.
    pub fn error(&self) -> Option<String> {
        self.stream
            .error()
            .map(|error| error_value(error).to_string())
    }
}

/// The cursor in `text`: empty for a stream not yet opened, else `{ lastId?, epoch? }`.
fn cursor_of(text: &str) -> Result<StreamCursor> {
    if text.trim().is_empty() {
        return Ok(StreamCursor::new());
    }
    let object = json::parse_object(text, "the cursor")?;
    super::only(&object, &["lastId", "epoch"], "the cursor")?;
    let epoch = json::optional_string(&object, "epoch")?;
    let Some(last) = json::optional(&object, "lastId") else {
        return match epoch {
            None => Ok(StreamCursor::new()),
            Some(_) => Err(BindingError::argument(
                "a cursor with an epoch names the last event id too",
            )),
        };
    };
    // A number is exact only up to 2^53 - 1; a larger id crosses as a decimal string.
    let last = match last.as_u64().filter(|number| *number <= MAX_SAFE_INTEGER) {
        Some(number) => number,
        None => super::decimal_u64(last, "lastId")?,
    };
    StreamCursor::resuming(last, epoch).ok_or_else(|| {
        BindingError::argument(
            "a cursor is a last event id below 2^64 - 1 and an epoch of 16 lowercase hex digits",
        )
    })
}

fn cursor_value(cursor: &StreamCursor) -> Value {
    json!({
        "lastId": cursor.last_id().map(|id| id.to_string()),
        "epoch": cursor.epoch(),
    })
}

fn request_value(request: &StreamRequest) -> Value {
    let pairs = |pairs: Vec<(String, String)>| {
        pairs
            .into_iter()
            .map(|(name, value)| json!([name, value]))
            .collect::<Vec<_>>()
    };
    json!({
        "method": "GET",
        "path": request.path(),
        "query": pairs(request.query().to_vec()),
        "target": request.path_and_query(),
        "headers": pairs(
            request
                .headers()
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect()
        ),
    })
}

fn reconnect_value(reconnect: &iceroot_sdk::api::v2::Reconnect) -> Value {
    json!({
        "delayMs": reconnect.delay_ms,
        "cursor": cursor_value(&reconnect.cursor),
        "request": request_value(&reconnect.request),
    })
}

fn output_value(output: &StreamOutput, cursor: &StreamCursor) -> Value {
    let cursor = cursor_value(cursor);
    match output {
        StreamOutput::Event(item) => json!({
            "kind": "event",
            "id": item.id.map(|id| id.to_string()),
            "name": item.event.name(),
            "data": item.event.data(),
            "cursor": cursor,
        }),
        StreamOutput::Keepalive => json!({ "kind": "keepalive", "cursor": cursor }),
        StreamOutput::Comment(text) => {
            json!({ "kind": "comment", "text": text, "cursor": cursor })
        }
    }
}

fn error_value(error: &StreamError) -> Value {
    let (problem, extra) = match error {
        StreamError::Framing(reason) => (
            "framing",
            json!({ "reason": match reason {
                SseError::LineTooLong => "line-too-long",
                SseError::EventTooLarge => "event-too-large",
                SseError::NotUtf8 => "not-utf8",
            } }),
        ),
        StreamError::BadId => ("bad-id", json!({})),
        StreamError::MissingId { event } => ("missing-id", json!({ "event": event })),
        StreamError::UnexpectedId { event } => ("unexpected-id", json!({ "event": event })),
        StreamError::BadEvent { event, reason } => {
            ("bad-event", json!({ "event": event, "reason": reason }))
        }
        StreamError::OtherNetwork => ("other-network", json!({})),
        // The mismatch keeps its own `problem` (`genesis-hash`) one level down.
        StreamError::Chain(mismatch) => {
            ("chain", json!({ "mismatch": mismatch_details(mismatch) }))
        }
        StreamError::Gap { expected, got } => (
            "gap",
            json!({ "expected": expected.to_string(), "got": got.to_string() }),
        ),
        StreamError::Duplicate { expected, got } => (
            "duplicate",
            json!({ "expected": expected.to_string(), "got": got.to_string() }),
        ),
        StreamError::HelloMissing => ("hello-missing", json!({})),
        StreamError::HelloLate => ("hello-late", json!({})),
        StreamError::ResetMissing => ("reset-missing", json!({})),
        StreamError::ResetUnexpected => ("reset-unexpected", json!({})),
        StreamError::BadRange => ("bad-range", json!({})),
        StreamError::NotOpened => ("not-opened", json!({})),
    };
    json!({
        "code": "EventStream",
        "message": error.to_string(),
        "details": problem_details(problem, extra),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceroot_sdk::api::v2::ChainMismatch;

    /// Every problem of the stream is a value with its own `problem`, and the members of the
    /// problem do not replace it (model values; no frame is involved).
    #[test]
    fn each_stream_problem_keeps_its_name_and_its_members() {
        let chain = error_value(&StreamError::Chain(ChainMismatch::GenesisHash {
            expected: "aa".to_owned(),
            actual: "bb".to_owned(),
        }));
        assert_eq!(chain["code"], "EventStream");
        assert_eq!(
            chain["details"],
            json!({
                "problem": "chain",
                "mismatch": { "problem": "genesis-hash", "expected": "aa", "actual": "bb" }
            })
        );
        let cases = [
            (StreamError::BadId, "bad-id"),
            (StreamError::OtherNetwork, "other-network"),
            (StreamError::HelloMissing, "hello-missing"),
            (StreamError::HelloLate, "hello-late"),
            (StreamError::ResetMissing, "reset-missing"),
            (StreamError::ResetUnexpected, "reset-unexpected"),
            (StreamError::BadRange, "bad-range"),
            (StreamError::NotOpened, "not-opened"),
            (StreamError::Framing(SseError::LineTooLong), "framing"),
            (
                StreamError::MissingId {
                    event: "block.applied".to_owned(),
                },
                "missing-id",
            ),
            (
                StreamError::UnexpectedId {
                    event: "hello".to_owned(),
                },
                "unexpected-id",
            ),
            (
                StreamError::BadEvent {
                    event: "block.applied".to_owned(),
                    reason: "a reason",
                },
                "bad-event",
            ),
            (
                StreamError::Gap {
                    expected: 2,
                    got: 4,
                },
                "gap",
            ),
            (
                StreamError::Duplicate {
                    expected: 4,
                    got: 2,
                },
                "duplicate",
            ),
        ];
        for (error, problem) in cases {
            let value = error_value(&error);
            assert_eq!(value["details"]["problem"], problem, "{error}");
            assert!(
                value["message"]
                    .as_str()
                    .is_some_and(|text| !text.is_empty())
            );
        }
        let gap = error_value(&StreamError::Gap {
            expected: 2,
            got: 4,
        });
        assert_eq!(
            gap["details"],
            json!({ "problem": "gap", "expected": "2", "got": "4" })
        );
        let framing = error_value(&StreamError::Framing(SseError::NotUtf8));
        assert_eq!(
            framing["details"],
            json!({ "problem": "framing", "reason": "not-utf8" })
        );
    }
}
