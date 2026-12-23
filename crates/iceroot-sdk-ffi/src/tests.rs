use crate::Session;
use serde_json::{Value, json};

fn call(session: &mut Session, request: Value) -> Value {
    serde_json::from_str(&session.call(request.to_string().as_bytes())).unwrap()
}
#[test]
fn malformed_requests_fail_with_stable_errors() {
    let mut session = Session::default();
    for request in [json!(null), json!([]), json!({"op":"missing"})] {
        assert_eq!(
            call(&mut session, request)["error"]["code"],
            "InvalidArgument"
        );
    }
    assert!(session.call(b"{").contains("InvalidArgument"));
}
#[test]
fn a_question_about_a_voter_is_answered_with_its_word() {
    let snapshot = json!({
        "height": "1000", "windowDays": 30, "seats": 53, "blockTimeSeconds": 8, "source": "relay-approximate",
        "records": [{
            "name": "valone", "address": "addr-valone", "rank": 1, "seated": true, "status": "active",
            "registeredHeight": "1", "seatedDaysInWindow": null, "voteWeight": "1000", "voters": 1,
            "production": null, "penalties": null, "declarations": null, "payouts": null,
            "selfFundedWeightBp": null
        }]
    })
    .to_string();
    let mut session = Session::default();
    let mut vote = |operation: &str, second: &str| {
        call(
            &mut session,
            json!({"op":"vote","operation":operation,"first":snapshot,"second":second,"third":""}),
        )
    };
    assert_eq!(vote("voter", "addr-valone"), json!({"result":"validator"}));
    assert_eq!(vote("voter", "somebody-else"), json!({"result":"ordinary"}));
    // The other answers stay what they were: JSON, or nothing.
    assert!(vote("evaluate", "diversity")["result"].is_array());
    assert_eq!(vote("validateSnapshot", ""), json!({"result":null}));
}
#[test]
fn a_password_change_keeps_to_a_lowered_memory_ceiling() {
    let mut session = Session::default();
    let phrase = hex::encode(
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will",
    );
    let params = json!({"memoryKib":24576,"iterations":2,"parallelism":1});
    let low = json!({"memoryKib":19456,"iterations":2,"parallelism":1});
    let stored = call(
        &mut session,
        json!({"op":"keystoreEncrypt","phrase":phrase,"password":hex::encode("pw"),"params":params}),
    )["result"]
        .clone();
    for request in [
        json!({"op":"keystoreReencrypt","keystore":stored,"password":hex::encode("pw"),"params":low,"maxMemoryKib":20480}),
        json!({"op":"keystoreChangePassword","keystore":stored,"password":hex::encode("pw"),"newPassword":hex::encode("new"),"params":low,"maxMemoryKib":20480}),
    ] {
        let refused = call(&mut session, request);
        assert_eq!(refused["error"]["code"], "ParamsOutOfRange", "{refused}");
    }
    // Without a ceiling, or with a null one, the standard bounds apply.
    for ceiling in [json!(null), json!(24576)] {
        let changed = call(
            &mut session,
            json!({"op":"keystoreReencrypt","keystore":stored,"password":hex::encode("pw"),"params":low,"maxMemoryKib":ceiling}),
        );
        assert!(changed["result"].is_string(), "{changed}");
    }
    let changed = call(
        &mut session,
        json!({"op":"keystoreChangePassword","keystore":stored,"password":hex::encode("pw"),"newPassword":hex::encode("new"),"params":low}),
    );
    assert!(changed["result"].is_string(), "{changed}");
}
#[test]
fn the_host_waits_after_429_as_the_client_does() {
    let mut session = Session::default();
    let mut delay = |mut request: Value| {
        request["op"] = json!("backoffDelay");
        call(&mut session, request)
    };
    // 2 s doubling up to 30 s, three retries, or the node's longer Retry-After up to a minute.
    for (request, wait) in [
        (json!({"attempt":0}), json!(2000)),
        (json!({"attempt":1}), json!(4000)),
        (json!({"attempt":2,"retryAfterMs":null}), json!(8000)),
        (json!({"attempt":1,"retryAfterMs":9000}), json!(9000)),
        (json!({"attempt":0,"retryAfterMs":60000}), json!(60000)),
        // Retries spent, or a longer wait asked for: the host tries the next relay instead.
        (json!({"attempt":3}), Value::Null),
        (json!({"attempt":0,"retryAfterMs":60001}), Value::Null),
        (
            json!({"attempt":0,"retryAfterMs":3_000_000_000_000u64}),
            Value::Null,
        ),
    ] {
        let answer = delay(request.clone());
        assert_eq!(answer, json!({"result":wait}), "{request}");
    }
    for request in [
        json!({}),
        json!({"attempt":-1}),
        json!({"attempt":0,"retryAfterMs":"5"}),
        json!({"attempt":0,"retryAfterMs":1.5}),
    ] {
        assert_eq!(
            delay(request.clone())["error"]["code"],
            "InvalidArgument",
            "{request}"
        );
    }
}
#[test]
fn the_host_reads_the_client_s_answer_limit() {
    let mut session = Session::default();
    let limits = call(&mut session, json!({"op":"transportLimits"}));
    assert_eq!(
        limits,
        json!({"result":{"maxResponseBytes":8_388_608,"maxRetryAfterMs":60_000}})
    );
}
