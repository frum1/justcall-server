use super::*;
use serde_json::{Value, json};

fn parse(v: Value) -> ClientMsg {
    serde_json::from_value(v).expect("valid client message")
}

fn dump(msg: &ServerMsg) -> Value {
    serde_json::to_value(msg).expect("serializable")
}

const ID: &str = "8f14e45f-ea6f-4f2b-9c1a-000000000001";

#[test]
fn parses_every_client_message() {
    assert!(matches!(
        parse(json!({"type":"invite","callId":ID,"to":"bob","sdp":"v=0"})),
        ClientMsg::Invite { .. }
    ));
    assert!(matches!(
        parse(json!({"type":"ringing","callId":ID})),
        ClientMsg::Ringing { .. }
    ));
    assert!(matches!(
        parse(json!({"type":"accept","callId":ID,"sdp":"v=0"})),
        ClientMsg::Accept { .. }
    ));
    assert!(matches!(
        parse(json!({"type":"reject","callId":ID,"reason":"declined"})),
        ClientMsg::Reject {
            reason: Some(Reason::Declined),
            ..
        }
    ));
    assert!(matches!(
        parse(json!({"type":"connected","callId":ID})),
        ClientMsg::Connected { .. }
    ));
    assert!(matches!(
        parse(json!({"type":"hangup","callId":ID,"reason":"hangup"})),
        ClientMsg::Hangup { .. }
    ));
}

#[test]
fn reason_is_optional_in_reject_and_hangup() {
    assert!(matches!(
        parse(json!({"type":"reject","callId":ID})),
        ClientMsg::Reject { reason: None, .. }
    ));
    assert!(matches!(
        parse(json!({"type":"hangup","callId":ID})),
        ClientMsg::Hangup { reason: None, .. }
    ));
}

#[test]
fn candidate_round_trips_unknown_fields() {
    let msg = parse(json!({
        "type": "candidate",
        "callId": ID,
        "candidate": {
            "candidate": "candidate:1 1 udp 2130706431 10.0.0.1 54321 typ host",
            "sdpMid": "0",
            "sdpMLineIndex": 0,
            "usernameFragment": "abcd",
        }
    }));
    let ClientMsg::Candidate { candidate, .. } = msg else {
        panic!("expected candidate");
    };
    assert_eq!(candidate.sdp_mid.as_deref(), Some("0"));
    assert_eq!(candidate.sdp_m_line_index, Some(0));

    let out = serde_json::to_value(&candidate).unwrap();
    assert_eq!(out["usernameFragment"], json!("abcd"));
    assert_eq!(out["sdpMLineIndex"], json!(0));
}

#[test]
fn end_of_candidates_is_representable() {
    // Some clients send an empty string to mark the end of gathering.
    let msg = parse(json!({
        "type":"candidate","callId":ID,
        "candidate":{"candidate":"","sdpMid":null,"sdpMLineIndex":null}
    }));
    let ClientMsg::Candidate { candidate, .. } = msg else {
        panic!("expected candidate");
    };
    let out = serde_json::to_value(&candidate).unwrap();
    assert_eq!(out, json!({"candidate": ""}));
}

#[test]
fn rejects_garbage() {
    assert!(serde_json::from_str::<ClientMsg>("not json").is_err());
    assert!(serde_json::from_value::<ClientMsg>(json!({"type":"teleport"})).is_err());
    assert!(serde_json::from_value::<ClientMsg>(json!({"type":"ringing"})).is_err());
    // callId has to be a UUID
    assert!(
        serde_json::from_value::<ClientMsg>(json!({"type":"ringing","callId":"nope"})).is_err()
    );
    // an invalid UserId is rejected while parsing
    assert!(
        serde_json::from_value::<ClientMsg>(
            json!({"type":"invite","callId":ID,"to":"BOB","sdp":"v=0"})
        )
        .is_err()
    );
}

#[test]
fn ready_shape_matches_spec() {
    let msg = ServerMsg::Ready {
        user_id: UserId::new("alice").unwrap(),
        turn: TurnCreds {
            urls: vec!["turn:call.example.com:3478?transport=tcp".into()],
            username: "1786000000:alice".into(),
            credential: "Y3JlZA==".into(),
            ttl_secs: 21600,
        },
        active_call: None,
    };
    assert_eq!(
        dump(&msg),
        json!({
            "type": "ready",
            "userId": "alice",
            "turn": {
                "urls": ["turn:call.example.com:3478?transport=tcp"],
                "username": "1786000000:alice",
                "credential": "Y3JlZA==",
                "ttlSecs": 21600
            },
            "activeCall": null
        })
    );
}

#[test]
fn active_call_shape_matches_spec() {
    let msg = ServerMsg::Ready {
        user_id: UserId::new("alice").unwrap(),
        turn: TurnCreds {
            urls: vec![],
            username: String::new(),
            credential: String::new(),
            ttl_secs: 1,
        },
        active_call: Some(ActiveCall {
            call_id: ID.parse().unwrap(),
            peer: UserId::new("bob").unwrap(),
            status: CallStatus::Active,
            role: Role::Caller,
        }),
    };
    assert_eq!(
        dump(&msg)["activeCall"],
        json!({"callId": ID, "peer": "bob", "status": "active", "role": "caller"})
    );
}

#[test]
fn server_messages_match_spec() {
    assert_eq!(
        dump(&ServerMsg::Incoming {
            call_id: ID.parse().unwrap(),
            from: UserId::new("alice").unwrap(),
            sdp: "v=0".into(),
        }),
        json!({"type":"incoming","callId":ID,"from":"alice","sdp":"v=0"})
    );
    assert_eq!(
        dump(&ServerMsg::Ended {
            call_id: ID.parse().unwrap(),
            reason: Reason::PeerOffline,
        }),
        json!({"type":"ended","callId":ID,"reason":"peer_offline"})
    );
    assert_eq!(
        dump(&ServerMsg::error(
            None,
            ErrorCode::Busy,
            "callee is in another call"
        )),
        json!({"type":"error","callId":null,"code":"busy","message":"callee is in another call"})
    );
    assert_eq!(
        dump(&ServerMsg::Closed {
            reason: ClosedReason::Replaced
        }),
        json!({"type":"closed","reason":"replaced"})
    );
}
