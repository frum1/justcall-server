//! Машина состояний §7.4 целиком, без сети и без рантайма.

use super::*;
use crate::proto::TurnCreds;
use serde_json::Map;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

fn cfg() -> Arc<Config> {
    Arc::new(Config::for_tests())
}

fn uid(s: &str) -> UserId {
    UserId::new(s).unwrap()
}

/// Справочник для тестов машины состояний: видно всех. Правило видимости —
/// дело хранилища, и проверяется оно там же и в `tests/e2e.rs`; здесь оно
/// только мешало бы каждому сценарию §7.4 заводить контакты.
struct SeesEveryone;

impl Directory for SeesEveryone {
    fn sees(&self, _from: &UserId, _to: &UserId) -> bool {
        true
    }

    /// Никто не регистрировал push-токен — то есть все на постоянном
    /// соединении. Это прежний, до-FCM мир, и большинство сценариев §7.4
    /// проверяют именно его.
    fn wakeable(&self, _user: &UserId) -> bool {
        false
    }
}

/// Справочник, в котором не виден никто: так проверяется отказ на `invite`.
struct SeesNobody;

impl Directory for SeesNobody {
    fn sees(&self, _from: &UserId, _to: &UserId) -> bool {
        false
    }

    fn wakeable(&self, _user: &UserId) -> bool {
        false
    }
}

/// Все видны и всех можно будить пушем (§14).
struct WakesEveryone;

impl Directory for WakesEveryone {
    fn sees(&self, _from: &UserId, _to: &UserId) -> bool {
        true
    }

    fn wakeable(&self, _user: &UserId) -> bool {
        true
    }
}

/// Тестовое окружение: реестр плюс «сокеты» участников.
struct H {
    inner: Inner,
    /// Реестр справочник не держит: его спрашивают снаружи, до захвата
    /// мьютекса (см. `Registry::handle`). Здесь — то же самое.
    directory: Arc<dyn Directory>,
    conns: HashMap<UserId, (ConnId, UnboundedReceiver<ServerMsg>)>,
}

impl H {
    fn new() -> Self {
        H::with_directory(Arc::new(SeesEveryone))
    }

    fn with_directory(directory: Arc<dyn Directory>) -> Self {
        H {
            inner: Inner::new(cfg()),
            directory,
            conns: HashMap::new(),
        }
    }

    /// Возвращает то, что уедет в `ready.activeCall` (§10): само `ready`
    /// собирает [`Registry`], здесь проверяется его содержимое.
    ///
    /// Придержанное приглашение разбуженному абоненту отдаётся сразу следом —
    /// ровно как в `Registry::connect`, но без эффектов.
    fn connect(&mut self, user: &str) -> Option<ActiveCall> {
        self.connect_with_effects(user).0
    }

    fn connect_with_effects(&mut self, user: &str) -> (Option<ActiveCall>, Effects) {
        let user = uid(user);
        let conn_id = ConnId::new_v4();
        let (tx, rx) = unbounded_channel();
        let active = self.inner.connect(&user, conn_id, tx);
        self.conns.insert(user.clone(), (conn_id, rx));
        let fx = self.inner.deliver_waking(&user);
        (active, fx)
    }

    fn conn_id(&self, user: &str) -> ConnId {
        self.conns[&uid(user)].0
    }

    fn send(&mut self, user: &str, msg: ClientMsg) -> Effects {
        let user = uid(user);
        let conn_id = self.conns[&user].0;
        let lookup = match &msg {
            ClientMsg::Invite { to, .. } => Lookup {
                sees: self.directory.sees(&user, to),
                wakeable: self.directory.sees(&user, to) && self.directory.wakeable(to),
            },
            _ => Lookup::default(),
        };
        self.inner.handle(&user, conn_id, msg, lookup)
    }

    /// Все накопившиеся сообщения пользователя.
    fn drain(&mut self, user: &str) -> Vec<ServerMsg> {
        let mut out = Vec::new();
        if let Some((_, rx)) = self.conns.get_mut(&uid(user)) {
            while let Ok(msg) = rx.try_recv() {
                out.push(msg);
            }
        }
        out
    }

    fn next(&mut self, user: &str) -> ServerMsg {
        self.conns
            .get_mut(&uid(user))
            .expect("connected")
            .1
            .try_recv()
            .unwrap_or_else(|_| panic!("expected a message for {user}"))
    }

    fn silent(&mut self, user: &str) {
        let msgs = self.drain(user);
        assert!(msgs.is_empty(), "expected silence, got {msgs:?}");
    }

    fn status(&self, call_id: CallId) -> Option<CallStatus> {
        self.inner.calls.get(&call_id).map(|c| c.status)
    }

    fn is_idle(&self, user: &str) -> bool {
        match self.inner.users.get(&uid(user)) {
            Some(e) => e.state == UserState::Idle,
            None => true,
        }
    }
}

fn candidate(text: &str) -> IceCandidate {
    IceCandidate {
        candidate: text.to_owned(),
        sdp_mid: Some("0".into()),
        sdp_m_line_index: Some(0),
        extra: Map::new(),
    }
}

fn err_code(msg: &ServerMsg) -> ErrorCode {
    match msg {
        ServerMsg::Error { code, .. } => *code,
        other => panic!("expected error, got {other:?}"),
    }
}

fn ended_reason(msg: &ServerMsg) -> Reason {
    match msg {
        ServerMsg::Ended { reason, .. } => *reason,
        other => panic!("expected ended, got {other:?}"),
    }
}

/// Alice звонит Bob; возвращает callId. Оба уже подключены.
fn invite(h: &mut H) -> CallId {
    let call_id = CallId::new_v4();
    h.send(
        "alice",
        ClientMsg::Invite {
            call_id,
            to: uid("bob"),
            sdp: "v=0 offer".into(),
        },
    );
    call_id
}

fn ready_pair() -> (H, CallId) {
    let mut h = H::new();
    h.connect("alice");
    h.connect("bob");
    h.drain("alice");
    h.drain("bob");
    let call_id = invite(&mut h);
    (h, call_id)
}

// --- ready / присутствие

#[test]
fn ready_is_the_first_message() {
    let cfg = cfg();
    let reg = Registry::new(
        Arc::clone(&cfg),
        Arc::new(crate::push::NoopPush),
        Arc::new(SeesEveryone),
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (tx, mut rx) = unbounded_channel();
    rt.block_on(reg.connect(&uid("alice"), ConnId::new_v4(), tx));

    match rx.try_recv().unwrap() {
        ServerMsg::Ready {
            user_id,
            turn: TurnCreds { urls, ttl_secs, .. },
            active_call,
        } => {
            assert_eq!(user_id.as_str(), "alice");
            assert_eq!(urls, cfg.turn_urls);
            assert_eq!(ttl_secs, cfg.turn_ttl_secs);
            assert!(active_call.is_none());
        }
        other => panic!("expected ready, got {other:?}"),
    }
}

#[test]
fn stats_count_online_users_and_calls() {
    let (mut h, _id) = ready_pair();
    assert_eq!(h.inner.stats(), Stats { users: 2, calls: 1 });
    h.send(
        "alice",
        ClientMsg::Hangup {
            call_id: _id,
            reason: None,
        },
    );
    assert_eq!(h.inner.stats().calls, 0);
}

// --- §9.1 успешный звонок

#[test]
fn full_happy_path() {
    let (mut h, call_id) = ready_pair();

    match h.next("bob") {
        ServerMsg::Incoming {
            call_id: id,
            from,
            sdp,
        } => {
            assert_eq!(id, call_id);
            assert_eq!(from.as_str(), "alice");
            assert_eq!(sdp, "v=0 offer");
        }
        other => panic!("expected incoming, got {other:?}"),
    }
    assert_eq!(h.status(call_id), Some(CallStatus::Inviting));

    h.send("bob", ClientMsg::Ringing { call_id });
    assert!(matches!(h.next("alice"), ServerMsg::Ringing { .. }));
    assert_eq!(h.status(call_id), Some(CallStatus::Ringing));

    h.send(
        "alice",
        ClientMsg::Candidate {
            call_id,
            candidate: candidate("candidate:1 1 udp"),
        },
    );
    assert!(matches!(h.next("bob"), ServerMsg::Candidate { .. }));

    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0 answer".into(),
        },
    );
    match h.next("alice") {
        ServerMsg::Accepted { sdp, .. } => assert_eq!(sdp, "v=0 answer"),
        other => panic!("expected accepted, got {other:?}"),
    }
    assert_eq!(h.status(call_id), Some(CallStatus::Connecting));

    h.send("alice", ClientMsg::Connected { call_id });
    assert_eq!(h.status(call_id), Some(CallStatus::Active));
    h.send("bob", ClientMsg::Connected { call_id });
    assert_eq!(h.status(call_id), Some(CallStatus::Active));

    h.send(
        "alice",
        ClientMsg::Hangup {
            call_id,
            reason: Some(Reason::Hangup),
        },
    );
    assert_eq!(ended_reason(&h.next("bob")), Reason::Hangup);
    assert_eq!(ended_reason(&h.next("alice")), Reason::Hangup);
    assert_eq!(h.inner.stats().calls, 0);
    assert!(h.is_idle("alice") && h.is_idle("bob"));
}

#[test]
fn accept_straight_from_inviting_is_allowed() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0 answer".into(),
        },
    );
    assert_eq!(h.status(call_id), Some(CallStatus::Connecting));
}

// --- §7.4 таблица допустимости

#[test]
fn ringing_only_from_callee_and_only_while_inviting() {
    let (mut h, call_id) = ready_pair();
    h.drain("bob");

    h.send("alice", ClientMsg::Ringing { call_id });
    assert_eq!(err_code(&h.next("alice")), ErrorCode::InvalidState);

    h.send("bob", ClientMsg::Ringing { call_id });
    h.drain("alice");
    h.send("bob", ClientMsg::Ringing { call_id });
    assert_eq!(err_code(&h.next("bob")), ErrorCode::InvalidState);
}

#[test]
fn accept_and_reject_are_callee_only() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "alice",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0".into(),
        },
    );
    assert_eq!(err_code(&h.next("alice")), ErrorCode::InvalidState);

    h.send(
        "alice",
        ClientMsg::Reject {
            call_id,
            reason: None,
        },
    );
    assert_eq!(err_code(&h.next("alice")), ErrorCode::InvalidState);
    assert_eq!(h.status(call_id), Some(CallStatus::Inviting));
}

#[test]
fn accept_twice_is_invalid_state() {
    let (mut h, call_id) = ready_pair();
    h.drain("bob");
    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0".into(),
        },
    );
    h.drain("alice");
    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0".into(),
        },
    );
    assert_eq!(err_code(&h.next("bob")), ErrorCode::InvalidState);
    h.silent("alice");
}

#[test]
fn messages_for_a_foreign_call_are_unknown_call() {
    let (mut h, call_id) = ready_pair();
    h.connect("carol");
    h.drain("carol");
    h.drain("bob");

    h.send("carol", ClientMsg::Ringing { call_id });
    assert_eq!(err_code(&h.next("carol")), ErrorCode::UnknownCall);

    h.send(
        "carol",
        ClientMsg::Candidate {
            call_id,
            candidate: candidate("candidate:1"),
        },
    );
    assert_eq!(err_code(&h.next("carol")), ErrorCode::UnknownCall);

    h.send(
        "bob",
        ClientMsg::Ringing {
            call_id: CallId::new_v4(),
        },
    );
    assert_eq!(err_code(&h.next("bob")), ErrorCode::UnknownCall);

    // Чужой звонок не пострадал.
    assert_eq!(h.status(call_id), Some(CallStatus::Inviting));
}

#[test]
fn candidates_flow_in_every_status_including_inviting() {
    let (mut h, call_id) = ready_pair();
    h.drain("bob");

    h.send(
        "alice",
        ClientMsg::Candidate {
            call_id,
            candidate: candidate("candidate:from-alice"),
        },
    );
    match h.next("bob") {
        ServerMsg::Candidate { candidate, .. } => {
            assert_eq!(candidate.candidate, "candidate:from-alice");
        }
        other => panic!("expected candidate, got {other:?}"),
    }

    h.send(
        "bob",
        ClientMsg::Candidate {
            call_id,
            candidate: candidate("candidate:from-bob"),
        },
    );
    assert!(matches!(h.next("alice"), ServerMsg::Candidate { .. }));
}

#[test]
fn connected_in_a_wrong_state_is_ignored() {
    let (mut h, call_id) = ready_pair();
    h.drain("bob");
    h.send("bob", ClientMsg::Connected { call_id });
    h.silent("bob");
    assert_eq!(h.status(call_id), Some(CallStatus::Inviting));

    // Неизвестный звонок — тоже молчание.
    h.send(
        "bob",
        ClientMsg::Connected {
            call_id: CallId::new_v4(),
        },
    );
    h.silent("bob");
}

#[test]
fn hangup_is_idempotent_and_silent() {
    let (mut h, call_id) = ready_pair();

    // Обе стороны кладут трубку «одновременно».
    h.send(
        "alice",
        ClientMsg::Hangup {
            call_id,
            reason: None,
        },
    );
    h.send(
        "bob",
        ClientMsg::Hangup {
            call_id,
            reason: None,
        },
    );

    let bob = h.drain("bob");
    assert_eq!(bob.len(), 2, "incoming + ended, no errors: {bob:?}");
    let alice = h.drain("alice");
    assert!(
        alice.iter().all(|m| !matches!(m, ServerMsg::Error { .. })),
        "{alice:?}"
    );

    // Hangup по несуществующему звонку — тоже молча.
    h.send(
        "alice",
        ClientMsg::Hangup {
            call_id: CallId::new_v4(),
            reason: None,
        },
    );
    h.silent("alice");
    assert_eq!(h.inner.stats().calls, 0);
}

// --- §9.2 / §9.3 / §9.4 / §9.5

/// Фоллбэк (§14): абонент не регистрировал push-токен, то есть выбрал режим
/// постоянного соединения. Всё в точности как до появления FCM — отказ сразу,
/// звонок не заводится, будить некого.
#[test]
fn invite_to_an_offline_user_without_push_tokens() {
    let mut h = H::new();
    h.connect("alice");
    h.drain("alice");

    let call_id = CallId::new_v4();
    let fx = h.send(
        "alice",
        ClientMsg::Invite {
            call_id,
            to: uid("bob"),
            sdp: "v=0".into(),
        },
    );

    assert_eq!(err_code(&h.next("alice")), ErrorCode::UserOffline);
    assert_eq!(h.inner.stats().calls, 0, "звонок не создаётся");
    assert!(h.is_idle("alice"), "звонящий остаётся Idle");
    assert!(fx.pushes.is_empty(), "будить нечем");
    assert!(fx.timers.is_empty());
}

/// Кого не видно в справочнике, того как бы и нет: ни `busy`, ни пуша,
/// ни какого-либо признака, что учётка вообще существует.
#[test]
fn invite_to_someone_outside_the_directory_looks_like_offline() {
    let mut h = H::with_directory(Arc::new(SeesNobody));
    h.connect("alice");
    h.connect("bob");
    h.drain("alice");
    h.drain("bob");

    let call_id = CallId::new_v4();
    let fx = h.send(
        "alice",
        ClientMsg::Invite {
            call_id,
            to: uid("bob"),
            sdp: "v=0".into(),
        },
    );

    assert_eq!(err_code(&h.next("alice")), ErrorCode::UserOffline);
    assert_eq!(h.inner.stats().calls, 0, "звонок не создаётся");
    assert!(h.is_idle("alice"));
    assert!(h.drain("bob").is_empty(), "вызываемый ничего не узнаёт");
    assert!(
        fx.pushes.is_empty(),
        "и будильник тоже не звонит: он выдал бы, что учётка есть"
    );
}

#[test]
fn invite_to_busy_user_does_not_touch_the_running_call() {
    let (mut h, call_id) = ready_pair();
    h.connect("carol");
    h.drain("carol");
    h.drain("bob");

    h.send(
        "carol",
        ClientMsg::Invite {
            call_id: CallId::new_v4(),
            to: uid("bob"),
            sdp: "v=0".into(),
        },
    );
    assert_eq!(err_code(&h.next("carol")), ErrorCode::Busy);
    assert_eq!(h.status(call_id), Some(CallStatus::Inviting));
    h.silent("bob");
}

#[test]
fn invite_while_already_calling_is_busy() {
    let (mut h, _call_id) = ready_pair();
    h.send(
        "alice",
        ClientMsg::Invite {
            call_id: CallId::new_v4(),
            to: uid("bob"),
            sdp: "v=0".into(),
        },
    );
    assert_eq!(err_code(&h.next("alice")), ErrorCode::Busy);
    assert_eq!(h.inner.stats().calls, 1);
}

#[test]
fn self_call_is_rejected() {
    let mut h = H::new();
    h.connect("alice");
    h.drain("alice");
    h.send(
        "alice",
        ClientMsg::Invite {
            call_id: CallId::new_v4(),
            to: uid("alice"),
            sdp: "v=0".into(),
        },
    );
    assert_eq!(err_code(&h.next("alice")), ErrorCode::SelfCall);
    assert_eq!(h.inner.stats().calls, 0);
}

#[test]
fn duplicate_call_id_is_invalid_state() {
    let (mut h, call_id) = ready_pair();
    h.connect("carol");
    h.drain("carol");
    h.send(
        "carol",
        ClientMsg::Invite {
            call_id,
            to: uid("dave"),
            sdp: "v=0".into(),
        },
    );
    assert_eq!(err_code(&h.next("carol")), ErrorCode::InvalidState);
}

#[test]
fn glare_resolves_to_a_single_call() {
    let mut h = H::new();
    h.connect("alice");
    h.connect("bob");
    h.drain("alice");
    h.drain("bob");

    h.send(
        "alice",
        ClientMsg::Invite {
            call_id: CallId::new_v4(),
            to: uid("bob"),
            sdp: "v=0".into(),
        },
    );
    h.send(
        "bob",
        ClientMsg::Invite {
            call_id: CallId::new_v4(),
            to: uid("alice"),
            sdp: "v=0".into(),
        },
    );

    assert_eq!(h.inner.stats().calls, 1);
    let bob = h.drain("bob");
    assert!(
        bob.iter().any(|m| matches!(
            m,
            ServerMsg::Error {
                code: ErrorCode::Busy,
                ..
            }
        )),
        "проигравший получает busy: {bob:?}"
    );
}

#[test]
fn reject_ends_the_call_as_declined() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "bob",
        ClientMsg::Reject {
            call_id,
            reason: Some(Reason::Declined),
        },
    );
    assert_eq!(ended_reason(&h.next("alice")), Reason::Declined);
    assert_eq!(h.inner.stats().calls, 0);
    assert!(h.is_idle("alice") && h.is_idle("bob"));
}

#[test]
fn reject_may_report_busy() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "bob",
        ClientMsg::Reject {
            call_id,
            reason: Some(Reason::Busy),
        },
    );
    assert_eq!(ended_reason(&h.next("alice")), Reason::Busy);
}

#[test]
fn caller_hangup_before_answer_is_cancelled() {
    let (mut h, call_id) = ready_pair();
    h.send("bob", ClientMsg::Ringing { call_id });
    h.drain("alice");

    h.send(
        "alice",
        ClientMsg::Hangup {
            call_id,
            reason: None,
        },
    );
    assert_eq!(ended_reason(&h.next("alice")), Reason::Cancelled);
    assert_eq!(
        ended_reason(h.drain("bob").last().unwrap()),
        Reason::Cancelled
    );
}

#[test]
fn callee_hangup_before_answer_is_a_plain_hangup() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "bob",
        ClientMsg::Hangup {
            call_id,
            reason: None,
        },
    );
    assert_eq!(ended_reason(&h.next("alice")), Reason::Hangup);
}

// --- §14 пуш-будильник

/// Alice звонит офлайн-Bob, которого можно разбудить. Возвращает окружение,
/// callId и эффекты этого `invite`.
fn waking_call() -> (H, CallId, Effects) {
    let mut h = H::with_directory(Arc::new(WakesEveryone));
    h.connect("alice");
    h.drain("alice");

    let call_id = CallId::new_v4();
    let fx = h.send(
        "alice",
        ClientMsg::Invite {
            call_id,
            to: uid("bob"),
            sdp: "v=0 offer".into(),
        },
    );
    (h, call_id, fx)
}

#[test]
fn an_offline_callee_with_a_push_token_is_woken_instead_of_refused() {
    let (mut h, call_id, fx) = waking_call();

    assert_eq!(h.status(call_id), Some(CallStatus::Waking));
    assert_eq!(
        fx.pushes,
        vec![PushWake {
            user: uid("bob"),
            call_id,
            from: uid("alice"),
        }]
    );
    // Звонящий слышит гудки: ни ошибки, ни какого-либо сообщения ему нет.
    h.silent("alice");
    assert!(!h.is_idle("alice"));
    assert!(!h.is_idle("bob"), "разбуженный уже занят этим звонком");

    // Таймер — на ожидание пробуждения, а не на полный дозвон.
    let Timer::Call {
        generation, delay, ..
    } = &fx.timers[0]
    else {
        panic!("expected a call timer");
    };
    assert_eq!(*generation, 0);
    assert_eq!(*delay, Duration::from_secs(20));
}

#[test]
fn the_woken_callee_gets_the_invite_on_connect() {
    let (mut h, call_id, _) = waking_call();

    let (active, fx) = h.connect_with_effects("bob");
    assert!(
        active.is_none(),
        "для разбуженного это обычный входящий, а не восстановление контекста"
    );
    match h.next("bob") {
        ServerMsg::Incoming {
            call_id: id,
            from,
            sdp,
        } => {
            assert_eq!(id, call_id);
            assert_eq!(from, uid("alice"));
            assert_eq!(sdp, "v=0 offer", "предложение звонящего дошло как есть");
        }
        other => panic!("expected incoming, got {other:?}"),
    }
    assert_eq!(h.status(call_id), Some(CallStatus::Inviting));

    // Бюджет дозвона начинается заново — с момента, когда абонент увидел вызов.
    let Timer::Call {
        generation, delay, ..
    } = &fx.timers[0]
    else {
        panic!("expected a call timer");
    };
    assert_eq!(*generation, 1, "wake-таймер обесценен");
    assert_eq!(*delay, Duration::from_secs(60));
}

#[test]
fn a_woken_call_goes_through_as_usual() {
    let (mut h, call_id, _) = waking_call();
    h.connect_with_effects("bob");
    h.drain("bob");

    h.send("bob", ClientMsg::Ringing { call_id });
    assert!(matches!(h.next("alice"), ServerMsg::Ringing { .. }));
    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0 answer".into(),
        },
    );
    assert!(matches!(h.next("alice"), ServerMsg::Accepted { .. }));
    h.send("alice", ClientMsg::Connected { call_id });
    assert_eq!(h.status(call_id), Some(CallStatus::Active));
}

#[test]
fn a_callee_who_never_wakes_up_is_unreachable() {
    let (mut h, call_id, _) = waking_call();

    h.inner.expire_call(call_id, 0);

    assert_eq!(ended_reason(&h.next("alice")), Reason::Unreachable);
    assert_eq!(h.inner.stats().calls, 0);
    assert!(h.is_idle("alice"));
    // Офлайн-абонент не должен остаться в реестре занятым (§16).
    assert!(!h.inner.users.contains_key(&uid("bob")));
}

/// Пока телефон просыпается, звонящий может передумать. Это отмена, а не
/// завершение разговора — и разбудившийся не должен увидеть вызов.
#[test]
fn the_caller_can_hang_up_while_the_callee_is_still_waking() {
    let (mut h, call_id, _) = waking_call();

    h.send(
        "alice",
        ClientMsg::Hangup {
            call_id,
            reason: None,
        },
    );
    assert_eq!(ended_reason(&h.next("alice")), Reason::Cancelled);
    assert_eq!(h.inner.stats().calls, 0);

    let (active, fx) = h.connect_with_effects("bob");
    assert!(active.is_none());
    h.silent("bob");
    assert!(fx.timers.is_empty());
}

/// Абонента, который уже разговаривает и просто ушёл в офлайн, будить нельзя:
/// второй звонок сбил бы первый. Ответ прежний, `user_offline`.
#[test]
fn a_busy_offline_callee_is_not_woken() {
    let mut h = H::with_directory(Arc::new(WakesEveryone));
    h.connect("alice");
    h.connect("bob");
    let first = invite(&mut h);
    h.drain("alice");
    h.drain("bob");

    // Bob обрывает соединение посреди звонка: он офлайн, но всё ещё занят.
    let conn_id = h.conn_id("bob");
    h.inner.disconnect(&uid("bob"), conn_id);

    h.connect("carol");
    h.drain("carol");
    let second = CallId::new_v4();
    let fx = h.send(
        "carol",
        ClientMsg::Invite {
            call_id: second,
            to: uid("bob"),
            sdp: "v=0".into(),
        },
    );

    assert_eq!(err_code(&h.next("carol")), ErrorCode::UserOffline);
    assert!(fx.pushes.is_empty(), "первый звонок сбивать нельзя");
    assert_eq!(h.status(first), Some(CallStatus::Inviting), "жив");
    assert!(h.status(second).is_none());
}

// --- §11 таймеры

#[test]
fn ring_timeout_budget_is_counted_from_creation() {
    let (mut h, call_id) = ready_pair();

    let fx = h.send("bob", ClientMsg::Ringing { call_id });
    let Timer::Call {
        generation, delay, ..
    } = &fx.timers[0]
    else {
        panic!("expected a call timer");
    };
    assert_eq!(*generation, 1);
    assert!(
        *delay <= Duration::from_secs(60),
        "бюджет не продлевается: {delay:?}"
    );
}

#[test]
fn stale_timer_dies_silently() {
    let (mut h, call_id) = ready_pair();
    h.send("bob", ClientMsg::Ringing { call_id }); // generation → 1
    h.drain("alice");

    h.inner.expire_call(call_id, 0); // таймер эпохи Inviting
    assert_eq!(h.status(call_id), Some(CallStatus::Ringing));
    h.silent("alice");

    h.inner.expire_call(call_id, 1);
    assert_eq!(ended_reason(&h.next("alice")), Reason::Timeout);
}

#[test]
fn ring_timeout_ends_the_call_for_both() {
    let (mut h, call_id) = ready_pair();
    h.drain("bob");
    h.inner.expire_call(call_id, 0);
    assert_eq!(ended_reason(&h.next("alice")), Reason::Timeout);
    assert_eq!(ended_reason(&h.next("bob")), Reason::Timeout);
    assert_eq!(h.inner.stats().calls, 0);
}

#[test]
fn connect_timeout_fires_when_media_never_arrives() {
    let (mut h, call_id) = ready_pair();
    let fx = h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0".into(),
        },
    );
    let Timer::Call {
        generation, delay, ..
    } = &fx.timers[0]
    else {
        panic!("expected a call timer");
    };
    assert_eq!(*delay, Duration::from_secs(30));
    let generation = *generation;

    h.drain("alice");
    h.drain("bob");
    h.inner.expire_call(call_id, generation);
    assert_eq!(ended_reason(&h.next("alice")), Reason::Timeout);
    assert_eq!(ended_reason(&h.next("bob")), Reason::Timeout);
}

#[test]
fn active_call_has_no_timer_and_survives_expiry_attempts() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0".into(),
        },
    );
    let fx = h.send("alice", ClientMsg::Connected { call_id });
    assert!(fx.timers.is_empty(), "у Active таймера нет");

    h.inner.expire_call(call_id, 1); // устаревшая эпоха Connecting
    assert_eq!(h.status(call_id), Some(CallStatus::Active));
}

// --- §5.3 / §10 переподключение

#[test]
fn second_connection_replaces_the_first_without_killing_the_call() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0".into(),
        },
    );
    h.send("bob", ClientMsg::Connected { call_id });
    h.drain("alice");
    h.drain("bob");

    // Забираем «сокет» старого соединения, чтобы увидеть, что ему пришло.
    let (_, mut old_rx) = h.conns.remove(&uid("bob")).expect("bob is connected");

    // Новое соединение вытесняет старое, звонок при этом не завершается.
    let active = h.connect("bob").expect("контекст звонка восстановлен");
    assert!(matches!(
        old_rx.try_recv().unwrap(),
        ServerMsg::Closed {
            reason: ClosedReason::Replaced
        }
    ));

    assert_eq!(active.call_id, call_id);
    assert_eq!(active.peer.as_str(), "alice");
    assert_eq!(active.status, CallStatus::Active);
    assert_eq!(active.role, Role::Callee);
    assert_eq!(h.status(call_id), Some(CallStatus::Active));
    h.silent("alice");
}

#[test]
fn stale_connection_messages_are_dropped() {
    let (mut h, call_id) = ready_pair();
    let stale = h.conn_id("bob");
    h.connect("bob"); // вытеснили
    h.drain("alice");

    let fx = h.inner.handle(
        &uid("bob"),
        stale,
        ClientMsg::Ringing { call_id },
        Lookup::default(),
    );
    assert_eq!(fx, Effects::default());
    h.silent("alice");
    assert_eq!(h.status(call_id), Some(CallStatus::Inviting));
}

#[test]
fn reconnect_within_grace_keeps_the_call() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0".into(),
        },
    );
    h.send("alice", ClientMsg::Connected { call_id });
    h.drain("alice");

    let conn = h.conn_id("bob");
    let fx = h.inner.disconnect(&uid("bob"), conn);
    let Timer::Offline {
        offline_gen, delay, ..
    } = &fx.timers[0]
    else {
        panic!("expected an offline timer");
    };
    assert_eq!(*delay, Duration::from_secs(30));
    let stale_gen = *offline_gen;

    assert_eq!(h.status(call_id), Some(CallStatus::Active), "звонок жив");

    h.connect("bob");
    h.inner.expire_offline(&uid("bob"), stale_gen); // опоздавший таймер
    assert_eq!(h.status(call_id), Some(CallStatus::Active));
    h.silent("alice");
}

#[test]
fn missing_the_grace_period_ends_the_call_with_peer_offline() {
    let (mut h, call_id) = ready_pair();
    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "v=0".into(),
        },
    );
    h.send("alice", ClientMsg::Connected { call_id });
    h.drain("alice");

    let conn = h.conn_id("bob");
    let fx = h.inner.disconnect(&uid("bob"), conn);
    let Timer::Offline { offline_gen, .. } = &fx.timers[0] else {
        panic!("expected an offline timer");
    };

    h.inner.expire_offline(&uid("bob"), *offline_gen);
    assert_eq!(ended_reason(&h.next("alice")), Reason::PeerOffline);
    assert_eq!(h.inner.stats().calls, 0);
    assert!(h.is_idle("alice"));
}

#[test]
fn idle_user_is_removed_on_disconnect() {
    let mut h = H::new();
    h.connect("alice");
    let conn = h.conn_id("alice");
    assert_eq!(h.inner.stats().users, 1);

    let fx = h.inner.disconnect(&uid("alice"), conn);
    assert!(fx.timers.is_empty());
    assert_eq!(h.inner.stats().users, 0);
    assert!(h.inner.users.is_empty(), "запись не должна протекать");
}

#[test]
fn registry_is_empty_after_an_offline_call_ends() {
    let (mut h, call_id) = ready_pair();
    let alice_conn = h.conn_id("alice");
    let bob_conn = h.conn_id("bob");

    let fx = h.inner.disconnect(&uid("alice"), alice_conn);
    h.inner.disconnect(&uid("bob"), bob_conn);
    let Timer::Offline { offline_gen, .. } = &fx.timers[0] else {
        panic!("expected an offline timer");
    };
    h.inner.expire_offline(&uid("alice"), *offline_gen);

    assert_eq!(h.inner.stats(), Stats { users: 0, calls: 0 });
    assert!(h.inner.users.is_empty(), "утечка записей о пользователях");
    assert!(h.inner.calls.is_empty());
    assert_eq!(h.status(call_id), None);
}

#[test]
fn disconnect_of_an_already_replaced_connection_is_a_noop() {
    let (mut h, _call_id) = ready_pair();
    let stale = h.conn_id("bob");
    h.connect("bob");

    let fx = h.inner.disconnect(&uid("bob"), stale);
    assert_eq!(fx, Effects::default(), "grace-таймер не должен запускаться");
    assert_eq!(h.inner.stats().users, 2);
}

// --- §13 лимиты

#[test]
fn invite_rate_limit() {
    let mut h = H::new();
    h.connect("alice");
    h.drain("alice");

    // 10 invite'ов офлайн-пользователю: звонки не создаются, квота тратится.
    for _ in 0..INVITE_RATE_LIMIT {
        h.send(
            "alice",
            ClientMsg::Invite {
                call_id: CallId::new_v4(),
                to: uid("ghost"),
                sdp: "v=0".into(),
            },
        );
    }
    let codes: Vec<ErrorCode> = h.drain("alice").iter().map(err_code).collect();
    assert!(codes.iter().all(|c| *c == ErrorCode::UserOffline));

    h.send(
        "alice",
        ClientMsg::Invite {
            call_id: CallId::new_v4(),
            to: uid("ghost"),
            sdp: "v=0".into(),
        },
    );
    assert_eq!(err_code(&h.next("alice")), ErrorCode::RateLimited);
}

#[test]
fn oversized_payloads_are_rejected() {
    let (mut h, call_id) = ready_pair();
    h.drain("bob");

    h.send(
        "bob",
        ClientMsg::Accept {
            call_id,
            sdp: "x".repeat(MAX_SDP_BYTES + 1),
        },
    );
    assert_eq!(err_code(&h.next("bob")), ErrorCode::RateLimited);
    assert_eq!(h.status(call_id), Some(CallStatus::Inviting));

    h.send(
        "alice",
        ClientMsg::Candidate {
            call_id,
            candidate: candidate(&"c".repeat(MAX_CANDIDATE_BYTES + 1)),
        },
    );
    assert_eq!(err_code(&h.next("alice")), ErrorCode::RateLimited);
    h.silent("bob");
}

#[test]
fn message_flood_eventually_closes_the_connection() {
    let mut h = H::new();
    h.connect("alice");
    h.drain("alice");

    let flood = |h: &mut H| {
        for _ in 0..MSG_RATE_LIMIT {
            h.send(
                "alice",
                ClientMsg::Hangup {
                    call_id: CallId::new_v4(),
                    reason: None,
                },
            );
        }
    };

    flood(&mut h); // выбирает квоту окна
    h.silent("alice"); // hangup по чужому id молчит

    // Дальше — предупреждения, затем закрытие.
    let mut closed = false;
    for _ in 0..MSG_RATE_STRIKES {
        h.send(
            "alice",
            ClientMsg::Hangup {
                call_id: CallId::new_v4(),
                reason: None,
            },
        );
        for msg in h.drain("alice") {
            match msg {
                ServerMsg::Error { code, .. } => assert_eq!(code, ErrorCode::RateLimited),
                ServerMsg::Closed { reason } => {
                    assert_eq!(reason, ClosedReason::RateLimited);
                    closed = true;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    assert!(closed, "соединение должно закрыться");
    assert_eq!(h.inner.stats().users, 0);
}

// --- shutdown

#[test]
fn shutdown_ends_everything() {
    let (mut h, _call_id) = ready_pair();
    h.inner.shutdown();

    let alice = h.drain("alice");
    assert!(matches!(alice.last(), Some(ServerMsg::Closed { .. })));
    assert_eq!(h.inner.stats(), Stats { users: 0, calls: 0 });
}
