//! Реестр пользователей и звонков — вся машина состояний (§7).
//!
//! Правило из §12.1: логика переходов живёт только здесь. `ws.rs` парсит,
//! вызывает метод реестра и отправляет результат.
//!
//! Внутри [`Inner`] всё синхронно: `UnboundedSender::send` не блокирует,
//! поэтому мьютекс никогда не удерживается через `.await` (§12.2). Побочные
//! эффекты, которым нужен `.await` (таймеры, пуши), возвращаются наружу
//! как [`Effects`] и запускаются уже без блокировки.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedSender;

use crate::auth::UserId;
use crate::config::{
    Config, INVITE_RATE_LIMIT, INVITE_RATE_WINDOW, MAX_CANDIDATE_BYTES, MAX_SDP_BYTES,
    MSG_RATE_LIMIT, MSG_RATE_STRIKES, MSG_RATE_WINDOW,
};
use crate::proto::{
    ActiveCall, CallId, CallStatus, ClientMsg, ClosedReason, ConnId, ErrorCode, IceCandidate,
    Reason, Role, ServerMsg,
};
use crate::push::PushSender;
use crate::store::Store;
use crate::turn;

// ------------------------------------------------------------------ справочник

/// Кто кому виден. Правило живёт в хранилище (взаимные контакты по номерам),
/// а машина состояний спрашивает его через трейт: иначе половина реестра
/// зависела бы от SQLite, а тесты §7.4 — от базы на диске.
pub trait Directory: Send + Sync {
    fn sees(&self, from: &UserId, to: &UserId) -> bool;

    /// §14: есть ли у абонента зарегистрированные push-токены, то есть можно
    /// ли его будить. Спрашивается на `invite` офлайн-абоненту — это и есть
    /// развилка между пушем и прежним `user_offline`.
    fn wakeable(&self, user: &UserId) -> bool;
}

impl Directory for Store {
    /// Сбой базы трактуется как «не видит»: пустить звонок мимо правила
    /// видимости хуже, чем не соединить.
    fn sees(&self, from: &UserId, to: &UserId) -> bool {
        match Store::sees(self, from, to) {
            Ok(visible) => visible,
            Err(err) => {
                tracing::error!(%from, %to, %err, "cannot check the directory");
                false
            }
        }
    }

    /// Сбой базы — «будить нечем»: звонящий получит привычное `user_offline`
    /// вместо гудков в пустоту.
    fn wakeable(&self, user: &UserId) -> bool {
        match Store::has_push_tokens(self, user) {
            Ok(any) => any,
            Err(err) => {
                tracing::error!(%user, %err, "cannot check push tokens");
                false
            }
        }
    }
}

/// Что справочник рассказал про `invite` до захвата мьютекса.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lookup {
    /// Виден ли вызываемый звонящему (взаимные контакты).
    pub sees: bool,
    /// Можно ли разбудить вызываемого пушем, если он офлайн.
    pub wakeable: bool,
}

// ------------------------------------------------------------------ состояние

/// §7.1
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserState {
    Idle,
    /// Участвует в звонке в любом статусе.
    Busy(CallId),
}

/// §7.2. Отдельного состояния `Ended` нет — звонок удаляется из реестра.
#[derive(Debug)]
struct Call {
    id: CallId,
    caller: UserId,
    callee: UserId,
    status: CallStatus,
    /// Инкрементируется при КАЖДОЙ смене статуса; см. §11.
    generation: u64,
    created_at: Instant,
    /// §14: предложение звонящего, придержанное на время `Waking`. У обычного
    /// звонка SDP уходит вызываемому сразу и здесь не задерживается.
    offer: Option<String>,
    /// Начало отсчёта бюджета дозвона (§11). Обычно совпадает с `created_at`,
    /// но у разбуженного пушем абонента отсчёт начинается заново — с момента,
    /// когда он наконец увидел входящий, а не когда его начали будить.
    ring_from: Instant,
    /// Момент перехода в `Active`. Отличает «сколько идёт разговор» от
    /// «сколько прошло с начала дозвона» — нужно только админскому API.
    answered_at: Option<Instant>,
}

impl Call {
    fn peer_of(&self, user: &UserId) -> Option<&UserId> {
        if user == &self.caller {
            Some(&self.callee)
        } else if user == &self.callee {
            Some(&self.caller)
        } else {
            None
        }
    }

    fn role_of(&self, user: &UserId) -> Option<Role> {
        if user == &self.caller {
            Some(Role::Caller)
        } else if user == &self.callee {
            Some(Role::Callee)
        } else {
            None
        }
    }
}

struct Conn {
    id: ConnId,
    tx: UnboundedSender<ServerMsg>,
    /// Скользящее окно для лимита «сообщений от одного соединения» (§13).
    msgs: VecDeque<Instant>,
    strikes: u32,
}

struct UserEntry {
    /// `None` — пользователь офлайн. Запись остаётся, пока он в звонке (§10).
    conn: Option<Conn>,
    state: UserState,
    /// Растёт при каждом connect/disconnect; отменяет устаревшие grace-таймеры.
    offline_gen: u64,
    /// Скользящее окно для лимита invite'ов (§13). Живёт на пользователе,
    /// а не на соединении, чтобы переподключение не сбрасывало счётчик.
    invites: VecDeque<Instant>,
}

impl UserEntry {
    fn new() -> Self {
        UserEntry {
            conn: None,
            state: UserState::Idle,
            offline_gen: 0,
            invites: VecDeque::new(),
        }
    }
}

// ------------------------------------------------------------------- эффекты

/// Отложенная задача (§11). Отмены нет: таймер, чей `generation` устарел,
/// молча умирает при срабатывании.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Timer {
    Call {
        call_id: CallId,
        generation: u64,
        delay: Duration,
    },
    Offline {
        user: UserId,
        offline_gen: u64,
        delay: Duration,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushWake {
    pub user: UserId,
    pub call_id: CallId,
    pub from: UserId,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Effects {
    pub timers: Vec<Timer>,
    pub pushes: Vec<PushWake>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub users: usize,
    pub calls: usize,
}

/// Живой звонок глазами администратора (`GET /admin/calls`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSnapshot {
    pub call_id: CallId,
    pub caller: UserId,
    pub callee: UserId,
    pub status: CallStatus,
    /// С момента `invite`.
    pub age: Duration,
    /// С момента перехода в `Active`; `None` — разговор ещё не начался.
    pub talk: Option<Duration>,
    pub caller_online: bool,
    pub callee_online: bool,
}

/// Подключённый пользователь (`GET /admin/users`). Офлайн-пользователей реестр
/// не хранит — их добирают из хранилища.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSnapshot {
    pub user_id: UserId,
    pub online: bool,
    pub call: Option<CallId>,
}

// -------------------------------------------------------------------- Inner

pub struct Inner {
    cfg: Arc<Config>,
    users: HashMap<UserId, UserEntry>,
    calls: HashMap<CallId, Call>,
}

impl Inner {
    fn new(cfg: Arc<Config>) -> Self {
        Inner {
            cfg,
            users: HashMap::new(),
            calls: HashMap::new(),
        }
    }

    fn stats(&self) -> Stats {
        Stats {
            users: self.users.values().filter(|u| u.conn.is_some()).count(),
            calls: self.calls.len(),
        }
    }

    /// Живые звонки, свежие сверху.
    fn calls_snapshot(&self) -> Vec<CallSnapshot> {
        let online = |user: &UserId| {
            self.users
                .get(user)
                .is_some_and(|entry| entry.conn.is_some())
        };
        let mut calls: Vec<CallSnapshot> = self
            .calls
            .values()
            .map(|call| CallSnapshot {
                call_id: call.id,
                caller: call.caller.clone(),
                callee: call.callee.clone(),
                status: call.status,
                age: call.created_at.elapsed(),
                talk: call.answered_at.map(|at| at.elapsed()),
                caller_online: online(&call.caller),
                callee_online: online(&call.callee),
            })
            .collect();
        calls.sort_by_key(|c| c.age);
        calls
    }

    fn users_snapshot(&self) -> Vec<UserSnapshot> {
        let mut users: Vec<UserSnapshot> = self
            .users
            .iter()
            .map(|(user_id, entry)| UserSnapshot {
                user_id: user_id.clone(),
                online: entry.conn.is_some(),
                call: match entry.state {
                    UserState::Idle => None,
                    UserState::Busy(call_id) => Some(call_id),
                },
            })
            .collect();
        users.sort_by(|a, b| a.user_id.cmp(&b.user_id));
        users
    }

    // --- отправка

    fn send(&self, user: &UserId, msg: ServerMsg) {
        let Some(entry) = self.users.get(user) else {
            return;
        };
        let Some(conn) = entry.conn.as_ref() else {
            return; // офлайн: сообщение теряется, это нормально (§10)
        };
        if conn.tx.send(msg).is_err() {
            // Приёмник исчез — соединение уже умирает, disconnect придёт следом.
            tracing::debug!(%user, "send failed: receiver dropped");
        }
    }

    fn error(&self, user: &UserId, call_id: Option<CallId>, code: ErrorCode, msg: &str) {
        self.send(user, ServerMsg::error(call_id, code, msg));
    }

    // --- жизненный цикл соединения

    /// §5.3: новое соединение вытесняет старое. Активный звонок не рвётся.
    pub fn connect(
        &mut self,
        user: &UserId,
        conn_id: ConnId,
        tx: UnboundedSender<ServerMsg>,
    ) -> Option<ActiveCall> {
        let entry = self
            .users
            .entry(user.clone())
            .or_insert_with(UserEntry::new);

        if let Some(old) = entry.conn.take() {
            // Сообщение уйдёт, после чего write-задача увидит закрытый канал
            // и закроет сокет.
            let _ = old.tx.send(ServerMsg::Closed {
                reason: ClosedReason::Replaced,
            });
            tracing::info!(%user, old_conn = %old.id, new_conn = %conn_id, "connection replaced");
        }

        // Снимает grace-таймер, если пользователь возвращался из офлайна (§10).
        entry.offline_gen += 1;
        entry.conn = Some(Conn {
            id: conn_id,
            tx,
            msgs: VecDeque::new(),
            strikes: 0,
        });

        let state = entry.state;
        match state {
            UserState::Idle => None,
            UserState::Busy(call_id) => match self.calls.get(&call_id) {
                // Разбуженного пушем ждёт не «восстановление контекста», а
                // обычный входящий: его отдаёт `deliver_waking` сразу после
                // `ready`, и дублировать тот же звонок в `activeCall` незачем.
                Some(call)
                    if call.status == CallStatus::Waking
                        && call.role_of(user) == Some(Role::Callee) =>
                {
                    None
                }
                Some(call) => Some(ActiveCall {
                    call_id,
                    peer: call.peer_of(user)?.clone(),
                    status: call.status,
                    role: call.role_of(user)?,
                }),
                None => {
                    // Звонка уже нет — рассинхрон, чиним состояние.
                    tracing::warn!(%user, %call_id, "user was busy with a missing call");
                    self.users.get_mut(user)?.state = UserState::Idle;
                    None
                }
            },
        }
    }

    /// §14: отдать придержанное приглашение абоненту, которого разбудил пуш.
    ///
    /// Отдельным шагом после [`Inner::connect`], а не внутри него: `ready`
    /// обязано быть первым сообщением после апгрейда (§6.2), а оно уходит
    /// напрямую в канал соединения, минуя реестр.
    pub fn deliver_waking(&mut self, user: &UserId) -> Effects {
        let mut fx = Effects::default();

        let Some(UserState::Busy(call_id)) = self.users.get(user).map(|e| e.state) else {
            return fx;
        };
        // Звонок мог не дожить до подключения: пока телефон просыпался,
        // истёк wake-таймер или звонящий передумал.
        let Some(call) = self.calls.get_mut(&call_id) else {
            return fx;
        };
        if call.status != CallStatus::Waking || call.role_of(user) != Some(Role::Callee) {
            return fx;
        }

        let caller = call.caller.clone();
        let Some(sdp) = call.offer.take() else {
            // Такого не бывает: `Waking` заводится только вместе с offer.
            tracing::error!(%call_id, "a waking call without an offer");
            self.end_call(call_id, Reason::ServerError);
            return fx;
        };

        // Бюджет дозвона отсчитывается заново: гудки для вызываемого только
        // сейчас и начинаются.
        call.ring_from = Instant::now();
        let generation = self.advance(call_id, CallStatus::Inviting);
        tracing::info!(%call_id, callee = %user, "the woken callee is connected, delivering the invite");
        self.send(
            user,
            ServerMsg::Incoming {
                call_id,
                from: caller,
                sdp,
            },
        );

        fx.timers.push(Timer::Call {
            call_id,
            generation,
            delay: self.cfg.ring_timeout,
        });
        fx
    }

    /// §10: пользователь помечается офлайн, но из звонка не удаляется.
    pub fn disconnect(&mut self, user: &UserId, conn_id: ConnId) -> Effects {
        let mut fx = Effects::default();

        let Some(entry) = self.users.get_mut(user) else {
            return fx;
        };
        // Закрытие уже вытесненного соединения ничего не значит.
        if entry.conn.as_ref().map(|c| c.id) != Some(conn_id) {
            return fx;
        }

        entry.conn = None;
        entry.offline_gen += 1;
        let offline_gen = entry.offline_gen;

        match entry.state {
            UserState::Idle => {
                self.users.remove(user);
            }
            UserState::Busy(call_id) => {
                tracing::info!(%user, %call_id, grace_secs = self.cfg.reconnect_grace.as_secs(),
                    "user went offline during a call");
                fx.timers.push(Timer::Offline {
                    user: user.clone(),
                    offline_gen,
                    delay: self.cfg.reconnect_grace,
                });
            }
        }
        fx
    }

    /// Закрыть соединение по инициативе сервера (§13).
    fn force_disconnect(
        &mut self,
        user: &UserId,
        conn_id: ConnId,
        reason: ClosedReason,
    ) -> Effects {
        self.send(user, ServerMsg::Closed { reason });
        tracing::warn!(%user, %conn_id, ?reason, "closing connection");
        self.disconnect(user, conn_id)
    }

    // --- диспетчер

    /// `lookup` — ответ справочника для `invite`; для остальных сообщений он
    /// не значит ничего. Спрашивает справочник [`Registry::handle`] — до
    /// захвата мьютекса, потому что за ответом стоит запрос в SQLite.
    pub fn handle(
        &mut self,
        user: &UserId,
        conn_id: ConnId,
        msg: ClientMsg,
        lookup: Lookup,
    ) -> Effects {
        // Сообщения из вытесненного соединения игнорируются целиком.
        let current = self
            .users
            .get(user)
            .and_then(|e| e.conn.as_ref())
            .map(|c| c.id);
        if current != Some(conn_id) {
            tracing::debug!(%user, %conn_id, "message from a stale connection dropped");
            return Effects::default();
        }

        match self.charge_message(user, conn_id) {
            Charge::Ok => {}
            Charge::Limited => {
                self.error(
                    user,
                    None,
                    ErrorCode::RateLimited,
                    "too many messages, slow down",
                );
                return Effects::default();
            }
            Charge::Close => {
                return self.force_disconnect(user, conn_id, ClosedReason::RateLimited);
            }
        }

        match msg {
            ClientMsg::Invite { call_id, to, sdp } => self.invite(user, call_id, to, sdp, lookup),
            ClientMsg::Ringing { call_id } => self.ringing(user, call_id),
            ClientMsg::Accept { call_id, sdp } => self.accept(user, call_id, sdp),
            ClientMsg::Reject { call_id, reason } => self.reject(user, call_id, reason),
            ClientMsg::Candidate { call_id, candidate } => self.candidate(user, call_id, candidate),
            ClientMsg::Connected { call_id } => self.connected(user, call_id),
            ClientMsg::Hangup { call_id, .. } => self.hangup(user, call_id),
        }
    }

    // --- переходы (§7.3, §7.4)

    fn invite(
        &mut self,
        from: &UserId,
        call_id: CallId,
        to: UserId,
        sdp: String,
        lookup: Lookup,
    ) -> Effects {
        let mut fx = Effects::default();

        if sdp.len() > MAX_SDP_BYTES {
            self.error(from, Some(call_id), ErrorCode::RateLimited, "sdp too large");
            return fx;
        }
        if &to == from {
            self.error(
                from,
                Some(call_id),
                ErrorCode::SelfCall,
                "cannot call yourself",
            );
            return fx;
        }
        if !self.charge_invite(from) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::RateLimited,
                "too many invites",
            );
            return fx;
        }
        if let Some(UserState::Busy(existing)) = self.users.get(from).map(|e| e.state) {
            tracing::debug!(%from, %existing, "invite from a busy caller");
            self.error(
                from,
                Some(call_id),
                ErrorCode::Busy,
                "you are already in a call",
            );
            return fx;
        }
        if self.calls.contains_key(&call_id) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::InvalidState,
                "callId is already in use",
            );
            return fx;
        }

        // Проверка справочника — до всего, что может выдать существование
        // абонента: невидимый неотличим от несуществующего, и ни `busy`,
        // ни пуш-будильник до него не доходят.
        if !lookup.sees {
            tracing::debug!(%from, %to, "invite to someone outside the directory");
            self.error(
                from,
                Some(call_id),
                ErrorCode::UserOffline,
                "callee is not connected",
            );
            return fx;
        }

        // §9.2 + §14: вызываемый офлайн. Разбудить его пушем можно, только
        // если он сам этого захотел — то есть зарегистрировал push-токен.
        // Иначе всё как раньше: `user_offline` сразу, без придержанного
        // звонка. Это и есть фоллбэк для клиента на постоянном соединении.
        let callee = self.users.get(&to);
        if callee.is_none_or(|e| e.conn.is_none()) {
            // Занятый абонент, ушедший в офлайн посреди разговора, до сих пор
            // числится в звонке: будить его вторым — только сбивать первый.
            let busy = matches!(callee.map(|e| e.state), Some(UserState::Busy(_)));
            if busy || !lookup.wakeable {
                self.error(
                    from,
                    Some(call_id),
                    ErrorCode::UserOffline,
                    "callee is not connected",
                );
                return fx;
            }

            tracing::info!(%call_id, caller = %from, callee = %to, "waking the callee with a push");
            self.open_call(call_id, from, &to, CallStatus::Waking, Some(sdp));
            fx.pushes.push(PushWake {
                user: to.clone(),
                call_id,
                from: from.clone(),
            });
            // Звонящему в этот момент не уходит ничего: для него всё выглядит
            // как обычный дозвон, просто первые секунды подольше.
            fx.timers.push(Timer::Call {
                call_id,
                generation: 0,
                delay: self.cfg.wake_timeout,
            });
            return fx;
        }
        // §9.3 / §9.4: занят — первый invite выиграл, второй получает busy.
        if matches!(callee.map(|e| e.state), Some(UserState::Busy(_))) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::Busy,
                "callee is in another call",
            );
            return fx;
        }

        self.open_call(call_id, from, &to, CallStatus::Inviting, None);
        tracing::info!(%call_id, caller = %from, callee = %to, "call created");
        self.send(
            &to,
            ServerMsg::Incoming {
                call_id,
                from: from.clone(),
                sdp,
            },
        );

        fx.timers.push(Timer::Call {
            call_id,
            generation: 0,
            delay: self.cfg.ring_timeout,
        });
        fx
    }

    /// Заводит звонок и занимает обе стороны.
    ///
    /// `offer` придерживает SDP до подключения вызываемого и заполняется
    /// только для `Waking` (§14).
    fn open_call(
        &mut self,
        call_id: CallId,
        caller: &UserId,
        callee: &UserId,
        status: CallStatus,
        offer: Option<String>,
    ) {
        let now = Instant::now();
        self.calls.insert(
            call_id,
            Call {
                id: call_id,
                caller: caller.clone(),
                callee: callee.clone(),
                status,
                generation: 0,
                created_at: now,
                offer,
                ring_from: now,
                answered_at: None,
            },
        );
        // Записи вызываемого может не быть вовсе: офлайн-пользователей реестр
        // не держит. Без неё `set_state` промолчал бы, и абонент, которого
        // сейчас будят, считался бы свободным для второго звонящего.
        self.users
            .entry(callee.clone())
            .or_insert_with(UserEntry::new);
        self.set_state(caller, UserState::Busy(call_id));
        self.set_state(callee, UserState::Busy(call_id));
    }

    fn ringing(&mut self, from: &UserId, call_id: CallId) -> Effects {
        let mut fx = Effects::default();
        let Some(call) = self.participant_call(from, call_id) else {
            return fx;
        };
        if call.role_of(from) != Some(Role::Callee) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::InvalidState,
                "only the callee can send ringing",
            );
            return fx;
        }
        if call.status != CallStatus::Inviting {
            self.error(
                from,
                Some(call_id),
                ErrorCode::InvalidState,
                "call is not in inviting state",
            );
            return fx;
        }

        let caller = call.caller.clone();
        let generation = self.advance(call_id, CallStatus::Ringing);
        self.send(&caller, ServerMsg::Ringing { call_id });

        // §11: общий бюджет RING_TIMEOUT_SECS отсчитывается от создания звонка.
        fx.timers.push(Timer::Call {
            call_id,
            generation,
            delay: self.ring_remaining(call_id),
        });
        fx
    }

    fn accept(&mut self, from: &UserId, call_id: CallId, sdp: String) -> Effects {
        let mut fx = Effects::default();
        if sdp.len() > MAX_SDP_BYTES {
            self.error(from, Some(call_id), ErrorCode::RateLimited, "sdp too large");
            return fx;
        }
        let Some(call) = self.participant_call(from, call_id) else {
            return fx;
        };
        if call.role_of(from) != Some(Role::Callee) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::InvalidState,
                "only the callee can accept",
            );
            return fx;
        }
        if !matches!(call.status, CallStatus::Inviting | CallStatus::Ringing) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::InvalidState,
                "call has already been answered",
            );
            return fx;
        }

        let caller = call.caller.clone();
        let generation = self.advance(call_id, CallStatus::Connecting);
        self.send(&caller, ServerMsg::Accepted { call_id, sdp });

        fx.timers.push(Timer::Call {
            call_id,
            generation,
            delay: self.cfg.connect_timeout,
        });
        fx
    }

    fn reject(&mut self, from: &UserId, call_id: CallId, reason: Option<Reason>) -> Effects {
        let fx = Effects::default();
        let Some(call) = self.participant_call(from, call_id) else {
            return fx;
        };
        if call.role_of(from) != Some(Role::Callee) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::InvalidState,
                "only the callee can reject",
            );
            return fx;
        }
        if !matches!(call.status, CallStatus::Inviting | CallStatus::Ringing) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::InvalidState,
                "call has already been answered",
            );
            return fx;
        }

        // Клиент может уточнить причину, но только в пределах словаря отказа.
        let reason = match reason {
            Some(Reason::Busy) => Reason::Busy,
            _ => Reason::Declined,
        };
        self.end_call(call_id, reason);
        fx
    }

    fn candidate(&mut self, from: &UserId, call_id: CallId, candidate: IceCandidate) -> Effects {
        let fx = Effects::default();
        if candidate.candidate.len() > MAX_CANDIDATE_BYTES {
            self.error(
                from,
                Some(call_id),
                ErrorCode::RateLimited,
                "candidate too large",
            );
            return fx;
        }
        let Some(call) = self.participant_call(from, call_id) else {
            return fx;
        };
        // §7.4: разрешён в любом статусе — trickle ICE начинается до ответа.
        let Some(peer) = call.peer_of(from).cloned() else {
            return fx;
        };
        self.send(&peer, ServerMsg::Candidate { call_id, candidate });
        fx
    }

    fn connected(&mut self, from: &UserId, call_id: CallId) -> Effects {
        let fx = Effects::default();
        let Some(call) = self.calls.get(&call_id) else {
            return fx; // §7.4: игнорировать
        };
        if call.peer_of(from).is_none() {
            return fx;
        }
        match call.status {
            CallStatus::Connecting => {
                let elapsed = call.created_at.elapsed();
                self.advance(call_id, CallStatus::Active);
                if let Some(call) = self.calls.get_mut(&call_id) {
                    call.answered_at = Some(Instant::now());
                }
                tracing::info!(%call_id, setup_ms = elapsed.as_millis() as u64, "media established");
            }
            // Второй `connected` (от второй стороны) — норма, ничего не делаем.
            CallStatus::Active => {}
            _ => tracing::debug!(%call_id, %from, "connected in a pre-answer state, ignored"),
        }
        fx
    }

    /// §7.4: `hangup` идемпотентен — приходит дважды в норме и не должен
    /// порождать ошибок.
    fn hangup(&mut self, from: &UserId, call_id: CallId) -> Effects {
        let fx = Effects::default();
        let Some(call) = self.calls.get(&call_id) else {
            return fx;
        };
        let Some(role) = call.role_of(from) else {
            return fx;
        };

        // §9.5: звонящий положил трубку до ответа — это отмена, не завершение.
        // Передумать можно и пока абонента ещё будят (§14).
        let reason = if role == Role::Caller
            && matches!(
                call.status,
                CallStatus::Waking | CallStatus::Inviting | CallStatus::Ringing
            ) {
            Reason::Cancelled
        } else {
            Reason::Hangup
        };
        self.end_call(call_id, reason);
        fx
    }

    // --- таймеры (§11)

    /// Срабатывание таймера статуса. Если `generation` изменился — звонок
    /// успел уйти дальше, таймер молча умирает.
    pub fn expire_call(&mut self, call_id: CallId, generation: u64) {
        let Some(call) = self.calls.get(&call_id) else {
            return;
        };
        if call.generation != generation {
            return;
        }
        match call.status {
            CallStatus::Connecting => {
                // §9.7: главный сигнал о поломке coturn.
                tracing::warn!(%call_id, "ICE did not converge within CONNECT_TIMEOUT_SECS");
            }
            // §14: пуш ушёл, но телефон так и не подключился. Для звонящего
            // это «абонент недоступен», а не «не взял трубку».
            CallStatus::Waking => {
                tracing::info!(%call_id, "push wake timed out");
                self.end_call(call_id, Reason::Unreachable);
                return;
            }
            _ => tracing::info!(%call_id, status = ?call.status, "ring timeout"),
        }
        self.end_call(call_id, Reason::Timeout);
    }

    /// Срабатывание grace-таймера (§10).
    pub fn expire_offline(&mut self, user: &UserId, offline_gen: u64) {
        let Some(entry) = self.users.get(user) else {
            return;
        };
        if entry.conn.is_some() || entry.offline_gen != offline_gen {
            return; // вернулся или уже другая эпоха
        }
        let state = entry.state;
        if let UserState::Busy(call_id) = state {
            tracing::info!(%user, %call_id, "peer did not come back within the grace period");
            self.end_call(call_id, Reason::PeerOffline);
        }
        // end_call уберёт офлайн-пользователя из реестра; на всякий случай:
        self.gc_user(user);
    }

    /// Все звонки завершаются, всем соединениям отправляется `closed`.
    pub fn shutdown(&mut self) {
        let call_ids: Vec<CallId> = self.calls.keys().copied().collect();
        for call_id in call_ids {
            self.end_call(call_id, Reason::ServerError);
        }
        let users: Vec<UserId> = self.users.keys().cloned().collect();
        for user in users {
            self.send(
                &user,
                ServerMsg::Closed {
                    reason: ClosedReason::ServerShutdown,
                },
            );
        }
        self.users.clear();
    }

    // --- служебное

    /// Звонок, в котором `user` — участник. Иначе клиенту уходит `unknown_call`.
    fn participant_call(&self, user: &UserId, call_id: CallId) -> Option<&Call> {
        match self.calls.get(&call_id) {
            Some(call) if call.peer_of(user).is_some() => Some(call),
            _ => {
                self.error(
                    user,
                    Some(call_id),
                    ErrorCode::UnknownCall,
                    "no such call for this user",
                );
                None
            }
        }
    }

    /// Смена статуса + инкремент `generation`. Возвращает новый `generation`.
    fn advance(&mut self, call_id: CallId, status: CallStatus) -> u64 {
        let call = self
            .calls
            .get_mut(&call_id)
            .expect("advance is only called for an existing call");
        call.status = status;
        call.generation += 1;
        tracing::debug!(%call_id, ?status, generation = call.generation, "call status changed");
        call.generation
    }

    fn ring_remaining(&self, call_id: CallId) -> Duration {
        match self.calls.get(&call_id) {
            Some(call) => self
                .cfg
                .ring_timeout
                .saturating_sub(call.ring_from.elapsed()),
            None => Duration::ZERO,
        }
    }

    fn end_call(&mut self, call_id: CallId, reason: Reason) {
        let Some(call) = self.calls.remove(&call_id) else {
            return;
        };
        tracing::info!(
            %call_id, caller = %call.caller, callee = %call.callee,
            status = ?call.status, ?reason,
            duration_ms = call.created_at.elapsed().as_millis() as u64,
            "call ended"
        );

        // `ended` уходит обеим сторонам, включая инициатора: так завершение
        // остаётся идемпотентным и клиенту не нужно гадать.
        for user in [&call.caller, &call.callee] {
            if let Some(entry) = self.users.get_mut(user)
                && entry.state == UserState::Busy(call.id)
            {
                entry.state = UserState::Idle;
            }
            self.send(user, ServerMsg::Ended { call_id, reason });
            self.gc_user(user);
        }
    }

    fn set_state(&mut self, user: &UserId, state: UserState) {
        if let Some(entry) = self.users.get_mut(user) {
            entry.state = state;
        }
    }

    /// Офлайн-пользователь вне звонка реестру не нужен — иначе утечка записей
    /// (последний пункт §16).
    fn gc_user(&mut self, user: &UserId) {
        if let Some(entry) = self.users.get(user)
            && entry.conn.is_none()
            && entry.state == UserState::Idle
        {
            self.users.remove(user);
        }
    }

    // --- лимиты (§13)

    fn charge_invite(&mut self, user: &UserId) -> bool {
        let Some(entry) = self.users.get_mut(user) else {
            return false;
        };
        let now = Instant::now();
        prune(&mut entry.invites, now, INVITE_RATE_WINDOW);
        if entry.invites.len() >= INVITE_RATE_LIMIT {
            tracing::warn!(%user, "invite rate limit exceeded");
            return false;
        }
        entry.invites.push_back(now);
        true
    }

    fn charge_message(&mut self, user: &UserId, conn_id: ConnId) -> Charge {
        let Some(conn) = self.users.get_mut(user).and_then(|e| e.conn.as_mut()) else {
            return Charge::Ok;
        };
        debug_assert_eq!(conn.id, conn_id);
        let now = Instant::now();
        prune(&mut conn.msgs, now, MSG_RATE_WINDOW);
        if conn.msgs.len() >= MSG_RATE_LIMIT {
            conn.strikes += 1;
            return if conn.strikes >= MSG_RATE_STRIKES {
                Charge::Close
            } else {
                Charge::Limited
            };
        }
        conn.msgs.push_back(now);
        Charge::Ok
    }
}

enum Charge {
    Ok,
    Limited,
    Close,
}

fn prune(window: &mut VecDeque<Instant>, now: Instant, span: Duration) {
    while let Some(front) = window.front() {
        if now.duration_since(*front) >= span {
            window.pop_front();
        } else {
            break;
        }
    }
}

// ----------------------------------------------------------------- Registry

/// Асинхронная обёртка: один мьютекс на всё (§12.2) плюс запуск эффектов.
pub struct Registry {
    inner: Mutex<Inner>,
    cfg: Arc<Config>,
    push: Arc<dyn PushSender>,
    directory: Arc<dyn Directory>,
}

impl Registry {
    pub fn new(
        cfg: Arc<Config>,
        push: Arc<dyn PushSender>,
        directory: Arc<dyn Directory>,
    ) -> Arc<Self> {
        Arc::new(Registry {
            inner: Mutex::new(Inner::new(Arc::clone(&cfg))),
            cfg,
            push,
            directory,
        })
    }

    pub async fn stats(&self) -> Stats {
        self.inner.lock().await.stats()
    }

    pub async fn calls_snapshot(&self) -> Vec<CallSnapshot> {
        self.inner.lock().await.calls_snapshot()
    }

    pub async fn users_snapshot(&self) -> Vec<UserSnapshot> {
        self.inner.lock().await.users_snapshot()
    }

    /// Регистрирует соединение и отправляет `ready` — первое сообщение после
    /// апгрейда (§6.2).
    ///
    /// Следом, если абонента будили пушем, уходит придержанное приглашение
    /// (§14). Порядок держится тем, что `ready` кладётся в канал напрямую,
    /// а `incoming` — уже через реестр, и оба под одним мьютексом.
    pub async fn connect(
        self: &Arc<Self>,
        user: &UserId,
        conn_id: ConnId,
        tx: UnboundedSender<ServerMsg>,
    ) {
        let turn = turn::credentials(&self.cfg, user);
        let fx = {
            let mut inner = self.inner.lock().await;
            let active_call = inner.connect(user, conn_id, tx.clone());
            let _ = tx.send(ServerMsg::Ready {
                user_id: user.clone(),
                turn,
                active_call,
            });
            inner.deliver_waking(user)
        };
        self.spawn_effects(fx);
    }

    pub async fn disconnect(self: &Arc<Self>, user: &UserId, conn_id: ConnId) {
        let fx = {
            let mut inner = self.inner.lock().await;
            inner.disconnect(user, conn_id)
        };
        self.spawn_effects(fx);
    }

    pub async fn handle(self: &Arc<Self>, user: &UserId, conn_id: ConnId, msg: ClientMsg) {
        // За справочником стоит SQLite, а мьютекс реестра — один на все
        // звонки сервера. Спроси мы справочник внутри `Inner::invite`,
        // занятая база (в неё пишет `justcallctl`) останавливала бы не один
        // `invite`, а вообще всё: сигналинг идущих разговоров в том числе.
        // Поэтому ответ добывается заранее и снаружи.
        let lookup = match &msg {
            ClientMsg::Invite { to, .. } => self.lookup(user, to).await,
            _ => Lookup::default(),
        };

        let fx = {
            let mut inner = self.inner.lock().await;
            inner.handle(user, conn_id, msg, lookup)
        };
        self.spawn_effects(fx);
    }

    /// Запрос к справочнику в блокирующем пуле.
    ///
    /// Цена — лишний запрос к базе на `invite`, который отказал бы и по
    /// лимиту: раньше `charge_invite` успевал отсечь его до всякого чтения.
    /// Запросов не больше, чем сообщений от соединения (§13), а чтение по
    /// индексу стоит микросекунды, так что размен честный.
    ///
    /// Оба вопроса — за один заход в пул: они всегда нужны вместе, а второй
    /// поход к той же базе стоил бы ещё одного ожидания мьютекса SQLite.
    async fn lookup(&self, from: &UserId, to: &UserId) -> Lookup {
        let directory = Arc::clone(&self.directory);
        let (from, to) = (from.clone(), to.clone());
        tokio::task::spawn_blocking(move || {
            let sees = directory.sees(&from, &to);
            Lookup {
                sees,
                // Невидимому абоненту `invite` откажут в любом случае —
                // читать его токены незачем.
                wakeable: sees && directory.wakeable(&to),
            }
        })
        .await
        .unwrap_or_else(|err| {
            tracing::error!(%err, "directory task failed");
            Lookup::default()
        })
    }

    pub async fn shutdown(&self) {
        self.inner.lock().await.shutdown();
    }

    fn spawn_effects(self: &Arc<Self>, fx: Effects) {
        for timer in fx.timers {
            let this = Arc::clone(self);
            tokio::spawn(async move {
                match timer {
                    Timer::Call {
                        call_id,
                        generation,
                        delay,
                    } => {
                        tokio::time::sleep(delay).await;
                        this.inner.lock().await.expire_call(call_id, generation);
                    }
                    Timer::Offline {
                        user,
                        offline_gen,
                        delay,
                    } => {
                        tokio::time::sleep(delay).await;
                        this.inner.lock().await.expire_offline(&user, offline_gen);
                    }
                }
            });
        }

        for wake in fx.pushes {
            let push = Arc::clone(&self.push);
            tokio::spawn(async move {
                if let Err(err) = push.wake(&wake.user, wake.call_id, &wake.from).await {
                    tracing::warn!(user = %wake.user, %err, "push failed");
                }
            });
        }
    }
}

// -------------------------------------------------------------------- тесты

#[cfg(test)]
mod tests;
