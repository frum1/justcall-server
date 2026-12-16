//! The registry of users and calls — the whole state machine (§7).
//!
//! The rule from §12.1: transition logic lives only here. `ws.rs` parses, calls
//! a registry method and sends the result.
//!
//! Everything inside [`Inner`] is synchronous: `UnboundedSender::send` does not
//! block, so the mutex is never held across an `.await` (§12.2). Side effects
//! that do need `.await` (timers, pushes) are returned to the caller as
//! [`Effects`] and run once the lock is released.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedSender;

use crate::auth::UserId;
use crate::config::{
    Config, INVITE_RATE_LIMIT, INVITE_RATE_WINDOW, MAX_CANDIDATE_BYTES, MAX_HELD_CANDIDATES,
    MAX_SDP_BYTES, MSG_RATE_LIMIT, MSG_RATE_STRIKES, MSG_RATE_WINDOW,
};
use crate::proto::{
    ActiveCall, CallId, CallStatus, ClientMsg, ClosedReason, ConnId, ErrorCode, IceCandidate,
    Reason, Role, ServerMsg,
};
use crate::push::PushSender;
use crate::store::Store;
use crate::turn;

// ------------------------------------------------------------------- directory

/// Who sees whom. The rule lives in the store (mutual contacts by number) and
/// the state machine asks through a trait: otherwise half the registry would
/// depend on SQLite, and the §7.4 tests on a database on disk.
pub trait Directory: Send + Sync {
    fn sees(&self, from: &UserId, to: &UserId) -> bool;

    /// §14: does the subscriber have registered push tokens, i.e. can they be
    /// woken. Asked on an `invite` to an offline subscriber — this is the fork
    /// between a push and the old `user_offline`.
    fn wakeable(&self, user: &UserId) -> bool;
}

impl Directory for Store {
    /// A database failure is read as "does not see": letting a call past the
    /// visibility rule is worse than not connecting it.
    fn sees(&self, from: &UserId, to: &UserId) -> bool {
        match Store::sees(self, from, to) {
            Ok(visible) => visible,
            Err(err) => {
                tracing::error!(%from, %to, %err, "cannot check the directory");
                false
            }
        }
    }

    /// A database failure means "nothing to wake with": the caller gets the
    /// familiar `user_offline` instead of ringing into the void.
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

/// What the directory said about an `invite` before the mutex was taken.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lookup {
    /// Whether the callee is visible to the caller (mutual contacts).
    pub sees: bool,
    /// Whether the callee can be woken by push when offline.
    pub wakeable: bool,
}

// ----------------------------------------------------------------------- state

/// §7.1
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserState {
    Idle,
    /// Taking part in a call, in any status.
    Busy(CallId),
}

/// §7.2. There is no separate `Ended` state — the call is removed from the registry.
#[derive(Debug)]
struct Call {
    id: CallId,
    caller: UserId,
    callee: UserId,
    status: CallStatus,
    /// Incremented on EVERY status change; see §11.
    generation: u64,
    created_at: Instant,
    /// §14: the caller's offer, held until a push-wakeable callee confirms with
    /// `ringing` (or answers). Until then every connection they bring up gets the
    /// invitation anew: the previous one may have gone into a dead socket. For a
    /// callee without a push token nothing is held.
    offer: Option<String>,
    /// The caller's ICE candidates gathered while `offer` is held. They start
    /// coming right after `invite`, long before a sleeping phone connects, and
    /// without them the woken side has nobody to send its checks to.
    held_candidates: Vec<IceCandidate>,
    /// The start of the ringing budget (§11). Usually the same as `created_at`,
    /// but for a push-woken subscriber it starts over — from the moment they
    /// finally saw the incoming call, not from when the waking began.
    ring_from: Instant,
    /// The moment of the transition to `Active`. Tells "how long the conversation
    /// has run" from "how long since ringing started" — needed by the admin API only.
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
    /// The sliding window for the "messages from one connection" limit (§13).
    msgs: VecDeque<Instant>,
    strikes: u32,
}

struct UserEntry {
    /// `None` means the user is offline. The record stays while they are in a call (§10).
    conn: Option<Conn>,
    state: UserState,
    /// Grows on every connect/disconnect; invalidates stale grace timers.
    offline_gen: u64,
    /// The sliding window for the invite limit (§13). It lives on the user, not
    /// on the connection, so that reconnecting does not reset the counter.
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

// --------------------------------------------------------------------- effects

/// A deferred task (§11). There is no cancellation: a timer whose `generation`
/// is stale dies quietly when it fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Timer {
    /// §14: the connected callee has not confirmed the `incoming` — push too.
    Nudge {
        call_id: CallId,
        generation: u64,
        delay: Duration,
    },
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

/// A live call as the administrator sees it (`GET /admin/calls`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSnapshot {
    pub call_id: CallId,
    pub caller: UserId,
    pub callee: UserId,
    pub status: CallStatus,
    /// Since `invite`.
    pub age: Duration,
    /// Since the transition to `Active`; `None` if the conversation has not started.
    pub talk: Option<Duration>,
    pub caller_online: bool,
    pub callee_online: bool,
}

/// A connected user (`GET /admin/users`). The registry does not keep offline
/// users — those are fetched from the store.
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

    /// Live calls, the freshest on top.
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

    // --- sending

    fn send(&self, user: &UserId, msg: ServerMsg) {
        let Some(entry) = self.users.get(user) else {
            return;
        };
        let Some(conn) = entry.conn.as_ref() else {
            return; // offline: the message is lost, and that is fine (§10)
        };
        if conn.tx.send(msg).is_err() {
            // The receiver is gone — the connection is dying, disconnect follows.
            tracing::debug!(%user, "send failed: receiver dropped");
        }
    }

    fn error(&self, user: &UserId, call_id: Option<CallId>, code: ErrorCode, msg: &str) {
        self.send(user, ServerMsg::error(call_id, code, msg));
    }

    // --- connection life cycle

    /// §5.3: a new connection displaces the old one. An active call is not torn down.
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
            // The message goes out, then the write task sees a closed channel
            // and closes the socket.
            let _ = old.tx.send(ServerMsg::Closed {
                reason: ClosedReason::Replaced,
            });
            tracing::info!(%user, old_conn = %old.id, new_conn = %conn_id, "connection replaced");
        }

        // Clears the grace timer if the user was coming back from offline (§10).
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
                // A push-woken user is not awaiting "context restoration" but an
                // ordinary incoming call: `deliver_held` hands it over right
                // after `ready`, and duplicating it in `activeCall` is pointless.
                Some(call) if call.offer.is_some() && call.role_of(user) == Some(Role::Callee) => {
                    None
                }
                Some(call) => Some(ActiveCall {
                    call_id,
                    peer: call.peer_of(user)?.clone(),
                    status: call.status,
                    role: call.role_of(user)?,
                }),
                None => {
                    // The call is gone — a desync, we repair the state.
                    tracing::warn!(%user, %call_id, "user was busy with a missing call");
                    self.users.get_mut(user)?.state = UserState::Idle;
                    None
                }
            },
        }
    }

    /// §14: hand the held invitation to a subscriber who has just connected.
    ///
    /// A separate step after [`Inner::connect`] rather than inside it: `ready`
    /// has to be the first message after the upgrade (§6.2), and it goes straight
    /// into the connection channel, bypassing the registry.
    pub fn deliver_held(&mut self, user: &UserId) -> Effects {
        let mut fx = Effects::default();

        let Some(UserState::Busy(call_id)) = self.users.get(user).map(|e| e.state) else {
            return fx;
        };
        // The call may not have survived until the connection: while the phone
        // woke up, the wake timer expired or the caller changed their mind.
        let Some(call) = self.calls.get_mut(&call_id) else {
            return fx;
        };
        if call.role_of(user) != Some(Role::Callee) {
            return fx;
        }
        // Nothing held: the call is already confirmed, or was never wakeable.
        let Some(sdp) = call.offer.clone() else {
            return fx;
        };

        let from = call.caller.clone();
        let candidates = call.held_candidates.clone();
        let woken = call.status == CallStatus::Waking;
        if woken {
            // The ringing budget starts over: the callee's phone starts ringing
            // only now. A repeated delivery does not extend it.
            call.ring_from = Instant::now();
        }

        tracing::info!(%call_id, callee = %user, woken, "delivering the held invite");
        self.send(user, ServerMsg::Incoming { call_id, from, sdp });
        for candidate in candidates {
            self.send(user, ServerMsg::Candidate { call_id, candidate });
        }

        if woken {
            let generation = self.advance(call_id, CallStatus::Inviting);
            fx.timers.push(Timer::Call {
                call_id,
                generation,
                delay: self.cfg.ring_timeout,
            });
        }
        fx
    }

    /// §10: the user is marked offline but is not removed from the call.
    pub fn disconnect(&mut self, user: &UserId, conn_id: ConnId) -> Effects {
        let mut fx = Effects::default();

        let Some(entry) = self.users.get_mut(user) else {
            return fx;
        };
        // Closing an already displaced connection means nothing.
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

    /// Close a connection on the server's initiative (§13).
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

    // --- dispatcher

    /// `lookup` is the directory's answer for `invite`; for other messages it
    /// means nothing. [`Registry::handle`] is what asks the directory — before
    /// taking the mutex, because a SQLite query stands behind the answer.
    pub fn handle(
        &mut self,
        user: &UserId,
        conn_id: ConnId,
        msg: ClientMsg,
        lookup: Lookup,
    ) -> Effects {
        // Messages from a displaced connection are ignored entirely.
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

    // --- transitions (§7.3, §7.4)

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

        // The directory check comes before anything that could betray the
        // subscriber's existence: an invisible one is indistinguishable from a
        // non-existent one, and neither `busy` nor a push wake-up reaches them.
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

        // §9.2 + §14: the callee is offline. Waking them by push is allowed only
        // if they asked for it themselves, i.e. registered a push token.
        // Otherwise everything is as before: `user_offline` at once, with no held
        // call. That is the fallback for a client on a permanent connection.
        let callee = self.users.get(&to);
        if callee.is_none_or(|e| e.conn.is_none()) {
            // A busy subscriber who went offline mid-conversation is still listed
            // in the call: waking them for a second one only disrupts the first.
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
            // Nothing goes to the caller at this point: to them it looks like an
            // ordinary ring, just with a longer first few seconds.
            fx.timers.push(Timer::Call {
                call_id,
                generation: 0,
                delay: self.cfg.wake_timeout,
            });
            return fx;
        }
        // §9.3 / §9.4: busy — the first invite won, the second one gets busy.
        if matches!(callee.map(|e| e.state), Some(UserState::Busy(_))) {
            self.error(
                from,
                Some(call_id),
                ErrorCode::Busy,
                "callee is in another call",
            );
            return fx;
        }

        // The offer is kept only for those a push can reach: see `Timer::Nudge`.
        let held = lookup.wakeable.then(|| sdp.clone());
        self.open_call(call_id, from, &to, CallStatus::Inviting, held);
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
        if lookup.wakeable {
            fx.timers.push(Timer::Nudge {
                call_id,
                generation: 0,
                delay: self.cfg.push_nudge,
            });
        }
        fx
    }

    /// Creates the call and makes both sides busy.
    ///
    /// `offer` holds the SDP until the callee confirms the call and is filled in
    /// only for those a push can wake (§14).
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
                held_candidates: Vec::new(),
                ring_from: now,
                answered_at: None,
            },
        );
        // The callee may have no record at all: the registry does not keep offline
        // users. Without it `set_state` would stay silent, and a subscriber being
        // woken right now would look free to a second caller.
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

        // §11: the overall RING_TIMEOUT_SECS budget counts from the call's creation.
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

        // The client may refine the reason, but only within the refusal dictionary.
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
        // §7.4: allowed in any status — trickle ICE starts before the answer.
        let Some(peer) = call.peer_of(from).cloned() else {
            return fx;
        };
        // §14: the callee may be asleep — keep a copy for `deliver_held`.
        let hold = call.offer.is_some() && call.role_of(from) == Some(Role::Caller);
        if hold
            && let Some(call) = self.calls.get_mut(&call_id)
            && call.held_candidates.len() < MAX_HELD_CANDIDATES
        {
            call.held_candidates.push(candidate.clone());
        }
        self.send(&peer, ServerMsg::Candidate { call_id, candidate });
        fx
    }

    fn connected(&mut self, from: &UserId, call_id: CallId) -> Effects {
        let fx = Effects::default();
        let Some(call) = self.calls.get(&call_id) else {
            return fx; // §7.4: ignore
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
            // A second `connected` (from the other side) is normal, we do nothing.
            CallStatus::Active => {}
            _ => tracing::debug!(%call_id, %from, "connected in a pre-answer state, ignored"),
        }
        fx
    }

    /// §7.4: `hangup` is idempotent — it normally arrives twice and must not
    /// produce errors.
    fn hangup(&mut self, from: &UserId, call_id: CallId) -> Effects {
        let fx = Effects::default();
        let Some(call) = self.calls.get(&call_id) else {
            return fx;
        };
        let Some(role) = call.role_of(from) else {
            return fx;
        };

        // §9.5: the caller hung up before the answer — that is a cancel, not an end.
        // Changing one's mind is allowed while the subscriber is still being woken (§14).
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

    // --- timers (§11)

    /// §14: the callee looks connected but has not confirmed the `incoming`. Most
    /// likely the app is frozen in the background and its socket is dead, so the
    /// phone is woken by push; once it reconnects, [`Inner::deliver_held`]
    /// repeats the invitation.
    pub fn expire_nudge(&mut self, call_id: CallId, generation: u64) -> Effects {
        let mut fx = Effects::default();
        let Some(call) = self.calls.get(&call_id) else {
            return fx;
        };
        if call.generation != generation || call.status != CallStatus::Inviting {
            return fx;
        }
        tracing::info!(%call_id, callee = %call.callee, "no ringing from a connected callee, pushing");
        fx.pushes.push(PushWake {
            user: call.callee.clone(),
            call_id,
            from: call.caller.clone(),
        });
        fx
    }

    /// A status timer firing. If `generation` changed, the call has already moved
    /// on and the timer dies quietly.
    pub fn expire_call(&mut self, call_id: CallId, generation: u64) {
        let Some(call) = self.calls.get(&call_id) else {
            return;
        };
        if call.generation != generation {
            return;
        }
        match call.status {
            CallStatus::Connecting => {
                // §9.7: the main signal that coturn is broken.
                tracing::warn!(%call_id, "ICE did not converge within CONNECT_TIMEOUT_SECS");
            }
            // §14: the push went out but the phone never connected. For the caller
            // that is "subscriber unreachable", not "did not pick up".
            CallStatus::Waking => {
                tracing::info!(%call_id, "push wake timed out");
                self.end_call(call_id, Reason::Unreachable);
                return;
            }
            _ => tracing::info!(%call_id, status = ?call.status, "ring timeout"),
        }
        self.end_call(call_id, Reason::Timeout);
    }

    /// A grace timer firing (§10).
    pub fn expire_offline(&mut self, user: &UserId, offline_gen: u64) {
        let Some(entry) = self.users.get(user) else {
            return;
        };
        if entry.conn.is_some() || entry.offline_gen != offline_gen {
            return; // they came back, or this is a different epoch already
        }
        let state = entry.state;
        if let UserState::Busy(call_id) = state {
            tracing::info!(%user, %call_id, "peer did not come back within the grace period");
            self.end_call(call_id, Reason::PeerOffline);
        }
        // end_call removes the offline user from the registry; just in case:
        self.gc_user(user);
    }

    /// Every call ends and every connection is sent `closed`.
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

    // --- housekeeping

    /// The call `user` takes part in. Otherwise the client gets `unknown_call`.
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

    /// A status change plus a `generation` bump. Returns the new `generation`.
    fn advance(&mut self, call_id: CallId, status: CallStatus) -> u64 {
        let call = self
            .calls
            .get_mut(&call_id)
            .expect("advance is only called for an existing call");
        call.status = status;
        call.generation += 1;
        // §14: the callee has confirmed the call — there is nothing to repeat.
        if !matches!(status, CallStatus::Waking | CallStatus::Inviting) {
            call.offer = None;
            call.held_candidates = Vec::new();
        }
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

        // `ended` goes to both sides, the initiator included: that keeps ending
        // idempotent and leaves the client nothing to guess.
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

    /// An offline user outside a call is of no use to the registry — otherwise
    /// records leak (the last item of §16).
    fn gc_user(&mut self, user: &UserId) {
        if let Some(entry) = self.users.get(user)
            && entry.conn.is_none()
            && entry.state == UserState::Idle
        {
            self.users.remove(user);
        }
    }

    // --- limits (§13)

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

/// The async wrapper: one mutex for everything (§12.2) plus running the effects.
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

    /// Registers the connection and sends `ready` — the first message after the
    /// upgrade (§6.2).
    ///
    /// If the subscriber was woken by push, the held invitation follows (§14).
    /// The order holds because `ready` is put into the channel directly while
    /// `incoming` goes through the registry, both under the same mutex.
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
            inner.deliver_held(user)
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
        // SQLite stands behind the directory, and the registry mutex is one for
        // every call on the server. Were we to ask the directory inside
        // `Inner::invite`, a busy database (`justcallctl` is writing to it) would
        // stall not one `invite` but everything, the signalling of ongoing
        // conversations included. So the answer is fetched in advance, outside.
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

    /// A directory query in the blocking pool.
    ///
    /// The price is an extra database query on an `invite` that would have been
    /// refused by the rate limit anyway: `charge_invite` used to cut it off before
    /// any read. There are no more queries than messages from a connection (§13),
    /// and an indexed read costs microseconds, so the trade is fair.
    ///
    /// Both questions in a single trip to the pool: they are always needed
    /// together, and a second trip to the same database would cost another wait
    /// on the SQLite mutex.
    async fn lookup(&self, from: &UserId, to: &UserId) -> Lookup {
        let directory = Arc::clone(&self.directory);
        let (from, to) = (from.clone(), to.clone());
        // Tokens may outlive the push setup: with FCM switched off there is
        // nothing to wake with, and the caller must not be kept waiting.
        let push_enabled = self.cfg.fcm.is_some();
        tokio::task::spawn_blocking(move || {
            let sees = directory.sees(&from, &to);
            Lookup {
                sees,
                // An invisible subscriber's `invite` is refused either way — there
                // is no point reading their tokens.
                wakeable: sees && push_enabled && directory.wakeable(&to),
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
                    Timer::Nudge {
                        call_id,
                        generation,
                        delay,
                    } => {
                        tokio::time::sleep(delay).await;
                        let fx = this.inner.lock().await.expire_nudge(call_id, generation);
                        this.spawn_pushes(fx.pushes);
                    }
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

        self.spawn_pushes(fx.pushes);
    }

    fn spawn_pushes(&self, pushes: Vec<PushWake>) {
        for wake in pushes {
            let push = Arc::clone(&self.push);
            tokio::spawn(async move {
                if let Err(err) = push.wake(&wake.user, wake.call_id, &wake.from).await {
                    tracing::warn!(user = %wake.user, %err, "push failed");
                }
            });
        }
    }
}

// -------------------------------------------------------------------- tests

#[cfg(test)]
mod tests;
