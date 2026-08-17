//! §6: протокол. Тегированный union, поле `type`, camelCase.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::UserId;

pub type CallId = Uuid;
pub type ConnId = Uuid;

// ---------------------------------------------------------------- client → server

#[derive(Debug, Clone, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ClientMsg {
    Invite {
        call_id: CallId,
        to: UserId,
        sdp: String,
    },
    Ringing {
        call_id: CallId,
    },
    Accept {
        call_id: CallId,
        sdp: String,
    },
    Reject {
        call_id: CallId,
        #[serde(default)]
        reason: Option<Reason>,
    },
    Candidate {
        call_id: CallId,
        candidate: IceCandidate,
    },
    Connected {
        call_id: CallId,
    },
    Hangup {
        call_id: CallId,
        #[serde(default)]
        reason: Option<Reason>,
    },
}

impl ClientMsg {
    /// Для логов: сам `type`, без содержимого (в нём SDP и IP-адреса, §13).
    pub fn kind(&self) -> &'static str {
        match self {
            ClientMsg::Invite { .. } => "invite",
            ClientMsg::Ringing { .. } => "ringing",
            ClientMsg::Accept { .. } => "accept",
            ClientMsg::Reject { .. } => "reject",
            ClientMsg::Candidate { .. } => "candidate",
            ClientMsg::Connected { .. } => "connected",
            ClientMsg::Hangup { .. } => "hangup",
        }
    }

    pub fn call_id(&self) -> CallId {
        match *self {
            ClientMsg::Invite { call_id, .. }
            | ClientMsg::Ringing { call_id }
            | ClientMsg::Accept { call_id, .. }
            | ClientMsg::Reject { call_id, .. }
            | ClientMsg::Candidate { call_id, .. }
            | ClientMsg::Connected { call_id }
            | ClientMsg::Hangup { call_id, .. } => call_id,
        }
    }
}

/// Сервер в кандидата не смотрит (кроме длины, §13) и передаёт как есть —
/// незнакомые поля вроде `usernameFragment` переживают пересылку.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IceCandidate {
    pub candidate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp_mid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp_m_line_index: Option<u16>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

// ---------------------------------------------------------------- server → client

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ServerMsg {
    Ready {
        user_id: UserId,
        turn: TurnCreds,
        active_call: Option<ActiveCall>,
    },
    Incoming {
        call_id: CallId,
        from: UserId,
        sdp: String,
    },
    Ringing {
        call_id: CallId,
    },
    Accepted {
        call_id: CallId,
        sdp: String,
    },
    Candidate {
        call_id: CallId,
        candidate: IceCandidate,
    },
    Ended {
        call_id: CallId,
        reason: Reason,
    },
    Error {
        call_id: Option<CallId>,
        code: ErrorCode,
        message: String,
    },
    Closed {
        reason: ClosedReason,
    },
}

impl ServerMsg {
    pub fn error(call_id: Option<CallId>, code: ErrorCode, message: impl Into<String>) -> Self {
        ServerMsg::Error {
            call_id,
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnCreds {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
    pub ttl_secs: u64,
}

/// §10: контекст, восстанавливаемый при переподключении.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveCall {
    pub call_id: CallId,
    pub peer: UserId,
    pub status: CallStatus,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Caller,
    Callee,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallStatus {
    /// §14: вызываемый офлайн, ему ушёл пуш-будильник. Приглашение придержано
    /// и уйдёт, как только он поднимет соединение. Не дождались за
    /// `WAKE_TIMEOUT_SECS` — звонок кончается `ended{unreachable}`.
    Waking,
    /// invite принят, приглашение доставлено, UI ещё не подтверждён.
    Inviting,
    /// вызываемый прислал `ringing`.
    Ringing,
    /// `accept` получен, ждём `connected`.
    Connecting,
    /// медиа идёт.
    Active,
}

// ---------------------------------------------------------------- словари (§6.3)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Hangup,
    Declined,
    Busy,
    Cancelled,
    Timeout,
    PeerOffline,
    ServerError,
    /// §14: абонента будили пушем, но он так и не подключился. Отличается от
    /// `timeout` («телефон зазвонил, трубку не взяли») — клиенту это разные
    /// строки в журнале звонков.
    Unreachable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    UnknownCall,
    InvalidState,
    UserOffline,
    Busy,
    SelfCall,
    RateLimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosedReason {
    /// §5.3: вытеснено новым соединением того же пользователя.
    Replaced,
    /// §13: систематическое превышение лимитов.
    RateLimited,
    ServerShutdown,
}

#[cfg(test)]
mod tests;
