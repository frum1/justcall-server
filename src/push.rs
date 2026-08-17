//! §14: пуш-уведомления — как разбудить абонента, у которого нет живого
//! соединения.
//!
//! Реализаций две, и выбор между ними делает не сервер, а само приложение:
//! зарегистрировало push-токен (`POST /me/push-token`) — его будят через
//! [`FcmPush`]; не зарегистрировало — остаётся прежний способ с постоянным
//! WebSocket-соединением, и до офлайн-абонента просто не дозваниваются.
//! [`NoopPush`] работает, когда FCM не настроен на сервере вовсе.

use async_trait::async_trait;

use crate::auth::UserId;
use crate::proto::CallId;

mod fcm;

pub use fcm::FcmPush;

#[async_trait]
pub trait PushSender: Send + Sync {
    async fn wake(&self, user: &UserId, call_id: CallId, from: &UserId) -> Result<(), PushError>;
}

#[derive(Debug, thiserror::Error)]
#[error("push delivery failed: {0}")]
pub struct PushError(pub String);

/// MVP-реализация: никого не будит, только пишет в лог.
pub struct NoopPush;

#[async_trait]
impl PushSender for NoopPush {
    async fn wake(&self, user: &UserId, call_id: CallId, from: &UserId) -> Result<(), PushError> {
        tracing::debug!(%user, %call_id, %from, "push suppressed: NoopPush");
        Ok(())
    }
}
