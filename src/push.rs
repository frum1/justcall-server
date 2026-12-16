//! §14: push notifications — how to wake a subscriber that has no live
//! connection.
//!
//! There are two implementations, and the app makes the choice, not the server:
//! if it registered a push token (`POST /me/push-token`) it is woken through
//! [`FcmPush`]; if it did not, the old way stays — a permanent WebSocket
//! connection, and an offline subscriber simply cannot be reached.
//! [`NoopPush`] is what runs when FCM is not configured on the server at all.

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

/// MVP implementation: wakes nobody, only writes to the log.
pub struct NoopPush;

#[async_trait]
impl PushSender for NoopPush {
    async fn wake(&self, user: &UserId, call_id: CallId, from: &UserId) -> Result<(), PushError> {
        tracing::debug!(%user, %call_id, %from, "push suppressed: NoopPush");
        Ok(())
    }
}
