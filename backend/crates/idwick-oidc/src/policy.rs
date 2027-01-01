use std::sync::Arc;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::clock::Clock;
use idwick_core::domain::UserAccountStatus;
use idwick_core::ports::{AuthPolicy, AuthPolicyContext, AuthPolicyDecision, Storage};

/// Built-in `AuthPolicy` enforcing `users.status` across OIDC authorize, token exchange,
/// device code, and refresh token flows.
///
/// Denies suspended and banned users immediately and lazily resets expired temporary suspensions
/// back to `active`.
#[derive(Clone)]
pub struct AccountStatusAuthPolicy {
    storage: Arc<dyn Storage>,
    clock: Arc<dyn Clock>,
}

impl AccountStatusAuthPolicy {
    #[must_use]
    pub fn new(storage: Arc<dyn Storage>, clock: Arc<dyn Clock>) -> Self {
        Self { storage, clock }
    }
}

#[async_trait]
impl AuthPolicy for AccountStatusAuthPolicy {
    async fn evaluate(&self, ctx: &AuthPolicyContext) -> Result<AuthPolicyDecision, CoreError> {
        let now = self.clock.now();
        let mut tx = self.storage.begin_read().await?;
        let Some(user) = tx.find_user_by_id(ctx.user_id).await? else {
            tx.commit().await?;
            return Ok(AuthPolicyDecision::Deny {
                reason: "account_not_found".to_owned(),
            });
        };
        tx.commit().await?;

        let decision = match user.effective_status(now) {
            UserAccountStatus::Active => {
                if user.is_suspension_expired(now) {
                    let mut write_tx = self.storage.begin().await?;
                    let _ = write_tx.unsuspend_user(user.id, now).await?;
                    write_tx.commit().await?;
                }
                AuthPolicyDecision::Allow
            }
            UserAccountStatus::Suspended => AuthPolicyDecision::Deny {
                reason: "account_suspended".to_owned(),
            },
            UserAccountStatus::Banned => AuthPolicyDecision::Deny {
                reason: "account_banned".to_owned(),
            },
            UserAccountStatus::PendingDeletion => AuthPolicyDecision::Deny {
                reason: "account_pending_deletion".to_owned(),
            },
        };
        Ok(decision)
    }
}
