use std::sync::Arc;

use async_trait::async_trait;
use idwick_core::CoreError;
use idwick_core::domain::{ClaimTarget, CustomClaimSource, User};
use idwick_core::ports::{ClaimsContext, ClaimsEnricher, EnrichedClaims, Storage};
use serde_json::Value;

/// Composite `ClaimsEnricher` backed by persistent `Storage`.
///
/// Injects:
/// - Per-client `roles` (`string[]`) strictly scoped to `ctx.client_id` when the `roles` scope
///   is granted or `custom_claims_config.include_roles_without_scope` is enabled.
/// - Global `role` (`"user" | "admin"`) when `include_roles` is active and `include_global_role`
///   is enabled.
/// - Safe declarative custom claims mapped from `User` fields and `users.preferences` into the
///   configured surfaces (`id_token`, `access_token`, `userinfo`).
///
/// Defense in depth: `idwick-oidc` still strips all reserved JWT/OIDC claims when constructing
/// tokens and `/oauth/userinfo` responses.
pub struct RbacClaimsEnricher {
    storage: Arc<dyn Storage>,
}

impl RbacClaimsEnricher {
    #[must_use]
    pub fn new(storage: Arc<dyn Storage>) -> Self {
        Self { storage }
    }
}

fn resolve_preference_path<'a>(preferences: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = preferences;
    for segment in path.split('.') {
        current = current.as_object()?.get(segment)?;
    }
    if current.is_null() {
        None
    } else {
        Some(current)
    }
}

fn resolve_claim_source(user: &User, source: &CustomClaimSource) -> Option<Value> {
    match source {
        CustomClaimSource::Username => user.username.clone().map(Value::String),
        CustomClaimSource::DisplayName => user.display_name.clone().map(Value::String),
        CustomClaimSource::Email => user.email.clone().map(Value::String),
        CustomClaimSource::EmailVerified => Some(Value::Bool(user.email_verified_at.is_some())),
        CustomClaimSource::Locale => user.locale.clone().map(Value::String),
        CustomClaimSource::Zoneinfo => user.zoneinfo.clone().map(Value::String),
        CustomClaimSource::GlobalRole => Some(Value::String(user.role.as_str().to_owned())),
        CustomClaimSource::Preference { key } => {
            resolve_preference_path(&user.preferences, key).cloned()
        }
    }
}

#[async_trait]
impl ClaimsEnricher for RbacClaimsEnricher {
    async fn enrich(&self, ctx: &ClaimsContext) -> Result<EnrichedClaims, CoreError> {
        let has_roles_scope = ctx.scopes.iter().any(|s| s == "roles");

        let (fetched_client, assignments) = if let Some(ref preloaded) = ctx.client {
            let include_roles = has_roles_scope
                || preloaded
                    .custom_claims_config
                    .as_ref()
                    .is_some_and(|cfg| cfg.include_roles_without_scope);
            let assignments = if include_roles {
                let mut tx = self.storage.begin().await?;
                let roles = tx
                    .list_user_client_roles(ctx.user.id, Some(&ctx.client_id))
                    .await?;
                tx.commit().await?;
                roles
            } else {
                Vec::new()
            };
            (None, assignments)
        } else {
            let mut tx = self.storage.begin().await?;
            let client = tx.find_oauth_client(&ctx.client_id).await?;
            let include_roles = has_roles_scope
                || client
                    .as_ref()
                    .and_then(|c| c.custom_claims_config.as_ref())
                    .is_some_and(|cfg| cfg.include_roles_without_scope);
            let assignments = if include_roles {
                tx.list_user_client_roles(ctx.user.id, Some(&ctx.client_id))
                    .await?
            } else {
                Vec::new()
            };
            tx.commit().await?;
            (client, assignments)
        };

        let client_ref = ctx.client.as_ref().or(fetched_client.as_ref());
        let config = client_ref.and_then(|c| c.custom_claims_config.as_ref());

        let mut enriched = EnrichedClaims::default();
        let include_roles =
            has_roles_scope || config.is_some_and(|cfg| cfg.include_roles_without_scope);

        if include_roles {
            let roles_value = Value::Array(
                assignments
                    .into_iter()
                    .map(|assignment| Value::String(assignment.role))
                    .collect(),
            );
            enriched
                .id_token
                .insert("roles".to_owned(), roles_value.clone());
            enriched
                .access_token
                .insert("roles".to_owned(), roles_value.clone());
            enriched.userinfo.insert("roles".to_owned(), roles_value);

            let include_global_role = config.is_none_or(|cfg| cfg.include_global_role);
            if include_global_role {
                let global_role = Value::String(ctx.user.role.as_str().to_owned());
                enriched
                    .id_token
                    .insert("role".to_owned(), global_role.clone());
                enriched
                    .access_token
                    .insert("role".to_owned(), global_role.clone());
                enriched.userinfo.insert("role".to_owned(), global_role);
            }
        }

        if let Some(cfg) = config {
            for mapping in &cfg.mappings {
                if let Some(ref req_scope) = mapping.required_scope
                    && !ctx.scopes.iter().any(|s| s == req_scope)
                {
                    continue;
                }
                let Some(value) = resolve_claim_source(&ctx.user, &mapping.source) else {
                    continue;
                };
                for target in &mapping.targets {
                    match target {
                        ClaimTarget::IdToken => {
                            enriched
                                .id_token
                                .insert(mapping.claim.clone(), value.clone());
                        }
                        ClaimTarget::AccessToken => {
                            enriched
                                .access_token
                                .insert(mapping.claim.clone(), value.clone());
                        }
                        ClaimTarget::Userinfo => {
                            enriched
                                .userinfo
                                .insert(mapping.claim.clone(), value.clone());
                        }
                    }
                }
            }
        }

        Ok(enriched)
    }
}
