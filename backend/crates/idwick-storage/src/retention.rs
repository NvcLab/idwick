use std::sync::Arc;
use std::time::Duration;

use idwick_core::clock::Clock;
use idwick_core::ports::Storage;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

/// Configuration for the periodic background retention cleanup worker.
#[derive(Debug, Clone, Copy)]
pub struct RetentionCleanupConfig {
    pub interval: Duration,
    pub audit_retention: time::Duration,
}

impl RetentionCleanupConfig {
    #[must_use]
    pub fn from_days_and_interval(audit_retention_days: u32, interval: Duration) -> Self {
        Self {
            interval: interval.max(Duration::from_secs(1)),
            audit_retention: time::Duration::days(i64::from(audit_retention_days.max(1))),
        }
    }
}

/// Spawns a periodic background task that purges expired `sessions`, `refresh_tokens`,
/// and `audit_logs` older than `config.audit_retention`.
///
/// The task exits cleanly as soon as `shutdown` transitions to `true` or the sender drops.
pub fn spawn_retention_cleanup_task(
    storage: Arc<dyn Storage>,
    clock: Arc<dyn Clock>,
    config: RetentionCleanupConfig,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(config.interval.max(Duration::from_secs(1)));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // First tick completes immediately; consume it so startup does not block on cleanup.
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now = clock.now();
                    match storage.cleanup_expired(now, config.audit_retention).await {
                        Ok(report) => {
                            if report.expired_sessions > 0
                                || report.expired_refresh_tokens > 0
                                || report.expired_audit_logs > 0
                                || report.expired_outbox_events > 0
                                || report.expired_personal_access_tokens > 0
                                || report.expired_dcr_clients > 0
                                || report.expired_dcr_tokens > 0
                            {
                                tracing::info!(
                                    expired_sessions = report.expired_sessions,
                                    expired_refresh_tokens = report.expired_refresh_tokens,
                                    expired_audit_logs = report.expired_audit_logs,
                                    expired_outbox_events = report.expired_outbox_events,
                                    expired_personal_access_tokens = report.expired_personal_access_tokens,
                                    expired_dcr_clients = report.expired_dcr_clients,
                                    expired_dcr_tokens = report.expired_dcr_tokens,
                                    "retention cleanup purged expired records"
                                );
                            } else {
                                tracing::debug!("retention cleanup completed with zero expired records");
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "retention cleanup pass failed");
                        }
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        tracing::debug!("retention cleanup worker received shutdown signal");
                        break;
                    }
                }
            }
        }
    })
}
