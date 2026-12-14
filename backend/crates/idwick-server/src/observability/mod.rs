use anyhow::Context;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Initializes structured tracing logs (JSON by default, pretty optional for local dev).
pub fn init_tracing(log_level: &str, log_format: &str) -> anyhow::Result<()> {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(env_filter) => env_filter,
        Err(_) => {
            let directive = format!(
                "warn,idwick={log_level},idwick_server={log_level},idwick_storage={log_level},idwick_oidc={log_level},idwick_providers={log_level},idwick_crypto={log_level},idwick_core={log_level},tower_http={log_level}"
            );
            EnvFilter::try_new(&directive)
                .with_context(|| format!("invalid observability.log_level '{log_level}'"))?
        }
    };

    if log_format.eq_ignore_ascii_case("pretty") {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().pretty())
            .try_init();
    } else {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_current_span(true)
                    .with_span_list(false)
                    .flatten_event(true),
            )
            .try_init();
    }

    Ok(())
}
