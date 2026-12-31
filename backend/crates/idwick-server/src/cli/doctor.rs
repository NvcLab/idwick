use std::path::Path;

use idwick_core::domain::{SigningKeyStatus, StoredEmailSmtpConfig};
use idwick_core::ports::{CacheStore, Storage};
use serde::Serialize;
use url::Url;

use crate::config::{AppConfig, DatabaseBackend, EmailProviderKind, ResolvedCacheBackend};
use crate::geoip::{build_geoip_lookup, format_geoip_doctor_metadata};

use super::init::extract_sqlite_file_path;
use super::is_loopback_host;
use super::keys::{format_kek_doctor_status, inspect_kek_state};

/// Outcome of a single `idwick doctor` diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

impl DoctorStatus {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Pass => "OK",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// A single diagnostic check entry in `DoctorReport`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: DoctorStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Aggregated structured report emitted by `idwick doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub overall: DoctorStatus,
    pub passed: usize,
    pub warnings: usize,
    pub failures: usize,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    /// Builds a `DoctorReport` from a list of checks, computing summary counts and overall status.
    #[must_use]
    pub fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let mut passed = 0;
        let mut warnings = 0;
        let mut failures = 0;
        for check in &checks {
            match check.status {
                DoctorStatus::Pass => passed += 1,
                DoctorStatus::Warn => warnings += 1,
                DoctorStatus::Fail => failures += 1,
            }
        }
        let overall = if failures > 0 {
            DoctorStatus::Fail
        } else if warnings > 0 {
            DoctorStatus::Warn
        } else {
            DoctorStatus::Pass
        };
        Self {
            overall,
            passed,
            warnings,
            failures,
            checks,
        }
    }
}

/// Formats a `DoctorReport` for human-readable terminal output.
#[must_use]
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut lines = Vec::with_capacity(report.checks.len() * 2 + 2);
    for check in &report.checks {
        lines.push(format!("[{}] {}", check.status.tag(), check.summary));
        if let Some(ref hint) = check.remediation {
            lines.push(format!("       Hint: {hint}"));
        }
    }
    lines.push(String::new());
    lines.push(format!(
        "Doctor summary: {} passed, {} warning(s), {} failed.",
        report.passed, report.warnings, report.failures
    ));
    lines.join("\n")
}

/// Evaluates production posture checks (HTTPS issuer, dev-mode warning, single-instance mode).
#[must_use]
pub fn check_production_posture(
    config: &AppConfig,
    db_backend: Option<DatabaseBackend>,
    cache_backend: ResolvedCacheBackend,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    if config.dev_mode {
        checks.push(DoctorCheck {
            name: "posture.dev_mode".to_owned(),
            status: DoctorStatus::Warn,
            summary: "Developer sandbox mode (--dev) is enabled".to_owned(),
            remediation: Some(
                "Never use --dev in production; configure a real database, KEK, and HTTPS issuer."
                    .to_owned(),
            ),
        });
    }

    match Url::parse(&config.oidc.issuer) {
        Ok(url) if url.scheme() == "https" => {
            checks.push(DoctorCheck {
                name: "posture.issuer_https".to_owned(),
                status: DoctorStatus::Pass,
                summary: format!("OIDC issuer uses HTTPS ({})", config.oidc.issuer),
                remediation: None,
            });
        }
        Ok(url) => {
            let host = url.host_str().unwrap_or("");
            let is_local = is_loopback_host(host);
            let summary = if is_local {
                format!(
                    "OIDC issuer '{}' uses plain HTTP (acceptable for local development only)",
                    config.oidc.issuer
                )
            } else {
                format!(
                    "OIDC issuer '{}' uses plain HTTP on a non-loopback host",
                    config.oidc.issuer
                )
            };
            checks.push(DoctorCheck {
                name: "posture.issuer_https".to_owned(),
                status: DoctorStatus::Warn,
                summary,
                remediation: Some(
                    "Set OIDC_ISSUER to an https:// URL behind TLS termination for production."
                        .to_owned(),
                ),
            });
        }
        Err(_) => {
            checks.push(DoctorCheck {
                name: "posture.issuer_https".to_owned(),
                status: DoctorStatus::Fail,
                summary: format!("OIDC issuer '{}' is not a valid URL", config.oidc.issuer),
                remediation: Some("Set OIDC_ISSUER to a valid https:// URL.".to_owned()),
            });
        }
    }

    if db_backend == Some(DatabaseBackend::Sqlite) || cache_backend == ResolvedCacheBackend::Memory
    {
        checks.push(DoctorCheck {
            name: "posture.topology".to_owned(),
            status: DoctorStatus::Warn,
            summary: format!(
                "Single-instance mode active (storage_backend={}, cache_backend={})",
                db_backend.map_or("none", DatabaseBackend::as_str),
                cache_backend.as_str(),
            ),
            remediation: Some(
                "Do not run multiple replicas against SQLite or in-memory cache; use PostgreSQL + Valkey for horizontal scaling."
                    .to_owned(),
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "posture.topology".to_owned(),
            status: DoctorStatus::Pass,
            summary: format!(
                "Multi-replica capable topology (storage_backend={}, cache_backend={})",
                db_backend.map_or("none", DatabaseBackend::as_str),
                cache_backend.as_str(),
            ),
            remediation: None,
        });
    }

    checks
}

/// Checks SQLite database parent directory existence and permissions (when using SQLite).
#[must_use]
pub fn check_sqlite_directory_permissions(database_url: &str) -> Option<DoctorCheck> {
    let db_path = extract_sqlite_file_path(database_url)?;
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if !parent.exists() {
        return Some(DoctorCheck {
            name: "storage.sqlite_dir".to_owned(),
            status: DoctorStatus::Fail,
            summary: format!(
                "SQLite parent directory '{}' does not exist",
                parent.display()
            ),
            remediation: Some(format!(
                "Create directory '{}' with restricted permissions (e.g. `mkdir -p {} && chmod 700 {}`).",
                parent.display(),
                parent.display(),
                parent.display()
            )),
        });
    }

    match std::fs::metadata(parent) {
        Ok(meta) => {
            if meta.permissions().readonly() {
                return Some(DoctorCheck {
                    name: "storage.sqlite_dir".to_owned(),
                    status: DoctorStatus::Fail,
                    summary: format!(
                        "SQLite parent directory '{}' is read-only",
                        parent.display()
                    ),
                    remediation: Some(format!(
                        "Grant write permission on '{}' so SQLite WAL/SHM files can be created.",
                        parent.display()
                    )),
                });
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o002 != 0 {
                    return Some(DoctorCheck {
                        name: "storage.sqlite_dir".to_owned(),
                        status: DoctorStatus::Warn,
                        summary: format!(
                            "SQLite parent directory '{}' is world-writable (mode {:04o})",
                            parent.display(),
                            mode
                        ),
                        remediation: Some(format!(
                            "Restrict permissions with `chmod 750 {}` or `chmod 700 {}`.",
                            parent.display(),
                            parent.display()
                        )),
                    });
                }
                Some(DoctorCheck {
                    name: "storage.sqlite_dir".to_owned(),
                    status: DoctorStatus::Pass,
                    summary: format!(
                        "SQLite parent directory '{}' exists and is writable (mode {:04o})",
                        parent.display(),
                        mode
                    ),
                    remediation: None,
                })
            }

            #[cfg(not(unix))]
            Some(DoctorCheck {
                name: "storage.sqlite_dir".to_owned(),
                status: DoctorStatus::Pass,
                summary: format!(
                    "SQLite parent directory '{}' exists and is writable",
                    parent.display()
                ),
                remediation: None,
            })
        }
        Err(err) => Some(DoctorCheck {
            name: "storage.sqlite_dir".to_owned(),
            status: DoctorStatus::Fail,
            summary: format!(
                "Cannot inspect SQLite parent directory '{}': {err}",
                parent.display()
            ),
            remediation: Some(format!(
                "Verify ownership and permissions on '{}'.",
                parent.display()
            )),
        }),
    }
}

/// Evaluates GeoIP MaxMind `.mmdb` database configuration.
#[must_use]
pub fn check_geoip_status(config: &AppConfig) -> DoctorCheck {
    let geoip_path = config
        .geoip
        .mmdb_path
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty());

    match geoip_path {
        None => DoctorCheck {
            name: "geoip".to_owned(),
            status: DoctorStatus::Pass,
            summary: "GeoIP disabled (GEOIP_MMDB_PATH not set)".to_owned(),
            remediation: None,
        },
        Some(path) => match build_geoip_lookup(Some(path)) {
            Ok(lookup) => {
                let detail = lookup.metadata().map_or_else(
                    || format!("GeoIP lookup initialized from '{}'", path.display()),
                    |meta| format!("GeoIP database valid ({})", format_geoip_doctor_metadata(&meta)),
                );
                DoctorCheck {
                    name: "geoip".to_owned(),
                    status: DoctorStatus::Pass,
                    summary: detail,
                    remediation: None,
                }
            }
            Err(err) => DoctorCheck {
                name: "geoip".to_owned(),
                status: DoctorStatus::Fail,
                summary: format!("GeoIP database validation failed: {err:#}"),
                remediation: Some(
                    "Verify GEOIP_MMDB_PATH points to a readable MaxMind .mmdb file or unset it to disable GeoIP."
                        .to_owned(),
                ),
            },
        },
    }
}

/// Evaluates SMTP / transactional email readiness from env/YAML and optional DB-managed config.
#[must_use]
pub fn check_smtp_readiness(
    config: &AppConfig,
    db_smtp: Option<&StoredEmailSmtpConfig>,
) -> DoctorCheck {
    if let Some(stored) = db_smtp.filter(|s| s.enabled) {
        return DoctorCheck {
            name: "smtp".to_owned(),
            status: DoctorStatus::Pass,
            summary: format!(
                "Database-managed SMTP enabled (host={}:{}, tls={}, from={})",
                stored.host,
                stored.port,
                stored.tls_mode.as_str(),
                stored.from_address
            ),
            remediation: None,
        };
    }

    match config.email.provider {
        EmailProviderKind::Smtp => DoctorCheck {
            name: "smtp".to_owned(),
            status: DoctorStatus::Pass,
            summary: format!(
                "Environment/YAML SMTP configured (host={}:{}, tls={}, from={})",
                config.email.smtp.host,
                config.email.smtp.port,
                config.email.smtp.tls_mode.as_str(),
                config.email.from_address
            ),
            remediation: None,
        },
        EmailProviderKind::DevLog => DoctorCheck {
            name: "smtp".to_owned(),
            status: DoctorStatus::Warn,
            summary: "Email provider is set to 'dev_log' (emails logged locally, not sent)"
                .to_owned(),
            remediation: Some(
                "Configure EMAIL_PROVIDER=smtp and SMTP_HOST for production transactional email."
                    .to_owned(),
            ),
        },
        EmailProviderKind::None => DoctorCheck {
            name: "smtp".to_owned(),
            status: DoctorStatus::Warn,
            summary: "Transactional email / SMTP is disabled (EMAIL_PROVIDER=none, no enabled DB SMTP config)"
                .to_owned(),
            remediation: Some(
                "Set EMAIL_PROVIDER=smtp with SMTP_HOST and EMAIL_FROM_ADDRESS (or configure via Admin UI) to enable magic links, email OTP, and password resets."
                    .to_owned(),
            ),
        },
    }
}

/// Inspects KEK encryption posture and JWKS signing key readiness against storage.
pub async fn check_kek_and_jwks_health(
    storage: &dyn Storage,
    active_kek_version: i16,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    match inspect_kek_state(storage, active_kek_version).await {
        Ok(report) => {
            let formatted = format_kek_doctor_status(&report);
            let status = if report.legacy_counts.total_all() > 0 {
                DoctorStatus::Warn
            } else {
                DoctorStatus::Pass
            };
            let remediation = if status == DoctorStatus::Warn {
                Some("Run `idwick keys rotate-kek` to re-encrypt stale rows to the active KEK version.".to_owned())
            } else {
                None
            };
            checks.push(DoctorCheck {
                name: "crypto.kek".to_owned(),
                status,
                summary: formatted
                    .trim_start_matches("[OK] ")
                    .trim_start_matches("[WARN] ")
                    .to_owned(),
                remediation,
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "crypto.kek".to_owned(),
                status: DoctorStatus::Warn,
                summary: format!("Could not inspect KEK encryption posture: {err}"),
                remediation: Some(
                    "Ensure database migrations have been applied (start server with run_migrations=true)."
                        .to_owned(),
                ),
            });
        }
    }

    match inspect_jwks_keys(storage).await {
        Ok((active, verify_only, retired)) => {
            if active == 0 {
                checks.push(DoctorCheck {
                    name: "crypto.jwks".to_owned(),
                    status: DoctorStatus::Warn,
                    summary: format!(
                        "No active OIDC signing keys found (active=0, verify_only={verify_only}, retired={retired})"
                    ),
                    remediation: Some(
                        "An active signing key will be generated automatically on server boot, or run `idwick keys rotate`."
                            .to_owned(),
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "crypto.jwks".to_owned(),
                    status: DoctorStatus::Pass,
                    summary: format!(
                        "OIDC signing keys ready (active={active}, verify_only={verify_only}, retired={retired})"
                    ),
                    remediation: None,
                });
            }
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "crypto.jwks".to_owned(),
                status: DoctorStatus::Warn,
                summary: format!("Could not inspect signing keys table: {err}"),
                remediation: Some(
                    "Ensure database migrations have been applied before serving OIDC tokens."
                        .to_owned(),
                ),
            });
        }
    }

    checks
}

async fn inspect_jwks_keys(storage: &dyn Storage) -> anyhow::Result<(usize, usize, usize)> {
    let mut tx = storage
        .begin()
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let keys = tx
        .list_signing_keys()
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    tx.commit().await.map_err(|err| anyhow::anyhow!("{err}"))?;

    let mut active = 0;
    let mut verify_only = 0;
    let mut retired = 0;
    for key in keys {
        match key.status {
            SigningKeyStatus::Active => active += 1,
            SigningKeyStatus::VerifyOnly => verify_only += 1,
            SigningKeyStatus::Retired => retired += 1,
        }
    }
    Ok((active, verify_only, retired))
}

/// Helper to read DB-managed SMTP config if available (best-effort for diagnostics).
pub async fn load_db_smtp_config_for_doctor(
    storage: &dyn Storage,
) -> Option<StoredEmailSmtpConfig> {
    let mut tx = storage.begin().await.ok()?;
    let cfg = tx.get_email_smtp_config().await.ok().flatten();
    let _ = tx.commit().await;
    cfg
}

/// Runs cache connectivity check against any `CacheStore`.
pub async fn check_cache_health(cache: &dyn CacheStore, label: &str) -> DoctorCheck {
    match cache.health_check().await {
        Ok(()) => DoctorCheck {
            name: "cache".to_owned(),
            status: DoctorStatus::Pass,
            summary: format!("{label} cache reachable and healthy"),
            remediation: None,
        },
        Err(err) => DoctorCheck {
            name: "cache".to_owned(),
            status: DoctorStatus::Fail,
            summary: format!("{label} cache health check failed: {err}"),
            remediation: Some(
                "Verify VALKEY_URL is reachable or set CACHE_BACKEND=memory for single-instance mode."
                    .to_owned(),
            ),
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn doctor_report_summarizes_counts_and_overall_status() {
        let report = DoctorReport::from_checks(vec![
            DoctorCheck {
                name: "config".to_owned(),
                status: DoctorStatus::Pass,
                summary: "ok".to_owned(),
                remediation: None,
            },
            DoctorCheck {
                name: "smtp".to_owned(),
                status: DoctorStatus::Warn,
                summary: "disabled".to_owned(),
                remediation: Some("set SMTP_HOST".to_owned()),
            },
        ]);
        assert_eq!(report.overall, DoctorStatus::Warn);
        assert_eq!(report.passed, 1);
        assert_eq!(report.warnings, 1);
        assert_eq!(report.failures, 0);

        let formatted = format_doctor_report(&report);
        assert!(formatted.contains("[OK] ok"));
        assert!(formatted.contains("[WARN] disabled"));
        assert!(formatted.contains("Hint: set SMTP_HOST"));
    }

    #[test]
    fn sqlite_directory_check_detects_missing_parent() {
        let missing = "/nonexistent-idwick-dir-99999/sub/idwick.db";
        let check = check_sqlite_directory_permissions(&format!("sqlite://{missing}")).unwrap();
        assert_eq!(check.status, DoctorStatus::Fail);
        assert!(check.remediation.is_some());
    }
}
