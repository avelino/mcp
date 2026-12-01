use anyhow::{Context, Result};
use chrondb::ChronDB;
use std::sync::Arc;
use std::time::Duration;

use crate::audit::AuditConfig;
use crate::config;

/// How long the ChronDB isolate can be idle before it suspends itself.
const DB_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Why the store is or is not available.
///
/// `Disabled` and `Failed` both end with no database behind the pool, and a
/// caller that only asks "is there a database" cannot tell them apart. One is a
/// configuration an operator chose, the other is a sink that went dead on its
/// own. Keeping them apart is what lets `/health` say so out loud.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreStatus {
    /// Open and writable.
    Open,
    /// Deliberately off: audit disabled, or an output that writes nowhere the
    /// store is involved in.
    Disabled,
    /// Open was attempted and failed, carrying the reason.
    Failed(String),
}

/// Holds a ChronDB instance with built-in idle suspension.
///
/// ChronDB 0.2+ manages the GraalVM isolate lifecycle internally via
/// `builder().idle_timeout()` — the isolate suspends after inactivity
/// and transparently resumes on next operation. No external GC thread needed.
///
/// Shared across audit logging, tool cache, and future consumers.
pub struct DbPool {
    db: Option<Arc<ChronDB>>,
    status: StoreStatus,
}

impl DbPool {
    /// Creates a disabled pool (no database available).
    pub fn disabled() -> Self {
        Self {
            db: None,
            status: StoreStatus::Disabled,
        }
    }

    /// Creates a pool for a store that could not be opened, remembering why.
    ///
    /// Degrading to this instead of to `disabled()` is the whole point: the
    /// proxy keeps serving either way, and only the status says whether anyone
    /// chose that.
    pub fn failed(reason: String) -> Self {
        Self {
            db: None,
            status: StoreStatus::Failed(reason),
        }
    }

    /// Whether the store is open, off by choice, or broken.
    pub fn status(&self) -> &StoreStatus {
        &self.status
    }

    /// Opens a ChronDB instance with idle timeout via the builder API.
    fn open(data_path: &str, index_path: &str, idle_timeout: Duration) -> Result<Self> {
        let db = ChronDB::builder(data_path, index_path)
            .idle_timeout(idle_timeout)
            .open()
            .map_err(|e| anyhow::anyhow!("failed to open db: {e:?}"))?;
        tracing::info!(idle_timeout = ?idle_timeout, "database opened");
        Ok(Self {
            db: Some(Arc::new(db)),
            status: StoreStatus::Open,
        })
    }

    /// Acquire a handle to ChronDB.
    pub fn acquire(&self) -> Result<Arc<ChronDB>> {
        self.db
            .clone()
            .ok_or_else(|| anyhow::anyhow!("database not available"))
    }
}

/// How often the maintenance task asks whether the store needs repacking.
///
/// Asking often is what keeps each repack small, and the question is cheap:
/// ChronDB samples one of the 256 object fanout buckets rather than counting
/// every object.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(3600);

/// How long after startup the first question is asked.
///
/// A proxy that was down for days comes back to a store nobody repacked in the
/// meantime, so the first question belongs near the boot rather than an hour
/// into it. Long enough to stay out of the way while backends connect and tools
/// get classified.
const MAINTENANCE_WARMUP: Duration = Duration::from_secs(60);

/// What one maintenance pass did, carrying the numbers ChronDB answered with so
/// the caller can log them either way.
enum Maintenance {
    Repacked {
        stats: serde_json::Value,
        result: serde_json::Value,
    },
    BelowThreshold {
        stats: serde_json::Value,
    },
}

/// Reads ChronDB's own verdict out of a `vacuum_stats` payload, whose shape the
/// tests below record as captured from a live store.
///
/// Anything but an explicit `true` leaves the store alone. A repack holds
/// the repository lock for as long as it takes, so a payload we do not recognise
/// is not a reason to take it.
fn should_vacuum(stats: &serde_json::Value) -> bool {
    stats.get("needs_vacuum") == Some(&serde_json::Value::Bool(true))
}

/// Asks ChronDB whether the store needs repacking and repacks it when it does.
///
/// Blocking and slow by nature, so callers belong on a blocking thread. There is
/// deliberately no size ceiling here, unlike ChronDB's own store-open gate: that
/// ceiling protects a path where a caller is waiting, and this one runs with
/// nobody waiting on it.
fn run_maintenance(pool: &DbPool) -> Result<Maintenance> {
    let db = pool.acquire()?;
    let stats = db
        .vacuum_stats()
        .map_err(|e| anyhow::anyhow!("vacuum_stats failed: {e:?}"))?;
    if !should_vacuum(&stats) {
        return Ok(Maintenance::BelowThreshold { stats });
    }
    let result = db
        .vacuum()
        .map_err(|e| anyhow::anyhow!("vacuum failed: {e:?}"))?;
    Ok(Maintenance::Repacked { stats, result })
}

/// Why the maintenance task will not run, or `None` when it will.
///
/// Separate from the log call so it can be tested: this repo has no log
/// capture, and the part worth pinning is that a setting and a fault do not
/// read the same.
fn maintenance_skip_reason(status: &StoreStatus) -> Option<&'static str> {
    match status {
        StoreStatus::Open => None,
        StoreStatus::Disabled => Some("the store is disabled"),
        StoreStatus::Failed(_) => Some("the store failed to open"),
    }
}

/// Starts the periodic store maintenance task. A no-op without an open store,
/// so the `serve` paths can call it unconditionally.
///
/// Nothing else repacks the store, and a long-lived proxy left alone reaches
/// gigabytes of loose objects, which is slow to read long before it looks
/// alarming.
pub fn spawn_maintenance(pool: Arc<DbPool>) {
    if let Some(reason) = maintenance_skip_reason(pool.status()) {
        // Saying so costs one line at boot. Not saying so cost an afternoon:
        // the task that would have noticed the store was dead was the task
        // that silently declined to start.
        tracing::info!(reason, "store maintenance not scheduled");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(MAINTENANCE_WARMUP).await;
        let mut ticker = tokio::time::interval(MAINTENANCE_INTERVAL);
        loop {
            // interval fires its first tick immediately, which is what we want
            // here: the warmup sleep above already placed it.
            ticker.tick().await;
            let pool = pool.clone();
            match tokio::task::spawn_blocking(move || run_maintenance(&pool)).await {
                Ok(Ok(Maintenance::Repacked { stats, result })) => {
                    tracing::info!(stats = %stats, result = %result, "store repacked");
                }
                Ok(Ok(Maintenance::BelowThreshold { stats })) => {
                    // Logged at info, not debug: this is the only evidence an
                    // operator has that the task is alive and still asking.
                    tracing::info!(stats = %stats, "store below the repack threshold");
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = format!("{e:#}"), "store maintenance failed");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "store maintenance task panicked");
                }
            }
        }
    });
}

/// Creates a shared DbPool using ChronDB's native idle timeout.
/// Uses audit config path overrides if set, otherwise falls back to the shared db paths.
/// Returns a disabled pool when audit is disabled (e.g. container with read-only fs).
pub fn create_pool(audit_config: &AuditConfig) -> Result<Arc<DbPool>> {
    if !audit_config.enabled {
        tracing::info!("audit disabled, skipping database initialization");
        return Ok(Arc::new(DbPool::disabled()));
    }

    let data_path = match audit_config.data_path_override() {
        Some(p) => p.to_string(),
        None => config::db_data_path()?,
    };
    let index_path = match audit_config.index_path_override() {
        Some(p) => p.to_string(),
        None => config::db_index_path()?,
    };

    std::fs::create_dir_all(&data_path)
        .with_context(|| format!("failed to create db data dir: {data_path}"))?;
    std::fs::create_dir_all(&index_path)
        .with_context(|| format!("failed to create db index dir: {index_path}"))?;

    let pool = DbPool::open(&data_path, &index_path, DB_IDLE_TIMEOUT)?;
    Ok(Arc::new(pool))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The real payload from chrondb 0.3.0's vacuum_stats, captured against a
    /// live store rather than assumed:
    /// {"gc_auto":6700,"loose_estimate":0,"loose_sample":0,"needs_vacuum":false,
    ///  "packs":0,"threshold":27,"type":"ok"}
    #[test]
    fn vacuum_runs_when_chrondb_says_the_store_crossed_the_threshold() {
        let stats = json!({
            "gc_auto": 6700, "loose_estimate": 7168, "loose_sample": 28,
            "needs_vacuum": true, "packs": 0, "threshold": 27, "type": "ok"
        });

        assert!(should_vacuum(&stats));
    }

    #[test]
    fn vacuum_is_skipped_below_the_threshold() {
        let stats = json!({
            "gc_auto": 6700, "loose_estimate": 512, "loose_sample": 2,
            "needs_vacuum": false, "packs": 0, "threshold": 27, "type": "ok"
        });

        assert!(!should_vacuum(&stats));
    }

    /// Both leave the pool without a database, and for six weeks on one machine
    /// they were indistinguishable: the audit sink was dead and the only trace
    /// was a WARN nobody read. The status is what separates a decision an
    /// operator made from one nobody made.
    #[test]
    fn a_failed_store_is_not_the_same_as_a_disabled_one() {
        let disabled = DbPool::disabled();
        let failed = DbPool::failed("failed to open db: OpenFailed(\"lock held\")".to_string());

        assert!(disabled.acquire().is_err());
        assert!(failed.acquire().is_err());
        assert_eq!(disabled.status(), &StoreStatus::Disabled);
        assert!(matches!(failed.status(), StoreStatus::Failed(_)));
    }

    /// `/health` and the operator both need the reason, so it travels with the
    /// status rather than living only in the log line that announced it.
    #[test]
    fn a_failed_store_carries_the_reason_it_failed() {
        let failed = DbPool::failed("index locked by another process".to_string());

        let StoreStatus::Failed(reason) = failed.status() else {
            panic!("expected a failed status, got {:?}", failed.status());
        };
        assert_eq!(reason, "index locked by another process");
    }

    /// The task that would have noticed the dead store was the task that
    /// silently did not start. Both reasons for not starting have to be
    /// sayable, and they have to read differently: one is a setting, the other
    /// is a fault.
    #[test]
    fn the_reason_maintenance_is_skipped_separates_off_from_broken() {
        let disabled = maintenance_skip_reason(&StoreStatus::Disabled).expect("skipped");
        let failed = maintenance_skip_reason(&StoreStatus::Failed("lock held".to_string()))
            .expect("skipped");

        assert_ne!(disabled, failed);
        assert_eq!(maintenance_skip_reason(&StoreStatus::Open), None);
    }

    /// A payload without the key means the contract moved under us. Skipping is
    /// the safe read: a vacuum holds the repository lock for as long as it takes,
    /// so guessing "yes" is worse than guessing "no".
    #[test]
    fn an_unrecognised_payload_does_not_trigger_a_vacuum() {
        assert!(!should_vacuum(&json!({"type": "ok"})));
        assert!(!should_vacuum(&json!({"needs_vacuum": "true"})));
        assert!(!should_vacuum(&json!(null)));
    }
}
