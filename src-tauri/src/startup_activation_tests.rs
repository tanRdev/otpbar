use super::*;
use otpbar::{
    intake::{
        runtime::spawn_monitoring,
        scheduler::{
            CheckCompleteness, CheckFuture, IntakeScheduler, IntakeTransport, JitterSource,
            MonitoringHealthStatus,
        },
    },
    state_store::LEGACY_HISTORY_FILE_NAME,
};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Test-only secret adapter: no Keychain calls or network access.
#[derive(Default)]
struct FixtureSecrets(Option<Vec<u8>>);

impl SecretStore for FixtureSecrets {
    fn read_secret(&self, _: &str) -> Result<Option<Vec<u8>>, ErrorEnvelope> {
        Ok(self.0.clone())
    }

    fn write_secret(&mut self, _: &str, value: &[u8]) -> Result<(), ErrorEnvelope> {
        self.0 = Some(value.to_vec());
        Ok(())
    }

    fn delete_secret(&mut self, _: &str) -> Result<(), ErrorEnvelope> {
        self.0 = None;
        Ok(())
    }
}

struct FixtureDirectory(PathBuf);
impl FixtureDirectory {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("otpbar-activation-{}", rand::random::<u128>()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct EmptyMailbox(Arc<AtomicUsize>);
impl IntakeTransport for EmptyMailbox {
    fn check(&mut self) -> CheckFuture<'_> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(CheckCompleteness::Complete) })
    }
}
struct NoJitter;
impl JitterSource for NoJitter {
    fn healthy_jitter_basis_points(&mut self) -> i32 {
        0
    }
}

#[tokio::test]
async fn legacy_migration_restart_and_missing_key_gate_the_real_scheduler() {
    let directory = FixtureDirectory::new();
    let path = directory.0.join("state.bin");
    let legacy = directory.0.join(LEGACY_HISTORY_FILE_NAME);
    let mut secrets = FixtureSecrets::default();
    // A deliberately non-secret sentinel proves no row is lost or duplicated.
    let fixture = serde_json::json!([{
        "code": "synthetic-only",
        "sender": "fixture.invalid",
        "provider": "Fixture",
        "timestamp": SystemClock.now().unix_millis(),
        "message_id": "synthetic-message"
    }]);
    fs::write(&legacy, serde_json::to_vec(&fixture).unwrap()).unwrap();
    let active = activate_store_at(path.clone(), &mut secrets);
    assert_eq!(migration_readiness(&active), MigrationReadiness::Ready);
    let history_id = {
        let acceptance = active.as_ref().unwrap().acceptance.lock().await;
        let entries = acceptance.history_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].code(), "synthetic-only");
        entries[0].id().as_str().to_owned()
    };
    assert!(path.is_file());
    assert!(!legacy.exists());
    assert_eq!(
        activate_store_at(path.clone(), &mut secrets).err(),
        Some(StartupIssue::StoreInUse)
    );
    drop(active);
    let restored = activate_store_at(path.clone(), &mut secrets);
    assert_eq!(migration_readiness(&restored), MigrationReadiness::Ready);

    {
        let acceptance = restored.as_ref().unwrap().acceptance.lock().await;
        let entries = acceptance.history_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id().as_str(), history_id);
        assert_eq!(entries[0].code(), "synthetic-only");
    }

    let checks = Arc::new(AtomicUsize::new(0));
    let (_auth, statuses) = tokio::sync::watch::channel(AuthorizationStatus::Connected);
    let monitoring = spawn_monitoring(
        IntakeScheduler::new(
            EmptyMailbox(checks.clone()),
            Arc::new(SystemClock),
            NoJitter,
        ),
        statuses,
    );
    monitoring
        .set_migration_readiness(migration_readiness(&restored))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while checks.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ready restored startup checks the fake mailbox");
    drop(restored);
    let saved = fs::read(&path).unwrap();
    let mut missing = FixtureSecrets::default();
    let blocked = activate_store_at(path.clone(), &mut missing);
    assert_eq!(migration_readiness(&blocked), MigrationReadiness::Blocked);
    assert_eq!(
        blocked.as_ref().err(),
        Some(&StartupIssue::RecoveryRequired)
    );
    assert!(missing.0.is_none());
    assert_eq!(fs::read(&path).unwrap(), saved);
    let health = monitoring
        .set_migration_readiness(migration_readiness(&blocked))
        .await
        .unwrap();
    assert_eq!(health.status(), MonitoringHealthStatus::Stopped);
    let count = checks.load(Ordering::SeqCst);
    assert_eq!(
        monitoring.start().await.unwrap().status(),
        MonitoringHealthStatus::Stopped
    );
    monitoring.check_now().await.unwrap();
    assert_eq!(checks.load(Ordering::SeqCst), count);
}

#[test]
fn fresh_install_is_ready_and_invalid_legacy_is_preserved() {
    let directory = FixtureDirectory::new();
    let path = directory.0.join("state.bin");
    let mut secrets = FixtureSecrets::default();
    let active = activate_store_at(path.clone(), &mut secrets);
    assert_eq!(migration_readiness(&active), MigrationReadiness::Ready);
    assert!(secrets.0.is_some());
    drop(active);
    let legacy = directory.0.join(LEGACY_HISTORY_FILE_NAME);
    fs::write(&legacy, b"invalid fixture").unwrap();
    assert_eq!(
        activate_store_at(path, &mut secrets).err(),
        Some(StartupIssue::RecoveryRequired)
    );
    assert_eq!(fs::read(legacy).unwrap(), b"invalid fixture");
}

// Re-exec the native test binary: locks and in-memory state cannot survive
// between the two activations. Only this private fixture supplies credentials.
#[cfg(unix)]
#[test]
fn migrated_history_survives_a_new_process() {
    use std::{env, os::unix::fs::PermissionsExt, process::Command};
    const STAGE: &str = "OTPBAR_SYNTHETIC_RESTART_STAGE";
    const TEST: &str = "startup_activation_tests::migrated_history_survives_a_new_process";
    if let Ok(stage) = env::var(STAGE) {
        let dir = env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(
            dir.parent().unwrap(),
            env::temp_dir().canonicalize().unwrap()
        );
        assert!(dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("otpbar-activation-"));
        assert!(matches!(stage.as_str(), "migrate" | "restore"));
        let fixture_key = dir.join("test-only.key");
        let fixture_id = dir.join("test-only.id");
        let mut secrets = FixtureSecrets(if stage == "restore" {
            Some(fs::read(&fixture_key).unwrap())
        } else {
            None
        });
        let active = activate_store_at(dir.join("state.bin"), &mut secrets).unwrap();
        let acceptance = active.acceptance.try_lock().unwrap();
        let rows = acceptance.history_entries();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].code(), "synthetic-only");
        let id = rows[0].id().as_str();
        if stage == "migrate" {
            fs::write(fixture_key, secrets.0.unwrap()).unwrap();
            fs::write(fixture_id, id).unwrap();
        } else {
            assert_eq!(id, fs::read_to_string(fixture_id).unwrap());
        }
        return;
    }

    let fixture = FixtureDirectory::new();
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
    let legacy = fixture.0.join(LEGACY_HISTORY_FILE_NAME);
    let rows = serde_json::json!([{
        "code": "synthetic-only", "sender": "fixture.invalid", "provider": "Fixture",
        "timestamp": SystemClock.now().unix_millis(), "message_id": "synthetic-message"
    }]);
    fs::write(&legacy, serde_json::to_vec(&rows).unwrap()).unwrap();
    for stage in ["migrate", "restore"] {
        let result = Command::new(env::current_exe().unwrap())
            .current_dir(&fixture.0)
            .env(STAGE, stage)
            .args(["--exact", TEST])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{stage} failed: {}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert!(fixture.0.join("state.bin").is_file());
        assert!(!legacy.exists());
    }
}
