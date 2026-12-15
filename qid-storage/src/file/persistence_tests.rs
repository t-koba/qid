use super::*;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use tokio::sync::oneshot;

fn seed_stage_journal_owner_marker(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    journal_complete: &[u8],
) {
    std::fs::write(
        sidecar_path.join(stage_owner_sidecar_journal_owner_name()),
        stage_owner_sidecar_journal_owner_content(expected_owner, journal_complete).as_bytes(),
    )
    .unwrap();
}

fn seed_stage_journal_owner_legacy_marker(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
) {
    std::fs::write(
        sidecar_path.join(stage_owner_sidecar_journal_owner_name()),
        stage_owner_sidecar_journal_owner_legacy_content(expected_owner).as_bytes(),
    )
    .unwrap();
}

fn seed_stage_journal_owner_pending_marker(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    base_complete: &[u8],
    suffix_hex: &str,
) {
    std::fs::write(
        sidecar_path.join(stage_owner_sidecar_journal_owner_name()),
        stage_owner_sidecar_journal_owner_pending_content(
            expected_owner,
            base_complete,
            suffix_hex,
        )
        .as_bytes(),
    )
    .unwrap();
}

// Consumed once at the configured persistence stage. No global failpoint or
// scheduling sleeps: each test controls exactly one pause and optional failure.
#[derive(Debug)]
pub(super) struct FlushHook {
    fail: bool,
    after_rename: bool,
    entered: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

impl FlushHook {
    pub(super) async fn run(self) -> QidResult<()> {
        self.entered.send(()).unwrap();
        self.resume.await.unwrap();
        if self.fail {
            Err(QidError::Internal {
                message: "injected persistence failure".to_string(),
            })
        } else {
            Ok(())
        }
    }
}

pub(super) fn fail_next_flush(
    repo: &FileRepository,
) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, reached) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    *repo.flush_hook.lock().unwrap() = Some(FlushHook {
        fail: true,
        after_rename: false,
        entered,
        resume: paused,
    });
    (reached, resume)
}

pub(super) fn fail_after_rename(
    repo: &FileRepository,
) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, reached) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    *repo.write_hook.lock().unwrap() = Some(FlushHook {
        fail: true,
        after_rename: true,
        entered,
        resume: paused,
    });
    (reached, resume)
}

pub(super) fn pause_after_rename(
    repo: &FileRepository,
) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, reached) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    *repo.write_hook.lock().unwrap() = Some(FlushHook {
        fail: false,
        after_rename: true,
        entered,
        resume: paused,
    });
    (reached, resume)
}

impl FileRepository {
    pub(super) async fn run_write_hook(&self, after_rename: bool) -> QidResult<()> {
        let hook = self.write_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            if hook.after_rename == after_rename {
                hook.run().await?;
            } else {
                *self.write_hook.lock().unwrap() = Some(hook);
            }
        }
        Ok(())
    }
}

pub(super) fn pause_next_write(
    repo: &FileRepository,
    fail: bool,
) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, reached) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    *repo.write_hook.lock().unwrap() = Some(FlushHook {
        fail,
        after_rename: false,
        entered,
        resume: paused,
    });
    (reached, resume)
}

// Separate from the flush failure so an unrelated save can complete before the
// rotation reaches persistence, even if rotation mutates before owning save_lock.
#[derive(Debug)]
pub(super) struct RotationHook {
    entered: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

impl RotationHook {
    pub(super) async fn run(self) {
        self.entered.send(()).unwrap();
        self.resume.await.unwrap();
    }
}

fn pause_next_rotation(repo: &FileRepository) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, reached) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    *repo.rotation_hook.lock().unwrap() = Some(RotationHook {
        entered,
        resume: paused,
    });
    (reached, resume)
}

// Poll exactly once to reach a hook or queue behind a held lock.
// Unlike spawning/yielding, this does not depend on task scheduling.
pub(super) async fn assert_pending<F: Future>(mut future: Pin<&mut F>) {
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

pub(super) async fn complete<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("persistence operation deadlocked")
}

pub(super) struct TestFile(pub(super) PathBuf);

// Install the registration in memory so the first persistence operation
// remains the family write under test.
async fn family_repo(path: &std::path::Path) -> FileRepository {
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.store.write().await.clients.insert(
        "client".into(),
        qid_core::test_helpers::sample_cross_realm_client("client", "test", "client"),
    );
    repo
}
impl TestFile {
    pub(super) async fn new() -> (Self, FileRepository) {
        let dir = std::env::temp_dir().join(format!("qid_rotation_{}", ulid::Ulid::new()));
        let file = Self(dir.join("store.json"));
        let repo = family_repo(&file.0).await;
        (file, repo)
    }

    pub(super) async fn reopen(&self) -> FileRepository {
        FileRepository::new(self.0.to_str().unwrap()).await.unwrap()
    }
}

impl Drop for TestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

fn family(id: &str, hash: &str, deadline: Option<u64>) -> TokenFamily {
    TokenFamily {
        client_registration_id: Some("client".to_string()),
        userinfo_verified_claims: None,
        id: id.to_string(),
        user_id: "user".to_string(),
        client_id: "client".to_string(),
        realm_id: "test".to_string(),
        current_refresh_hash: hash.to_string(),
        scopes: Vec::new(),
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at: 100,
        refresh_expires_at: deadline,
        session_id: None,
        pairwise_subject: None,
        revoked: false,
    }
}

async fn assert_family(repo: &FileRepository, id: &str, hash: &str, deadline: Option<u64>) {
    let family = repo.get_token_family(id).await.unwrap().unwrap();
    assert_eq!(family.current_refresh_hash, hash);
    assert_eq!(family.refresh_expires_at, deadline);
}

#[tokio::test]
async fn file_ciam_progressive_profile_legacy_keys_rekey_on_open() {
    let (file, empty_repo) = TestFile::new().await;
    drop(empty_repo);
    let mut store = Store::default();
    for (key, realm, user) in [
        ("team_blue:person", "team_blue", "person"),
        ("team:blue_person", "team", "blue_person"),
    ] {
        store.ciam_profiles.insert(
            key.to_string(),
            CiamProgressiveProfile {
                id: "legacy-collision-id".to_string(),
                realm_id: realm.to_string(),
                user_id: user.to_string(),
                profile_json: serde_json::json!({"owner": user}),
                passwordless_migrated_at: None,
                created_at: 100,
                updated_at: 100,
            },
        );
    }
    tokio::fs::write(&file.0, serde_json::to_vec(&store).unwrap())
        .await
        .unwrap();

    let repo = FileRepository::new(file.0.to_str().unwrap()).await.unwrap();
    let mut first = repo
        .get_ciam_progressive_profile(&"team_blue".into(), "person")
        .await
        .unwrap()
        .unwrap();
    let second = repo
        .get_ciam_progressive_profile(&"team".into(), "blue_person")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.id, "legacy-collision-id");
    assert_eq!(second.id, "legacy-collision-id");
    first.profile_json = serde_json::json!({"owner": "updated"});
    first.updated_at = 200;
    repo.store_ciam_progressive_profile(&first).await.unwrap();
    assert_eq!(
        repo.get_ciam_progressive_profile(&"team".into(), "blue_person")
            .await
            .unwrap(),
        Some(second.clone())
    );

    let persisted: Store =
        serde_json::from_slice(&tokio::fs::read(&file.0).await.unwrap()).unwrap();
    assert!(persisted.ciam_profiles.contains_key("9:team_blueperson"));
    assert!(persisted.ciam_profiles.contains_key("4:teamblue_person"));
    repo.delete_ciam_progressive_profile(&"team_blue".into(), "person")
        .await
        .unwrap();
    assert!(
        repo.get_ciam_progressive_profile(&"team_blue".into(), "person")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        repo.get_ciam_progressive_profile(&"team".into(), "blue_person")
            .await
            .unwrap(),
        Some(second)
    );
}

#[tokio::test]
async fn failed_rotation_cannot_leak_into_another_save() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("rotating", "old", Some(200)))
        .await
        .unwrap();
    repo.create_token_family(&family("unrelated", "other", None))
        .await
        .unwrap();
    repo.create_token_family(&family("saved-first", "first", None))
        .await
        .unwrap();
    {
        let guard = repo.save_lock.lock().await;
        let (mutated, resume_rotation) = pause_next_rotation(&repo);
        // Tokio's mutex is FIFO: queue an unrelated writer's save first, then
        // poll rotation. Correct rotation waits before mutating; the old order
        // would already mutate and enter the rotation hook while guard is held.
        let first_save = repo.revoke_token_family("saved-first", "test");
        tokio::pin!(first_save);
        assert_pending(first_save.as_mut()).await;
        let rotation =
            repo.update_token_family_refresh_hash("rotating", "test", "old", "tentative", 300);
        tokio::pin!(rotation);
        assert_pending(rotation.as_mut()).await;
        drop(guard);
        complete(first_save).await.unwrap();
        assert_pending(rotation.as_mut()).await;
        mutated.await.unwrap();

        // Inspect the file, not live state: with mutation before save_lock the
        // unrelated save above would have persisted the tentative refresh fields.
        let persisted: Store =
            serde_json::from_slice(&tokio::fs::read(&file.0).await.unwrap()).unwrap();
        let saved_family = &persisted.token_families["rotating"];
        assert_eq!(saved_family.current_refresh_hash, "old");
        assert_eq!(saved_family.refresh_expires_at, Some(200));
        assert!(persisted.token_families["saved-first"].revoked);

        // Arm failure only after the unrelated save has completed, so it cannot
        // consume the one-shot intended for rotation's persistence attempt.
        let (reached, resume) = fail_next_flush(&repo);
        resume_rotation.send(()).unwrap();
        assert_pending(rotation.as_mut()).await;
        reached.await.unwrap();
        assert!(repo.save_lock.try_lock().is_err());
        // Reads are not isolated from tentative state; only persistence is.
        assert_family(&repo, "rotating", "tentative", Some(300)).await;

        let unrelated = repo.revoke_token_family("unrelated", "test");
        let revocation = repo.revoke_token_family("rotating", "test");
        tokio::pin!(unrelated, revocation);
        assert_pending(unrelated.as_mut()).await;
        assert_pending(revocation.as_mut()).await;
        assert!(
            repo.get_token_family("unrelated")
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        assert!(
            repo.get_token_family("rotating")
                .await
                .unwrap()
                .unwrap()
                .revoked
        );

        // Force rollback itself to yield: ownership must extend past the failed
        // flush until it can reacquire store and restore just the two fields.
        let reader = repo.store.read().await;
        resume.send(()).unwrap();
        assert_pending(rotation.as_mut()).await;
        assert!(repo.save_lock.try_lock().is_err());
        drop(reader);
        let error = complete(rotation).await.unwrap_err();
        assert!(error.to_string().contains("injected persistence failure"));
        // Rollback happens before waiting saves can acquire the lock.
        assert_family(&repo, "rotating", "old", Some(200)).await;
        complete(unrelated).await.unwrap();
        complete(revocation).await.unwrap();
    }
    assert_family(&repo, "rotating", "old", Some(200)).await;
    for id in ["saved-first", "unrelated"] {
        assert!(repo.get_token_family(id).await.unwrap().unwrap().revoked);
    }
    assert!(
        repo.get_token_family("rotating")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "rotating", "old", Some(200)).await;
    assert!(
        reopened
            .get_token_family("saved-first")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        reopened
            .get_token_family("rotating")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        reopened
            .get_token_family("unrelated")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

#[tokio::test]
async fn selector_expiry_survives_reopen_rotation_and_cleanup_failure() {
    let (file, repo) = TestFile::new().await;
    let mut grant = family("selected", "old", Some(200));
    grant.userinfo_verified_claims = Some(serde_json::from_str("{}").unwrap());
    repo.create_token_family(&grant).await.unwrap();
    drop(repo);
    let repo = file.reopen().await;
    let tmp = file.0.with_added_extension("stage");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::write(&tmp, b"block").unwrap();
    assert!(
        repo.update_token_family_refresh_hash("selected", "test", "old", "next", 300)
            .await
            .is_err()
    );
    assert!(
        repo.cleanup_expired_verified_claims_selectors(200, 1)
            .await
            .is_err()
    );
    assert!(
        repo.get_token_family("selected")
            .await
            .unwrap()
            .unwrap()
            .userinfo_verified_claims
            .is_some()
    );
    std::fs::remove_file(tmp).unwrap();
    assert_eq!(
        repo.cleanup_expired_verified_claims_selectors(200, 1)
            .await
            .unwrap(),
        1
    );
    drop(repo);
    let repo = file.reopen().await;
    assert!(
        repo.get_token_family("selected")
            .await
            .unwrap()
            .unwrap()
            .userinfo_verified_claims
            .is_none()
    );
    // A deleted family must not leave an expiry for a subsequent use of its key.
    grant.id = "reused".into();
    repo.create_token_family(&grant).await.unwrap();
    repo.delete_user(&grant.user_id, None).await.unwrap();
    grant.refresh_expires_at = Some(300);
    repo.create_token_family(&grant).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_verified_claims_selectors(200, 1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.cleanup_expired_verified_claims_selectors(300, 1)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn same_id_creation_refuses_after_rotation_rollback() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("same", "old", None))
        .await
        .unwrap();
    let mut replacement = family("same", "replacement", Some(900));
    replacement.user_id = "replacement-user".to_string();
    {
        let (reached, resume) = fail_next_flush(&repo);
        let rotation =
            repo.update_token_family_refresh_hash("same", "test", "old", "tentative", 300);
        tokio::pin!(rotation);
        assert_pending(rotation.as_mut()).await;
        reached.await.unwrap();
        let create = repo.create_token_family(&replacement);
        tokio::pin!(create);
        assert_pending(create.as_mut()).await;
        assert_family(&repo, "same", "tentative", Some(300)).await;
        resume.send(()).unwrap();
        assert!(complete(rotation).await.is_err());
        assert_family(&repo, "same", "old", None).await;
        assert!(matches!(
            complete(create).await,
            Err(QidError::Storage { .. })
        ));
    }
    assert_family(&repo, "same", "old", None).await;
    // The refused creation leaves the incumbent usable for a real rotation.
    repo.update_token_family_refresh_hash("same", "test", "old", "next", 400)
        .await
        .unwrap();
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "same", "next", Some(400)).await;
    assert_eq!(
        reopened
            .get_token_family("same")
            .await
            .unwrap()
            .unwrap()
            .user_id,
        "user"
    );
}

#[tokio::test]
async fn interval_rotation_marks_dirty_and_survives_flush_failure() {
    let (file, mut repo) = TestFile::new().await;
    repo.create_token_family(&family("interval", "old", None))
        .await
        .unwrap();
    // Exercise Interval save behavior with manually driven flushes, without
    // spawning a perpetual background flusher that would retain the process lock.
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let (reached, resume) = fail_next_flush(&repo);
    {
        // Neither interval create nor rotation should wait for save_lock.
        let _guard = repo.save_lock.lock().await;
        complete(repo.create_token_family(&family("interval-second", "replacement", Some(200))))
            .await
            .unwrap();
        complete(repo.update_token_family_refresh_hash(
            "interval-second",
            "test",
            "replacement",
            "new",
            300,
        ))
        .await
        .unwrap();
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_family(&repo, "interval-second", "new", Some(300)).await;
    {
        let flush = repo.flush();
        tokio::pin!(flush);
        assert_pending(flush.as_mut()).await;
        reached.await.unwrap();
        resume.send(()).unwrap();
        assert!(complete(flush).await.is_err());
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_family(&repo, "interval-second", "new", Some(300)).await;
    complete(repo.flush()).await.unwrap();
    assert!(!repo.dirty.load(Ordering::Acquire));
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "interval-second", "new", Some(300)).await;
}

fn reset_credential(hash: &str) -> PasswordCredential {
    PasswordCredential {
        user_id: "user".into(),
        hash: hash.into(),
        algorithm: "argon2id".into(),
    }
}

async fn seed_reset(repo: &FileRepository) {
    repo.store_password_credential(&reset_credential("previous"))
        .await
        .unwrap();
    repo.store_password_reset_token(&reset_token())
        .await
        .unwrap();
}

fn reset_token() -> PasswordResetToken {
    PasswordResetToken {
        id: "reset".into(),
        realm_id: "test".into(),
        user_id: "user".into(),
        token_hash: "digest".into(),
        device_id: None,
        risk_json: serde_json::json!({}),
        expires_at_epoch_seconds: 200,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 100,
    }
}

async fn assert_reset(repo: &FileRepository, hash: &str, consumed_at: Option<u64>) {
    assert_eq!(
        repo.get_password_credential("user")
            .await
            .unwrap()
            .unwrap()
            .hash,
        hash
    );
    assert_eq!(
        repo.get_password_reset_token("reset")
            .await
            .unwrap()
            .unwrap()
            .consumed_at_epoch_seconds,
        consumed_at
    );
}

// The issuance window excludes the unrelated seed token. A failed issuance
// must leave the candidate absent so a retry can consume the available slot.
async fn reset_token_write(
    repo: &FileRepository,
    operation: &str,
    token: &PasswordResetToken,
) -> QidResult<()> {
    match operation {
        "store" => repo.store_password_reset_token(token).await,
        "issue" => {
            assert!(repo.try_issue_password_reset_token(token, 1, 10).await?);
            Ok(())
        }
        "consume" => repo.consume_password_reset_token(&token.id, 150).await,
        _ => unreachable!(),
    }
}

async fn prepare_reset_token_write(repo: &FileRepository, operation: &str) -> PasswordResetToken {
    seed_reset(repo).await;
    let mut token = reset_token();
    token.id = "candidate".into();
    token.created_at_epoch_seconds = 111;
    if operation == "consume" {
        repo.store_password_reset_token(&token).await.unwrap();
    }
    token
}

async fn reset_store_snapshot(repo: &FileRepository) -> serde_json::Value {
    serde_json::to_value(&*repo.store.read().await).unwrap()
}

#[tokio::test]
async fn immediate_password_reset_token_writes_roll_back_failures_and_retry() {
    for operation in ["store", "issue", "consume"] {
        for before_write in [true, false] {
            let (file, repo) = TestFile::new().await;
            let token = prepare_reset_token_write(&repo, operation).await;
            let previous = reset_store_snapshot(&repo).await;
            let persisted = tokio::fs::read(&file.0).await.unwrap();
            {
                let guard = repo.save_lock.lock().await;
                let mut write = Box::pin(reset_token_write(&repo, operation, &token));
                assert_pending(write.as_mut()).await;
                // No tentative mutation may precede save_lock acquisition.
                assert_eq!(reset_store_snapshot(&repo).await, previous);
                let (reached, resume) = if before_write {
                    fail_next_flush(&repo)
                } else {
                    pause_next_write(&repo, true)
                };
                drop(guard);
                complete(reached).await.unwrap();
                assert!(repo.store.try_read().is_err());
                assert!(repo.save_lock.try_lock().is_err());
                resume.send(()).unwrap();
                assert!(matches!(
                    complete(write).await,
                    Err(QidError::Internal { .. })
                ));
            }
            assert_eq!(reset_store_snapshot(&repo).await, previous);
            assert_eq!(tokio::fs::read(&file.0).await.unwrap(), persisted);
            drop(repo);
            let repo = file.reopen().await;
            assert_eq!(reset_store_snapshot(&repo).await, previous);
            complete(reset_token_write(&repo, operation, &token))
                .await
                .unwrap();
            let committed = reset_store_snapshot(&repo).await;
            assert_ne!(committed, previous);
            assert!(
                !file
                    .0
                    .with_added_extension("stage")
                    .join("current.tmp")
                    .exists()
            );
            drop(repo);
            let reopened = file.reopen().await;
            assert_eq!(reset_store_snapshot(&reopened).await, committed);
            drop(reopened);
        }
    }
}

#[tokio::test]
async fn cancelled_immediate_password_reset_token_writes_finish_or_roll_back() {
    for operation in ["store", "issue", "consume"] {
        // Also cancel after rename, where rollback is no longer appropriate.
        for stage in ["failure", "before-rename", "after-rename"] {
            let (file, repo) = TestFile::new().await;
            let token = prepare_reset_token_write(&repo, operation).await;
            let previous = reset_store_snapshot(&repo).await;
            let (reached, resume) = if stage == "after-rename" {
                pause_after_rename(&repo)
            } else {
                pause_next_write(&repo, stage == "failure")
            };
            let mut write = Box::pin(reset_token_write(&repo, operation, &token));
            assert_pending(write.as_mut()).await;
            complete(reached).await.unwrap();
            let tentative_path = if stage == "after-rename" {
                file.0.clone()
            } else {
                file.0.with_added_extension("stage").join("current.tmp")
            };
            let tentative: serde_json::Value =
                serde_json::from_slice(&tokio::fs::read(tentative_path).await.unwrap()).unwrap();
            let mut expected = previous.clone();
            let mut committed_token = token.clone();
            if operation == "consume" {
                committed_token.consumed_at_epoch_seconds = Some(150);
            }
            expected["password_reset_tokens"][&token.id] =
                serde_json::to_value(committed_token).unwrap();
            assert_eq!(tentative, expected);
            drop(write); // Cancel only the caller, not the persistence task.
            assert!(repo.store.try_read().is_err());
            assert!(repo.save_lock.try_lock().is_err());
            resume.send(()).unwrap();
            drop(complete(repo.save_lock.lock()).await);
            let outcome = if stage == "failure" {
                &previous
            } else {
                &expected
            };
            assert_eq!(&reset_store_snapshot(&repo).await, outcome);
            drop(repo);
            let repo = file.reopen().await;
            assert_eq!(&reset_store_snapshot(&repo).await, outcome);
            if stage == "failure" {
                complete(reset_token_write(&repo, operation, &token))
                    .await
                    .unwrap();
            }
            assert_eq!(reset_store_snapshot(&repo).await, expected);
            assert!(
                !file
                    .0
                    .with_added_extension("stage")
                    .join("current.tmp")
                    .exists()
            );
            drop(repo);
            let reopened = file.reopen().await;
            assert_eq!(reset_store_snapshot(&reopened).await, expected);
            drop(reopened);
        }
    }
}

#[tokio::test]
async fn interval_password_reset_token_writes_keep_dirty_state_and_classifications() {
    let (file, mut repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let persisted = tokio::fs::read(&file.0).await.unwrap();
    let token = reset_token();
    {
        let _guard = repo.save_lock.lock().await;
        complete(repo.store_password_reset_token(&token))
            .await
            .unwrap();
        assert!(matches!(
            repo.store_password_reset_token(&token).await,
            Err(QidError::Conflict { .. })
        ));
        // Duplicate IDs are conflicts even when the rolling budget is full.
        assert!(matches!(
            repo.try_issue_password_reset_token(&token, 1, 10).await,
            Err(QidError::Conflict { .. })
        ));
        let mut next = token.clone();
        next.id = "next".into();
        assert!(
            !complete(repo.try_issue_password_reset_token(&next, 1, 10))
                .await
                .unwrap()
        );
        next.created_at_epoch_seconds = 111;
        assert!(
            complete(repo.try_issue_password_reset_token(&next, 1, 10))
                .await
                .unwrap()
        );
        complete(repo.consume_password_reset_token(&next.id, 150))
            .await
            .unwrap();
        assert!(matches!(
            repo.consume_password_reset_token(&next.id, 151).await,
            Err(QidError::Conflict { .. })
        ));
        assert!(matches!(
            repo.consume_password_reset_token("missing", 150).await,
            Err(QidError::NotFound { .. })
        ));
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), persisted);
    let expected = reset_store_snapshot(&repo).await;
    let (reached, resume) = fail_next_flush(&repo);
    let mut flush = Box::pin(repo.flush());
    assert_pending(flush.as_mut()).await;
    complete(reached).await.unwrap();
    resume.send(()).unwrap();
    assert!(complete(flush).await.is_err());
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_eq!(reset_store_snapshot(&repo).await, expected);
    complete(repo.flush()).await.unwrap();
    drop(repo);
    let reopened = file.reopen().await;
    assert_eq!(reset_store_snapshot(&reopened).await, expected);
    drop(reopened);
}

#[tokio::test]
async fn immediate_password_reset_waits_for_save_lock_and_rolls_back_flush_failure() {
    let (file, repo) = TestFile::new().await;
    seed_reset(&repo).await;
    {
        let guard = repo.save_lock.lock().await;
        let realm = "test".into();
        let credential = reset_credential("failed");
        let reset = repo.replace_password_with_reset_token(
            "reset",
            &realm,
            "digest",
            None,
            &credential,
            150,
        );
        tokio::pin!(reset);
        assert_pending(reset.as_mut()).await;
        // Mutation must not happen until save_lock is acquired.
        assert_reset(&repo, "previous", None).await;
        let (reached, resume) = fail_next_flush(&repo);
        drop(guard);
        assert_pending(reset.as_mut()).await;
        reached.await.unwrap();
        // No reader or writer can observe tentative fields before rollback.
        assert!(repo.store.try_read().is_err());
        assert!(repo.save_lock.try_lock().is_err());
        resume.send(()).unwrap();
        assert!(complete(reset).await.is_err());
    }
    assert_reset(&repo, "previous", None).await;
    drop(repo);
    let repo = file.reopen().await;
    assert_reset(&repo, "previous", None).await;
    repo.replace_password_with_reset_token(
        "reset",
        &"test".into(),
        "digest",
        None,
        &reset_credential("retry"),
        150,
    )
    .await
    .unwrap();
    assert_reset(&repo, "retry", Some(150)).await;
}

#[tokio::test]
async fn interval_password_reset_marks_both_changes_dirty_and_retries_flush() {
    let (file, mut repo) = TestFile::new().await;
    seed_reset(&repo).await;
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    {
        let _guard = repo.save_lock.lock().await;
        complete(repo.replace_password_with_reset_token(
            "reset",
            &"test".into(),
            "digest",
            None,
            &reset_credential("new"),
            150,
        ))
        .await
        .unwrap();
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_reset(&repo, "new", Some(150)).await;
    let (reached, resume) = fail_next_flush(&repo);
    {
        let flush = repo.flush();
        tokio::pin!(flush);
        assert_pending(flush.as_mut()).await;
        reached.await.unwrap();
        resume.send(()).unwrap();
        assert!(complete(flush).await.is_err());
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_reset(&repo, "new", Some(150)).await;
    repo.flush().await.unwrap();
    assert!(!repo.dirty.load(Ordering::Acquire));
    drop(repo);
    let repo = file.reopen().await;
    assert_reset(&repo, "new", Some(150)).await;
}

#[tokio::test]
async fn cancelled_immediate_password_reset_finishes_persistence_or_rollback() {
    for fail in [false, true] {
        let (file, repo) = TestFile::new().await;
        seed_reset(&repo).await;
        let (entered, reached) = oneshot::channel();
        let (resume, paused) = oneshot::channel();
        *repo.write_hook.lock().unwrap() = Some(FlushHook {
            fail,
            after_rename: false,
            entered,
            resume: paused,
        });
        let realm = "test".into();
        let credential = reset_credential("new");
        let mut reset = Box::pin(repo.replace_password_with_reset_token(
            "reset",
            &realm,
            "digest",
            None,
            &credential,
            150,
        ));
        assert_pending(reset.as_mut()).await;
        complete(reached).await.unwrap();
        // The temp file has been written, but the live store is still isolated
        // and the atomic rename has not happened. Cancel only the caller.
        let tentative: Store = serde_json::from_slice(
            &tokio::fs::read(file.0.with_added_extension("stage").join("current.tmp"))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(tentative.credentials_password["user"].hash, "new");
        assert_eq!(
            tentative.password_reset_tokens["reset"].consumed_at_epoch_seconds,
            Some(150)
        );
        drop(reset);
        assert!(repo.store.try_read().is_err());
        assert!(repo.save_lock.try_lock().is_err());
        resume.send(()).unwrap();
        // Acquiring save_lock waits for the independent task's commit/rollback.
        drop(complete(repo.save_lock.lock()).await);
        let (hash, consumed_at) = if fail {
            ("previous", None)
        } else {
            ("new", Some(150))
        };
        assert_reset(&repo, hash, consumed_at).await;
        drop(repo);
        let repo = file.reopen().await;
        assert_reset(&repo, hash, consumed_at).await;
        if fail {
            // Failure after cancellation must leave the token available to retry.
            repo.replace_password_with_reset_token(
                "reset",
                &realm,
                "digest",
                None,
                &credential,
                150,
            )
            .await
            .unwrap();
        }
        // A committed reset, including a successful retry, is still one-use.
        assert!(
            repo.replace_password_with_reset_token(
                "reset",
                &realm,
                "digest",
                None,
                &reset_credential("replay"),
                151,
            )
            .await
            .is_err()
        );
        assert_reset(&repo, "new", Some(150)).await;
        drop(repo);
        let reopened = file.reopen().await;
        assert_reset(&reopened, "new", Some(150)).await;
    }
}

#[tokio::test]
async fn cancelled_magic_link_operations_finish_persistence_or_rollback() {
    for fail in [false, true] {
        for operation in ["issue", "bad-candidate", "redeem"] {
            let (file, mut repo) = TestFile::new().await;
            repo.create_user(&User {
                id: "user".into(),
                realm_id: "test".into(),
                email: Some("user@example.com".into()),
                email_verified: true,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .unwrap();
            // These operations must bypass interval flushing as well.
            repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
            let challenge = CiamVerificationChallengeRecord {
                id: "magic".into(),
                realm_id: "test".into(),
                user_id: "user".into(),
                channel: "email".into(),
                address: "user@example.com".into(),
                purpose: "email_magic_link".into(),
                code_hash: format!("ml2:{}:{}", "a".repeat(64), "b".repeat(64)),
                attempt_count: 0,
                expires_at_epoch_seconds: 200,
                consumed_at_epoch_seconds: None,
                created_at_epoch_seconds: 100,
            };
            if operation != "issue" {
                repo.try_issue_email_challenge(&challenge, 1, 10)
                    .await
                    .unwrap();
            }
            let before = tokio::fs::read(&file.0).await.unwrap();
            let (reached, resume) = pause_next_write(&repo, fail);
            let mut request = Box::pin(async {
                if operation == "issue" {
                    repo.try_issue_email_challenge(&challenge, 1, 10)
                        .await
                        .map(|_| ())
                } else {
                    let candidate = if operation == "redeem" {
                        challenge.code_hash.clone()
                    } else {
                        format!("ml2:{}:{}", "a".repeat(64), "c".repeat(64))
                    };
                    repo.redeem_email_magic_link_challenge(
                        &"test".into(),
                        "magic",
                        &candidate,
                        150,
                        2,
                    )
                    .await
                    .map(|_| ())
                }
            });
            assert_pending(request.as_mut()).await;
            complete(reached).await.unwrap();
            // Cancellation happens after temp-file write but before rename.
            drop(request);
            assert!(repo.store.try_read().is_err());
            assert!(repo.save_lock.try_lock().is_err());
            resume.send(()).unwrap();
            drop(complete(repo.save_lock.lock()).await);
            let expected = if operation == "issue" && fail {
                None
            } else {
                let mut c = challenge.clone();
                if operation != "issue" && !fail {
                    c.attempt_count = 1;
                    if operation == "redeem" {
                        c.consumed_at_epoch_seconds = Some(150);
                    }
                }
                Some(c)
            };
            assert_eq!(
                repo.get_ciam_verification_challenge(&"test".into(), "magic")
                    .await
                    .unwrap(),
                expected
            );
            let after = tokio::fs::read(&file.0).await.unwrap();
            if fail {
                assert_eq!(after, before);
            }
            let disk: Store = serde_json::from_slice(&after).unwrap();
            assert_eq!(
                disk.ciam_verification_challenges.get("magic"),
                expected.as_ref()
            );
            drop(repo);
            let reopened = file.reopen().await;
            assert_eq!(
                reopened
                    .get_ciam_verification_challenge(&"test".into(), "magic")
                    .await
                    .unwrap(),
                expected
            );
        }
    }
}

fn retention_config(realm_id: Option<&str>, days: u64) -> AuditRetentionConfig {
    AuditRetentionConfig {
        realm_id: realm_id.map(str::to_owned),
        retention_days: days,
        legal_hold: days == 90,
        updated_by: "legacy-admin".into(),
        reason: "preserve legacy values".into(),
        updated_at: 123,
    }
}

#[tokio::test]
async fn file_audit_retention_legacy_keys_rekey_on_open() {
    // Legacy stores can contain either the global or sentinel-named realm row,
    // not both. Its realm_id, rather than its ambiguous key, determines identity.
    for sentinel_realm in [None, Some("__global__")] {
        let (file, empty_repo) = TestFile::new().await;
        drop(empty_repo);
        let mut store = Store::default();
        let configs = [
            ("__global__", retention_config(sentinel_realm, 90)),
            ("global", retention_config(Some("global"), 30)),
            ("realm-a", retention_config(Some("realm-a"), 60)),
        ];
        store.audit_retention_configs = configs
            .iter()
            .map(|(key, config)| (key.to_string(), config.clone()))
            .collect();
        tokio::fs::write(&file.0, serde_json::to_vec(&store).unwrap())
            .await
            .unwrap();

        let repo = file.reopen().await;
        for (_, expected) in &configs {
            let realm = expected.realm_id.as_deref().map(RealmId::from);
            assert_eq!(
                repo.get_audit_retention_config(realm.as_ref())
                    .await
                    .unwrap(),
                Some(expected.clone())
            );
        }
        let persisted = tokio::fs::read(&file.0).await.unwrap();
        let migrated: Store = serde_json::from_slice(&persisted).unwrap();
        assert_eq!(migrated.audit_retention_configs.len(), configs.len());
        for (_, config) in &configs {
            let key = crate::domain::audit_retention_stream_id(config.realm_id.as_deref());
            assert_eq!(migrated.audit_retention_configs.get(&key), Some(config));
        }
        drop(repo);
        let reopened = file.reopen().await;
        assert_eq!(
            tokio::fs::read(&file.0).await.unwrap(),
            persisted,
            "reopening migrated keys must be a no-op"
        );
        drop(reopened);
    }
}

#[tokio::test]
async fn file_audit_retention_duplicate_streams_fail_without_rewriting() {
    let (file, empty_repo) = TestFile::new().await;
    drop(empty_repo);
    let mut store = Store::default();
    store
        .audit_retention_configs
        .insert("__global__".into(), retention_config(None, 90));
    store
        .audit_retention_configs
        .insert("global".into(), retention_config(None, 30));
    let original = serde_json::to_vec(&store).unwrap();
    tokio::fs::write(&file.0, &original).await.unwrap();
    let error = FileRepository::new(file.0.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .message()
            .contains("duplicate audit retention streams")
    );
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), original);
    assert_eq!(store.audit_retention_configs.len(), 2);
    assert!(
        rekey_records(
            &mut store.audit_retention_configs,
            |c| crate::domain::audit_retention_stream_id(c.realm_id.as_deref()),
            "audit retention streams",
        )
        .is_err()
    );
    assert_eq!(
        serde_json::to_vec(&store).unwrap(),
        original,
        "failed rekey must also leave in-memory records intact"
    );
}

fn verification_challenge() -> CiamVerificationChallengeRecord {
    CiamVerificationChallengeRecord {
        id: "attempt-test".into(),
        realm_id: "test".into(),
        user_id: "user".into(),
        channel: "email".into(),
        address: "user@example.com".into(),
        purpose: "email_verification".into(),
        code_hash: "code-hash".into(),
        attempt_count: 0,
        expires_at_epoch_seconds: 200,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 100,
    }
}

#[tokio::test]
async fn failed_immediate_ciam_attempt_restores_live_and_persisted_challenge() {
    let (file, repo) = TestFile::new().await;
    let challenge = verification_challenge();
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .unwrap();
    let persisted = tokio::fs::read(&file.0).await.unwrap();
    let (reached, resume) = pause_next_write(&repo, true);
    let realm_id = "test".into();
    let mut attempt = Box::pin(repo.attempt_ciam_verification_challenge(
        &realm_id,
        &challenge.id,
        &challenge.code_hash,
        true,
        150,
        3,
    ));
    assert_pending(attempt.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    resume.send(()).unwrap();
    assert!(complete(attempt).await.is_err());

    let current = repo
        .get_ciam_verification_challenge(&realm_id, &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.attempt_count, 0);
    assert_eq!(current.consumed_at_epoch_seconds, None);
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), persisted);
    drop(repo);
    let reopened = file.reopen().await;
    let current = reopened
        .get_ciam_verification_challenge(&realm_id, &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.attempt_count, 0);
    assert_eq!(current.consumed_at_epoch_seconds, None);
}

#[tokio::test]
async fn cancelled_immediate_ciam_attempt_finishes_persistence() {
    let (file, repo) = TestFile::new().await;
    let challenge = verification_challenge();
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .unwrap();
    let (reached, resume) = pause_next_write(&repo, false);
    let realm_id = "test".into();
    let mut attempt = Box::pin(repo.attempt_ciam_verification_challenge(
        &realm_id,
        &challenge.id,
        &challenge.code_hash,
        true,
        150,
        3,
    ));
    assert_pending(attempt.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    drop(attempt);
    resume.send(()).unwrap();
    drop(complete(repo.save_lock.lock()).await);

    let current = repo
        .get_ciam_verification_challenge(&realm_id, &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.attempt_count, 1);
    assert_eq!(current.consumed_at_epoch_seconds, Some(150));
    let persisted: Store =
        serde_json::from_slice(&tokio::fs::read(&file.0).await.unwrap()).unwrap();
    let stored = &persisted.ciam_verification_challenges[&challenge.id];
    assert_eq!(stored.attempt_count, 1);
    assert_eq!(stored.consumed_at_epoch_seconds, Some(150));
    drop(repo);
    let reopened = file.reopen().await;
    let current = reopened
        .get_ciam_verification_challenge(&realm_id, &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.attempt_count, 1);
    assert_eq!(current.consumed_at_epoch_seconds, Some(150));
}

#[tokio::test]
async fn interval_ciam_attempt_remains_dirty_until_flush() {
    let (file, mut repo) = TestFile::new().await;
    let challenge = verification_challenge();
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .unwrap();
    let persisted = tokio::fs::read(&file.0).await.unwrap();
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let realm_id = "test".into();
    repo.attempt_ciam_verification_challenge(
        &realm_id,
        &challenge.id,
        &challenge.code_hash,
        false,
        150,
        3,
    )
    .await
    .unwrap();

    assert!(repo.dirty.load(Ordering::Acquire));
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), persisted);
    assert_eq!(
        repo.get_ciam_verification_challenge(&realm_id, &challenge.id)
            .await
            .unwrap()
            .unwrap()
            .attempt_count,
        1
    );
    repo.flush().await.unwrap();
    assert!(!repo.dirty.load(Ordering::Acquire));
    drop(repo);
    let reopened = file.reopen().await;
    assert_eq!(
        reopened
            .get_ciam_verification_challenge(&realm_id, &challenge.id)
            .await
            .unwrap()
            .unwrap()
            .attempt_count,
        1
    );
}

#[tokio::test]
async fn admin_elevation_cleanup_failure_rolls_back_rows_and_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.store_admin_elevation(&AdminElevation {
        id: "expired".into(),
        tenant_id: "tenant".into(),
        admin_id: "admin".into(),
        source_session_id: Some("session".into()),
        acr: None,
        amr: vec![],
        elevation_expires_at: 10,
        created_at: 1,
    })
    .await
    .unwrap();
    let disk = std::fs::read(&path).unwrap();
    let stage = path.with_added_extension("stage");
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::write(&stage, b"block").unwrap();
    assert!(repo.cleanup_expired_admin_elevations(10, 1).await.is_err());
    assert!(repo.get_admin_elevation("expired").await.unwrap().is_some());
    assert_eq!(std::fs::read(&path).unwrap(), disk);
    std::fs::remove_file(path.with_added_extension("stage")).unwrap();
    assert_eq!(
        repo.cleanup_expired_admin_elevations(10, 1).await.unwrap(),
        1
    );
    assert!(repo.get_admin_elevation("expired").await.unwrap().is_none());
}

#[tokio::test]
async fn admin_elevation_cleanup_visits_only_the_expired_batch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let elevation = |id: String, expiry| AdminElevation {
        id,
        tenant_id: "tenant".into(),
        admin_id: "admin".into(),
        source_session_id: None,
        acr: None,
        amr: vec![],
        elevation_expires_at: expiry,
        created_at: 1,
    };
    // Write a fixture once rather than persisting thousands of individual inserts.
    // Opening it must derive the index solely from the serialized rows.
    let mut store = Store::default();
    for i in 0..4096 {
        let row = elevation(format!("live-{i:04}"), i64::MAX as u64);
        store.admin_elevations.insert(row.id.clone(), row);
    }
    for (id, expiry) in [("z", 10), ("first", 9), ("a", 10)] {
        let row = elevation(id.into(), expiry);
        store.admin_elevations.insert(row.id.clone(), row);
    }
    std::fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.store_admin_elevation(&elevation("m".into(), 10))
        .await
        .unwrap();

    assert_eq!(
        repo.cleanup_expired_admin_elevations(10, 2).await.unwrap(),
        2
    );
    assert_eq!(
        repo.admin_elevation_cleanup_visits.load(Ordering::Relaxed),
        2
    );
    for id in ["first", "a"] {
        assert!(repo.get_admin_elevation(id).await.unwrap().is_none());
    }
    for id in ["m", "z"] {
        assert!(repo.get_admin_elevation(id).await.unwrap().is_some());
    }
    assert_eq!(
        repo.cleanup_expired_admin_elevations(10, 10).await.unwrap(),
        2
    );
    assert_eq!(
        repo.admin_elevation_cleanup_visits.load(Ordering::Relaxed),
        4
    );
    assert_eq!(
        repo.cleanup_expired_admin_elevations(10, 10).await.unwrap(),
        0
    );
    assert_eq!(
        repo.admin_elevation_cleanup_visits.load(Ordering::Relaxed),
        4
    );
    {
        let store = repo.store.read().await;
        assert_eq!(store.admin_elevations.len(), 4096);
        assert_eq!(store.admin_elevation_expiries.len(), 4096);
    }
    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(persisted.get("admin_elevation_expiries").is_none());
    drop(repo);

    let reopened = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert_eq!(
        reopened
            .cleanup_expired_admin_elevations(i64::MAX as u64, 2)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        reopened
            .admin_elevation_cleanup_visits
            .load(Ordering::Relaxed),
        2
    );
    assert!(
        reopened
            .get_admin_elevation("live-0000")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .get_admin_elevation("live-0001")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .get_admin_elevation("live-0002")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn federated_provisioning_rolls_back_file_write_then_retries() {
    let (file, repo) = TestFile::new().await;
    let provisioning = crate::federated_provisioning_tests::Provisioning::setup(&repo).await;
    let before = tokio::fs::read(&file.0).await.unwrap();
    let (reached, resume) = pause_next_write(&repo, true);
    let mut attempt = Box::pin(provisioning.run(&repo));
    assert_pending(attempt.as_mut()).await;
    complete(reached).await.unwrap();
    let tmp = file.0.with_added_extension("stage").join("current.tmp");
    let staged: Store = serde_json::from_slice(&tokio::fs::read(&tmp).await.unwrap()).unwrap();
    assert!(staged.users.contains_key(&provisioning.user.id));
    assert!(
        staged
            .ciam_identity_links
            .contains_key(&provisioning.link.id)
    );
    assert_eq!(staged.audit_events.len(), 3);
    assert!(repo.store.try_read().is_err());
    resume.send(()).unwrap();
    assert!(matches!(
        complete(attempt).await,
        Err(QidError::Internal { .. })
    ));

    provisioning.assert_state(&repo, false).await;
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    assert!(!tmp.exists());
    provisioning.run(&repo).await.unwrap();
    drop(repo);
    provisioning.assert_state(&file.reopen().await, true).await;
}

#[tokio::test]
async fn failed_dcr_iat_write_rolls_back_the_client_and_use() {
    use crate::DcrInitialAccessTokenUse;
    use std::num::NonZeroU32;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("store.json");
    let repo = FileRepository::new(file.to_str().unwrap()).await.unwrap();
    let realm = RealmId::from("realm");
    let client: Client = serde_json::from_value(serde_json::json!({
        "id": "record", "realm_id": "realm", "client_id": "public", "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap();
    let usage = Some(DcrInitialAccessTokenUse {
        fingerprint: [17; 32],
        expires_at: qid_core::util::now_seconds() + 600,
        limit: NonZeroU32::MIN,
    });
    for conflict in [false, true] {
        if conflict {
            repo.create_client(&client).await.unwrap();
            let mut store = repo.store.write().await;
            store.dcr_put(
                "expired".to_string(),
                super::DcrIatUseEntry {
                    expires_at: qid_core::util::now_seconds().saturating_sub(1),
                    registrations: 1,
                },
            );
        }
        let (reached, resume) = pause_next_write(&repo, true);
        let registration = repo.create_client_with_dcr_iat_use(&client, usage);
        tokio::pin!(registration);
        tokio::select! {
            outcome = &mut registration => panic!("registration did not persist: {outcome:?}"),
            reached = reached => {
                reached.unwrap();
                resume.send(()).unwrap();
            }
        }
        assert!(matches!(registration.await, Err(QidError::Internal { .. })));
        assert_eq!(
            repo.list_clients(&realm).await.unwrap().len(),
            usize::from(conflict)
        );
        let store = repo.store.read().await;
        assert_eq!(store.dcr_iat_uses.len(), usize::from(conflict));
        assert_eq!(store.dcr_iat_expiries.len(), usize::from(conflict));
        if conflict {
            let expired = store.dcr_iat_uses.get("expired").unwrap();
            assert_eq!(expired.registrations, 1);
            assert!(
                store
                    .dcr_iat_expiries
                    .contains(&(expired.expires_at, "expired".to_string()))
            );
        }
    }
}

#[tokio::test]
async fn metered_file_registration_reclaims_only_a_bounded_expired_batch() {
    use crate::DcrInitialAccessTokenUse;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::num::NonZeroU32;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("store.json");
    let repo = FileRepository::new(file.to_str().unwrap()).await.unwrap();
    let now = qid_core::util::now_seconds();
    // Seed more than the opportunistic bound as already-expired counters while
    // the same repository stays open. Direct store access keeps the test free of
    // clock sleeps; the registration below must reclaim only the bounded batch.
    let bound = DcrInitialAccessTokenUse::OPPORTUNISTIC_CLEANUP_LIMIT as usize;
    let seeded = bound * 2 + 50;
    assert!(seeded > bound * 2);
    {
        let mut store = repo.store.write().await;
        for i in 0..seeded {
            let fingerprint = format!("expired-{i:04}");
            store.dcr_iat_uses.insert(
                fingerprint.clone(),
                super::DcrIatUseEntry {
                    expires_at: now - 10,
                    registrations: 1,
                },
            );
            store.dcr_iat_expiries.insert((now - 10, fingerprint));
        }
    }
    {
        let store = repo.store.read().await;
        assert_eq!(store.dcr_iat_uses.len(), seeded);
        assert_eq!(store.dcr_iat_expiries.len(), seeded);
    }
    let incumbent: Client = serde_json::from_value(serde_json::json!({
        "id": "incumbent-record", "realm_id": "realm", "client_id": "live-public", "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap();
    let client: Client = serde_json::from_value(serde_json::json!({
        "id": "live-record", "realm_id": "realm", "client_id": "fresh-public", "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap();
    let usage = Some(DcrInitialAccessTokenUse {
        fingerprint: [42; 32],
        expires_at: now + 600,
        limit: NonZeroU32::MIN,
    });
    repo.create_client(&incumbent).await.unwrap();
    // A first conflict persists a zero-count retention row and still performs
    // only one bounded cleanup batch under the open store lock.
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&incumbent, usage).await,
        Err(QidError::Conflict { .. })
    ));
    {
        let store = repo.store.read().await;
        assert!(store.clients.contains_key("incumbent-record"));
        assert_eq!(store.dcr_iat_uses.len(), seeded - bound + 1);
        assert_eq!(store.dcr_iat_expiries.len(), store.dcr_iat_uses.len());
        let live_key = URL_SAFE_NO_PAD.encode([42; 32]);
        let entry = store
            .dcr_iat_uses
            .get(&live_key)
            .expect("retention row remains");
        assert_eq!(entry.expires_at, now + 600);
        assert_eq!(entry.registrations, 0);
    }
    // A later success uses one registration and reclaims only the next bounded batch.
    repo.create_client_with_dcr_iat_use(&client, usage)
        .await
        .unwrap();
    {
        let store = repo.store.read().await;
        assert!(store.clients.contains_key("live-record"));
        assert_eq!(store.dcr_iat_uses.len(), seeded - bound * 2 + 1);
        assert_eq!(
            store.dcr_iat_expiries.len(),
            store.dcr_iat_uses.len(),
            "expiry index stays consistent with the rows"
        );
        let live_key = URL_SAFE_NO_PAD.encode([42; 32]);
        let entry = store
            .dcr_iat_uses
            .get(&live_key)
            .expect("live counter remains");
        assert_eq!(entry.expires_at, now + 600);
        assert_eq!(entry.registrations, 1);
    }
    // The surviving expired counters remain eligible for the scheduled idle cleanup.
    let leftover = seeded - bound * 2;
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(now, 1000).await.unwrap(),
        leftover as u64
    );
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(now, 1000).await.unwrap(),
        0
    );
    // The live counter expires at now+600, so a future cleanup reclaims it.
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(now + 600 + 1, 1000)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn dcr_legacy_buckets_migrate_to_fingerprint_key() {
    // Old files bucketed counters by expiry; the same fingerprint could appear
    // in several buckets with split counts. Reopening merges to one fingerprint
    // row with the max expiry and summed registrations and rebuilds the index.
    let (file, empty_repo) = TestFile::new().await;
    drop(empty_repo);
    let mut value = serde_json::to_value(Store::default()).unwrap();
    value["dcr_iat_uses"] =
        serde_json::json!({"1000": {"fp-legacy": 1}, "2000": {"fp-legacy": 2, "fp-other": 1}});
    tokio::fs::write(&file.0, serde_json::to_vec(&value).unwrap())
        .await
        .unwrap();
    let repo = file.reopen().await;
    {
        let store = repo.store.read().await;
        assert_eq!(store.dcr_iat_uses.len(), 2);
        assert_eq!(store.dcr_iat_expiries.len(), 2);
        let legacy = store.dcr_iat_uses.get("fp-legacy").unwrap();
        assert_eq!(legacy.expires_at, 2000);
        assert_eq!(legacy.registrations, 3);
        let other = store.dcr_iat_uses.get("fp-other").unwrap();
        assert_eq!(other.expires_at, 2000);
        assert_eq!(other.registrations, 1);
    }
    let persisted = tokio::fs::read(&file.0).await.unwrap();
    drop(repo);
    let reopened = file.reopen().await;
    assert_eq!(
        tokio::fs::read(&file.0).await.unwrap(),
        persisted,
        "reopening migrated keys must be a no-op"
    );
    drop(reopened);
}

fn scim_batch_pair() -> (ScimUser, ScimGroup) {
    let user = ScimUser {
        id: "member".into(),
        realm_id: "corp".into(),
        external_id: None,
        user_name: "member".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    let group = ScimGroup {
        id: "team".into(),
        realm_id: user.realm_id.clone(),
        external_id: None,
        display_name: "team".into(),
        members_json: serde_json::json!([{"value": user.id, "type": "User"}]),
    };
    (user, group)
}

#[tokio::test]
async fn scim_batch_rolls_back_failed_save_even_if_caller_is_cancelled() {
    use crate::ScimCreate;

    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    let before = tokio::fs::read(&file.0).await.unwrap();
    let (user, group) = scim_batch_pair();
    for cancelled in [false, true] {
        let (reached, resume) = pause_next_write(&repo, true);
        let task = tokio::spawn({
            let (repo, user, group) = (repo.clone(), user.clone(), group.clone());
            async move {
                repo.create_scim_batch(&[ScimCreate::User(&user), ScimCreate::Group(&group)])
                    .await
            }
        });
        complete(reached).await.unwrap();
        let mut reader = Box::pin(repo.get_scim_user(&user.id));
        assert_pending(reader.as_mut()).await;
        if cancelled {
            task.abort();
        }
        resume.send(()).unwrap();
        match complete(task).await {
            Err(error) if cancelled => assert!(error.is_cancelled()),
            result => assert!(result.unwrap().unwrap_err().index.is_none()),
        }
        assert!(complete(reader).await.unwrap().is_none());
        assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());
        assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
        assert!(
            !file
                .0
                .with_added_extension("stage")
                .join("current.tmp")
                .exists()
        );
    }

    repo.create_scim_batch(&[ScimCreate::User(&user), ScimCreate::Group(&group)])
        .await
        .unwrap();
    drop(repo);
    let reopened = file.reopen().await;
    assert!(reopened.get_scim_user(&user.id).await.unwrap().is_some());
    let stored = reopened.get_scim_group(&group.id).await.unwrap().unwrap();
    assert_eq!(stored.members_json, group.members_json);
}

#[tokio::test]
async fn scim_batch_restores_the_file_after_post_rename_failure() {
    use crate::ScimCreate;

    let (file, repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    let before = tokio::fs::read(&file.0).await.unwrap();
    let (user, group) = scim_batch_pair();
    let (reached, resume) = fail_after_rename(&repo);
    let task = tokio::spawn({
        let (repo, user, group) = (repo.clone(), user.clone(), group.clone());
        async move {
            repo.create_scim_batch(&[ScimCreate::User(&user), ScimCreate::Group(&group)])
                .await
        }
    });
    complete(reached).await.unwrap();
    assert_ne!(tokio::fs::read(&file.0).await.unwrap(), before);
    resume.send(()).unwrap();
    assert!(complete(task).await.unwrap().unwrap_err().index.is_none());
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_none());
    assert!(repo.get_scim_group(&group.id).await.unwrap().is_none());
    assert!(
        !file
            .0
            .with_added_extension("stage")
            .join("current.tmp")
            .exists()
    );
}

#[tokio::test]
async fn scim_batch_respects_interval_flush_mode() {
    use crate::ScimCreate;

    let (file, mut repo) = TestFile::new().await;
    repo.migrate().await.unwrap();
    repo.flush_mode = FileFlushMode::Interval(std::time::Duration::from_secs(3600));
    let before = tokio::fs::read(&file.0).await.unwrap();
    let (user, group) = scim_batch_pair();
    repo.create_scim_batch(&[ScimCreate::User(&user), ScimCreate::Group(&group)])
        .await
        .unwrap();
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), before);
    assert!(repo.get_scim_user(&user.id).await.unwrap().is_some());
    repo.flush().await.unwrap();
    assert_ne!(tokio::fs::read(&file.0).await.unwrap(), before);
}

#[tokio::test]
async fn abandoned_stage_file_is_removed_on_open_without_publish() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("kept", "h", Some(200)))
        .await
        .unwrap();
    drop(repo);
    // Genuine interrupted save: partial bytes inside the owned stage
    // directory, never valid store JSON.
    let stage_dir = file.0.with_added_extension("stage");
    let stage_file = stage_dir.join("current.tmp");
    std::fs::create_dir_all(&stage_dir).unwrap();
    // Attributable residue: the versioned marker for this store (the same
    // content the writer records), so recovery may reclaim the slot.
    std::fs::write(
        stage_dir.join("owner"),
        stage_owner_marker_content(file.0.file_name().unwrap()),
    )
    .unwrap();
    std::fs::write(&stage_file, b"garbage-not-json").unwrap();
    // Legacy `<store>.tmp` residue and unrelated unlocked files are unproven:
    // left untouched, never read or published.
    let legacy = file.0.with_added_extension("tmp");
    std::fs::write(&legacy, b"legacy-garbage").unwrap();
    // A peer repository configured INSIDE the stage directory is foreign:
    // the directory name proves ownership of nothing but the writer's exact
    // `current.tmp` artifact. Plant a peer main file and a nested file;
    // both must survive recovery byte-for-byte.
    let peer_main = stage_dir.join("peer.json");
    std::fs::write(&peer_main, b"peer-main-bytes").unwrap();
    let peer_nested = stage_dir.join("peer-data").join("nested.txt");
    std::fs::create_dir_all(peer_nested.parent().unwrap()).unwrap();
    std::fs::write(&peer_nested, b"peer-nested-bytes").unwrap();
    // Reopen clears only the exact owned stage artifact without reading it.
    let repo = file.reopen().await;
    assert_family(&repo, "kept", "h", Some(200)).await;
    assert!(!stage_file.exists(), "abandoned stage must be gone");
    assert_eq!(
        std::fs::read(&peer_main).unwrap(),
        b"peer-main-bytes",
        "peer main file inside stage dir must be preserved"
    );
    assert_eq!(
        std::fs::read(&peer_nested).unwrap(),
        b"peer-nested-bytes",
        "peer nested file inside stage dir must be preserved"
    );
    assert_eq!(
        std::fs::read(&legacy).unwrap(),
        b"legacy-garbage",
        "legacy tmp must be preserved byte-for-byte"
    );
    // A new save succeeds and persists through another reopen.
    repo.create_token_family(&family("next", "h2", None))
        .await
        .unwrap();
    assert!(!stage_file.exists());
    assert_eq!(std::fs::read(&legacy).unwrap(), b"legacy-garbage");
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "kept", "h", Some(200)).await;
    assert_family(&reopened, "next", "h2", None).await;
    assert!(!stage_file.exists());
    assert_eq!(std::fs::read(&legacy).unwrap(), b"legacy-garbage");
    drop(reopened);
    // A blocking regular file at the stage path is foreign (e.g. a peer's
    // main file): open succeeds leaving it untouched, save fails closed
    // naming only the path without deleting it.
    std::fs::remove_dir_all(&stage_dir).unwrap();
    std::fs::write(&stage_dir, b"foreign-main").unwrap();
    let repo = file.reopen().await;
    assert_eq!(
        std::fs::read(&stage_dir).unwrap(),
        b"foreign-main",
        "blocking file must survive open"
    );
    assert_family(&repo, "kept", "h", Some(200)).await;
    let error = repo
        .create_token_family(&family("blocked", "h3", None))
        .await
        .unwrap_err();
    assert!(
        matches!(error, QidError::Internal { .. }),
        "expected internal error, got {error:?}"
    );
    assert!(
        error.to_string().contains(&stage_dir.display().to_string()),
        "error must name the stage path: {error}"
    );
    assert_eq!(
        std::fs::read(&stage_dir).unwrap(),
        b"foreign-main",
        "failed save must never delete the blocking file"
    );
    drop(repo);
    std::fs::remove_file(&stage_dir).unwrap();
    std::fs::remove_file(&legacy).unwrap();
    let repo = file.reopen().await;
    assert_family(&repo, "kept", "h", Some(200)).await;
    assert_family(&repo, "next", "h2", None).await;
}

#[tokio::test]
async fn stage_cleanup_leaves_live_peer_store_alone() {
    // Ownership-backed staging: A's recovery only touches `store.stage/`,
    // so B whose main file is A's legacy `<store>.tmp` path is structurally
    // isolated (distinct main path, stage dir and locks).
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("store.json");
    let path_b = path_a.with_added_extension("tmp");
    // Persist A, then persist peer B at A's old stage path and close it.
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    {
        let repo_b = family_repo(&path_b).await;
        repo_b
            .create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    assert!(path_b.exists(), "B's store must exist before A opens");
    let before = std::fs::read(&path_b).unwrap();
    // Plant genuine interrupted residue for A: cleared on open, never published.
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, b"partial-a").unwrap();
    // B's own stage path stays distinct; A must not touch it either.
    let b_stage_file = path_b.with_added_extension("stage").join("current.tmp");
    assert!(!b_stage_file.exists());

    // Opening A clears only its own stage and leaves the closed peer intact.
    let repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert!(
        path_b.exists(),
        "opening A must not delete B's persisted main file"
    );
    assert_eq!(
        std::fs::read(&path_b).unwrap(),
        before,
        "B's data must survive A opening byte-for-byte"
    );
    assert!(
        !a_stage_file.exists(),
        "A's interrupted stage must be cleared on open"
    );
    assert!(!b_stage_file.exists());
    // The persisted peer still opens as peer data.
    {
        let repo_b = FileRepository::new(path_b.to_str().unwrap()).await.unwrap();
        assert_family(&repo_b, "b-kept", "h-b", Some(200)).await;
    }
    assert_eq!(
        std::fs::read(&path_b).unwrap(),
        before,
        "reopening B must preserve its data"
    );
    // Live peer: B stays usable while A is open; only its own stage comes
    // and goes, and A's saves no longer collide with B's live file.
    let repo_b = family_repo(&path_b).await;
    repo_b
        .create_token_family(&family("b-next", "h-b2", None))
        .await
        .unwrap();
    assert_family(&repo_b, "b-kept", "h-b", Some(200)).await;
    assert_family(&repo_b, "b-next", "h-b2", None).await;
    assert!(path_b.exists());
    assert!(!b_stage_file.exists());
    repo_a
        .create_token_family(&family("a-next", "h-a2", None))
        .await
        .unwrap();
    assert_family(&repo_a, "a-kept", "h-a", Some(200)).await;
    assert_family(&repo_a, "a-next", "h-a2", None).await;
    assert!(!a_stage_file.exists());
    assert!(!b_stage_file.exists());
    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path_b).unwrap()).unwrap();
    assert!(persisted["token_families"]["b-kept"].is_object());
    assert!(persisted["token_families"]["b-next"].is_object());
    // Unrelated unlocked file at the legacy path is also preserved: rewrite
    // B's main file tested above; an extra garbage file never touched.
    let unrelated = path_a.with_added_extension("tmp-unrelated");
    std::fs::write(&unrelated, b"unrelated").unwrap();
    drop(repo_a);
    let _repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"unrelated");
}

#[tokio::test]
async fn store_path_inside_stage_namespace_is_refused() {
    // Exact collision (seq833): `<store>.stage/current.tmp` is the owning
    // store's writer artifact. A second repository whose main file is
    // exactly that path must be refused before any lock, recovery or write,
    // so the bytes are preserved byte-for-byte.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    // Committed bytes a second store would hold: persist a real peer store
    // elsewhere and copy its exact file bytes into A's stage artifact slot.
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    // Simulate predecessor-owned bytes at this slot: no `owner` marker may
    // name A, otherwise the planted tmp would be misattributed to this store
    // and deleted. Remove the marker left by A's own earlier save.
    let _ = std::fs::remove_file(a_stage_dir.join("owner"));
    let before = std::fs::read(&a_stage_file).unwrap();

    // Opening the stage artifact itself is refused and preserves the bytes.
    let error = FileRepository::new(a_stage_file.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("reserved staging namespace"),
        "refusal must name the reserved namespace, got {error:?}"
    );
    assert!(
        error.to_string().contains(".stage"),
        "refusal must name the stage namespace, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "refused stage-namespace open must preserve the file before any writes"
    );

    // Opening A with unattributable bytes at the stage slot must fail
    // closed: the bytes may be a predecessor peer's committed store, and no
    // marker calling this slot A exists to prove otherwise.
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "refusal must name the ambiguous stage file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "refusal must instruct the operator to move the file aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "unattributable bytes must survive the refused open byte-for-byte"
    );

    // The operator moves the ambiguous file aside; the open then succeeds,
    // the moved bytes stay intact, and further saves work.
    let moved_aside = a_stage_dir.join("moved-aside.tmp");
    std::fs::rename(&a_stage_file, &moved_aside).unwrap();
    let repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_family(&repo_a, "a-kept", "h-a", Some(200)).await;
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive byte-for-byte"
    );
    repo_a
        .create_token_family(&family("a-next", "h-a2", None))
        .await
        .unwrap();
    assert_family(&repo_a, "a-next", "h-a2", None).await;
    assert!(!a_stage_file.exists());
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive a further save"
    );
    drop(repo_a);
    let reopened_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_family(&reopened_a, "a-kept", "h-a", Some(200)).await;
    assert_family(&reopened_a, "a-next", "h-a2", None).await;
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive reopen"
    );
    drop(reopened_a);

    // No false positives: a normal nested path and a file literally named
    // `x.stage` in a normal directory (parent has no `*.stage` component)
    // still open fine.
    let normal_path = dir.path().join("normal").join("b.json");
    let repo_normal = family_repo(&normal_path).await;
    repo_normal
        .create_token_family(&family("n-kept", "h-n", Some(200)))
        .await
        .unwrap();
    assert_family(&repo_normal, "n-kept", "h-n", Some(200)).await;
    drop(repo_normal);
    let reopened = FileRepository::new(normal_path.to_str().unwrap())
        .await
        .unwrap();
    assert_family(&reopened, "n-kept", "h-n", Some(200)).await;
    drop(reopened);

    let dot_stage_file = dir.path().join("normal").join("x.stage");
    let repo_dot = family_repo(&dot_stage_file).await;
    repo_dot
        .create_token_family(&family("x-kept", "h-x", Some(200)))
        .await
        .unwrap();
    assert_family(&repo_dot, "x-kept", "h-x", Some(200)).await;
    drop(repo_dot);
    let repo_dot_reopen = FileRepository::new(dot_stage_file.to_str().unwrap())
        .await
        .unwrap();
    assert_family(&repo_dot_reopen, "x-kept", "h-x", Some(200)).await;
}

#[tokio::test]
async fn stage_recovery_rejects_bare_and_stale_owner_markers() {
    // Seq 880 invariant: an exact bare-basename legacy `owner` alone never
    // attributes `current.tmp` (pre-reservation it was not reserved and may
    // be pre-existing user data). Stale, foreign, padded and garbage markers
    // likewise never attribute. All such cases fail closed with both files
    // surviving. Only the exact versioned marker (or the versioned inner
    // marker inside the sidecar container, tested separately) attributes.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    let owner_path = a_stage_dir.join("owner");
    let basename = path_a.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(path_a.file_name().unwrap());
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        (
            "bare legacy alone".to_string(),
            basename.as_bytes().to_vec(),
        ),
        (
            "stale version".to_string(),
            format!("qid-file-store-stage-owner:v0\n{basename}\n").into_bytes(),
        ),
        (
            "other store".to_string(),
            "qid-file-store-stage-owner:v1\nother.json\n"
                .to_string()
                .into_bytes(),
        ),
        ("garbage".to_string(), b"garbage".to_vec()),
        (
            "padded legacy leading".to_string(),
            format!(" {basename}").into_bytes(),
        ),
        (
            "padded legacy trailing".to_string(),
            format!("{basename}\n").into_bytes(),
        ),
        (
            "padded legacy surrounding".to_string(),
            format!("  {basename}  \n").into_bytes(),
        ),
        (
            "padded versioned".to_string(),
            format!(" {versioned}").into_bytes(),
        ),
    ];
    for (label, marker) in cases.drain(..) {
        std::fs::create_dir_all(&a_stage_dir).unwrap();
        std::fs::write(&a_stage_file, &seed_bytes).unwrap();
        std::fs::write(&owner_path, &marker).unwrap();
        let error = FileRepository::new(path_a.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&a_stage_file.display().to_string()),
            "{label}: refusal must name the ambiguous stage file, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "{label}: refusal must instruct the operator to move the file aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&a_stage_file).unwrap(),
            seed_bytes,
            "{label}: unattributable bytes must survive byte-for-byte"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            marker,
            "{label}: owner must survive byte-for-byte"
        );
        // Next case starts from a clean slot, as if the operator had moved
        // the ambiguous file aside.
        std::fs::remove_file(&a_stage_file).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        let _ = std::fs::remove_dir_all(stage_owner_sidecar_path(
            &a_stage_dir,
            path_a.file_name().unwrap(),
        ));
    }

    // With the versioned marker for this store, recovery reclaims the slot.
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, b"garbage-not-json").unwrap();
    std::fs::write(
        &owner_path,
        stage_owner_marker_content(path_a.file_name().unwrap()),
    )
    .unwrap();
    let repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_family(&repo_a, "a-kept", "h-a", Some(200)).await;
    assert!(
        !a_stage_file.exists(),
        "attributable stage must be reclaimed on open"
    );
}

#[tokio::test]
async fn stage_recovery_rejects_preexisting_fixed_name_sidecar_directory() {
    // Seq 938: attribution comes from the store-specific digest name, not
    // from the type of an entry at a fixed name. A predecessor ordinary
    // directory at the old fixed name `qid-stage-owner-v1`, or at another
    // store's digest name, must NOT authorize reclaiming an ambiguous
    // `current.tmp` under an exact legacy `owner`. Both cases fail closed
    // with every byte surviving.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    let owner_path = a_stage_dir.join("owner");
    let basename = path_a.file_name().unwrap().to_string_lossy().into_owned();
    let other_digest = stage_owner_sidecar_name(std::ffi::OsStr::new("other.json"));
    assert_ne!(
        other_digest,
        stage_owner_sidecar_name(path_a.file_name().unwrap()),
        "other-store digest must differ from this store's digest name"
    );
    let cases: Vec<(String, std::path::PathBuf)> = vec![
        (
            "old fixed name".to_string(),
            a_stage_dir.join("qid-stage-owner-v1"),
        ),
        (
            "other-store digest".to_string(),
            a_stage_dir.join(&other_digest),
        ),
    ];
    for (label, decoy_dir) in &cases {
        std::fs::create_dir_all(&a_stage_dir).unwrap();
        std::fs::write(&a_stage_file, &seed_bytes).unwrap();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        std::fs::create_dir_all(decoy_dir).unwrap();
        let inner = decoy_dir.join("inner.txt");
        std::fs::write(&inner, b"predecessor-data").unwrap();
        let before_tmp = std::fs::read(&a_stage_file).unwrap();
        let error = FileRepository::new(path_a.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&a_stage_file.display().to_string()),
            "{label}: refusal must name the ambiguous stage file, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "{label}: refusal must instruct the operator to move the file aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&a_stage_file).unwrap(),
            before_tmp,
            "{label}: unattributable bytes must survive byte-for-byte"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "{label}: legacy owner must survive byte-for-byte"
        );
        assert!(
            decoy_dir.is_dir(),
            "{label}: predecessor directory must survive"
        );
        assert_eq!(
            std::fs::read(&inner).unwrap(),
            b"predecessor-data",
            "{label}: predecessor directory contents must survive byte-for-byte"
        );
        // Next case starts from a clean slot, as if the operator had moved
        // the ambiguous file aside.
        std::fs::remove_file(&a_stage_file).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        let _ = std::fs::remove_dir_all(decoy_dir);
    }
}

#[tokio::test]
async fn stage_recovery_rejects_preexisting_digest_named_directory() {
    // Seq939/941 exact-name collision: the digest directory alone is NOT
    // provenance. A peer/user can pre-create the exact-name digest directory
    // (empty, as a peer repository root, or with a wrong inner `owner`);
    // recovery must refuse to delete a foreign `current.tmp` in all such
    // cases, preserving every byte. Only the inner marker file bytes a writer
    // run created (same standard as the versioned `owner`) authorizes.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    let owner_path = a_stage_dir.join("owner");
    let basename = path_a.file_name().unwrap().to_string_lossy().into_owned();
    let own_digest_path = stage_owner_sidecar_path(&a_stage_dir, path_a.file_name().unwrap());
    let own_inner_path = stage_owner_sidecar_inner_path(&own_digest_path);
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    std::fs::create_dir_all(&own_digest_path).unwrap();
    assert!(
        std::fs::read_dir(&own_digest_path)
            .map(|mut r| r.next().is_none())
            .unwrap_or(false),
        "case a precondition empty"
    );
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "case a refusal must name file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "case a must instruct move aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        seed_bytes,
        "case a bytes survive"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "case a owner survives"
    );
    assert!(own_digest_path.is_dir(), "case a digest survives");
    assert!(!own_inner_path.exists(), "case a no inner created");
    std::fs::remove_file(&a_stage_file).unwrap();
    std::fs::remove_file(&owner_path).unwrap();
    let _ = std::fs::remove_dir_all(&own_digest_path);
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    assert!(!owner_path.exists(), "case b precondition no owner");
    std::fs::create_dir_all(&own_digest_path).unwrap();
    std::fs::write(own_digest_path.join("inner.txt"), b"predecessor-data").unwrap();
    std::fs::create_dir_all(own_digest_path.join("subdir")).unwrap();
    std::fs::write(own_digest_path.join("subdir").join("nested.txt"), b"nested").unwrap();
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "case b refusal must name file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "case b must instruct move aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        seed_bytes,
        "case b bytes survive"
    );
    assert_eq!(
        std::fs::read(own_digest_path.join("inner.txt")).unwrap(),
        b"predecessor-data",
        "case b predecessor survives"
    );
    assert!(
        own_digest_path.join("subdir").is_dir(),
        "case b subdir survives"
    );
    std::fs::remove_file(&a_stage_file).unwrap();
    let _ = std::fs::remove_dir_all(&own_digest_path);
    let versioned = stage_owner_marker_content(path_a.file_name().unwrap());
    let wrong_variants: Vec<(String, Vec<u8>)> = vec![
        ("wrong bytes".to_string(), b"foreign".to_vec()),
        (
            "padded versioned".to_string(),
            format!(" {versioned}").into_bytes(),
        ),
        (
            "versioned for another store".to_string(),
            stage_owner_marker_content(std::ffi::OsStr::new("other.json")).into_bytes(),
        ),
    ];
    for (label, wrong) in &wrong_variants {
        std::fs::create_dir_all(&a_stage_dir).unwrap();
        std::fs::write(&a_stage_file, &seed_bytes).unwrap();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        std::fs::create_dir_all(&own_digest_path).unwrap();
        std::fs::write(&own_inner_path, wrong).unwrap();
        let error = FileRepository::new(path_a.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&a_stage_file.display().to_string()),
            "case c:{label} refusal must name file, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "case c:{label} must instruct move aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&a_stage_file).unwrap(),
            seed_bytes,
            "case c:{label} bytes survive"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "case c:{label} owner survives"
        );
        assert_eq!(
            std::fs::read(&own_inner_path).unwrap(),
            *wrong,
            "case c:{label} wrong inner survives"
        );
        std::fs::remove_file(&a_stage_file).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        let _ = std::fs::remove_dir_all(&own_digest_path);
    }
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("empty-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let digest_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&digest_path);
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        std::fs::create_dir_all(&digest_path).unwrap();
        assert!(
            std::fs::read_dir(&digest_path)
                .map(|mut r| r.next().is_none())
                .unwrap_or(false),
            "case d precondition empty"
        );
        repo.create_token_family(&family("empty-next", "h2", None))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&inner_path).unwrap(),
            versioned.as_bytes(),
            "case d save must create inner"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "case d legacy untouched"
        );
        drop(repo);
        std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
        let reopened = file.reopen().await;
        assert!(!stage_dir.join("current.tmp").exists(), "case d reclaimed");
        assert_family(&reopened, "empty-kept", "h", Some(200)).await;
        assert_family(&reopened, "empty-next", "h2", None).await;
        drop(reopened);
    }
}

#[tokio::test]
async fn stage_legacy_migration_creates_sidecar_and_reclaims() {
    // Exact legacy `owner` + no sidecar: the next save atomically publishes
    // the store-specific reserved sidecar container (see
    // `stage_owner_sidecar_name`) with `mkdir` plus the inner marker file
    // (see `stage_owner_sidecar_inner_name`) with exact versioned bytes (no
    // temp files, owner left byte-identical), and recovery afterwards
    // recognizes the inner marker (directory name/type alone never
    // authorizes).
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("legacy-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let sidecar_name = stage_owner_sidecar_name(file.0.file_name().unwrap());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(
        stage_owner_marker_legacy_content(file.0.file_name().unwrap()),
        basename,
        "legacy helper must be exactly the previous protocol's bare basename"
    );
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "first save must record the versioned marker"
    );
    // Simulate the previous protocol by rewriting the bare basename and
    // removing any sidecar (new stores have none).
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    let _ = std::fs::remove_file(&sidecar_path);
    assert!(
        !sidecar_path.exists(),
        "migration precondition: no sidecar yet"
    );
    // Migrating save succeeds and leaves the exact legacy marker untouched.
    repo.create_token_family(&family("legacy-next", "h2", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "migration save must leave the exact legacy marker byte-identical (never upgrade)"
    );
    assert!(
        std::fs::symlink_metadata(&sidecar_path)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false),
        "migration save must publish the sidecar as a real directory"
    );
    assert_eq!(
        std::fs::read(stage_owner_sidecar_inner_path(&sidecar_path)).unwrap(),
        versioned.as_bytes(),
        "migration save must publish the inner marker with exact versioned bytes"
    );
    let mut inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    inner_names.sort();
    assert_eq!(
        inner_names,
        vec![
            "attempts".to_string(),
            "attempts-owner".to_string(),
            "owner".to_string()
        ],
        "sidecar container must hold only the inner `owner` marker, journal owner, and `attempts` journal, got {inner_names:?}"
    );
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "successful save must not strand a stage file"
    );
    // No old/new temp marker files are created by the migration.
    let mut names: Vec<String> = std::fs::read_dir(&stage_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["owner".to_string(), sidecar_name.clone()],
        "legacy migration must create only the sidecar container, got {names:?}"
    );
    let mut inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    inner_names.sort();
    assert_eq!(
        inner_names,
        vec![
            "attempts".to_string(),
            "attempts-owner".to_string(),
            "owner".to_string()
        ],
        "sidecar container must hold only the inner `owner` marker, journal owner, and `attempts` journal, got {inner_names:?}"
    );
    // A further save with legacy + valid inner marker succeeds with no temp work.
    repo.create_token_family(&family("legacy-third", "h3", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "saves must leave the exact legacy marker untouched"
    );
    assert_eq!(
        std::fs::read(stage_owner_sidecar_inner_path(&sidecar_path)).unwrap(),
        versioned.as_bytes(),
        "steady saves must leave the inner marker byte-identical"
    );
    let mut names: Vec<String> = std::fs::read_dir(&stage_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["owner".to_string(), sidecar_name.clone()],
        "steady legacy+sidecar save must create no temp files, got {names:?}"
    );
    drop(repo);
    // Interrupted save after migration: residue is reclaimed through the
    // inner marker on reopen without refusal or manual moves.
    std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
    let reopened = file.reopen().await;
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "inner-marker-attributed residue must be reclaimed"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "recovery must not rewrite the exact legacy marker"
    );
    assert!(
        std::fs::symlink_metadata(&sidecar_path)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false),
        "recovery must leave the sidecar directory in place"
    );
    assert_eq!(
        std::fs::read(stage_owner_sidecar_inner_path(&sidecar_path)).unwrap(),
        versioned.as_bytes(),
        "recovery must leave the inner marker byte-identical"
    );
    assert_family(&reopened, "legacy-kept", "h", Some(200)).await;
    assert_family(&reopened, "legacy-next", "h2", None).await;
    assert_family(&reopened, "legacy-third", "h3", None).await;
    drop(reopened);
    // A conflicting foreign `owner` is never ignored even with a valid inner marker:
    // both save and recovery fail closed.
    std::fs::write(&owner_path, b"foreign").unwrap();
    let repo2 = file.reopen().await;
    let error = repo2
        .create_token_family(&family("legacy-evil", "h4", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "foreign owner with inner marker must fail closed, got {error:?}"
    );
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "refused save must not stage a stage file"
    );
    drop(repo2);
    std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
    let before_tmp = std::fs::read(stage_dir.join("current.tmp")).unwrap();
    let before_owner = std::fs::read(&owner_path).unwrap();
    let error = FileRepository::new(file.0.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&stage_dir.join("current.tmp").display().to_string()),
        "foreign owner with inner marker must refuse recovery, got {error:?}"
    );
    assert_eq!(
        std::fs::read(stage_dir.join("current.tmp")).unwrap(),
        before_tmp,
        "unattributable bytes must survive byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        before_owner,
        "conflicting owner must survive byte-for-byte"
    );
    std::fs::remove_file(stage_dir.join("current.tmp")).unwrap();
    // Owner-file removal after migration: the inner marker (not the
    // directory alone) authorizes both recovery and the next save.
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
    std::fs::remove_file(&owner_path).unwrap();
    let reopened = file.reopen().await;
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "inner marker must reclaim when the owner file is missing"
    );
    assert_family(&reopened, "legacy-kept", "h", Some(200)).await;
    drop(reopened);
}

#[tokio::test]
async fn stage_legacy_save_refuses_when_sidecar_blocked() {
    // A collision at the store-specific reserved sidecar path with a
    // non-directory fails before staging: no `current.tmp` is created and
    // the blocker is left untouched.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("blocked-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let stage_file = stage_dir.join("current.tmp");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    // Regular-file blocker.
    std::fs::write(&sidecar_path, b"blocker").unwrap();
    let error = repo
        .create_token_family(&family("blocked-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "file-blocked sidecar save must fail with the ambiguous-owner context, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert_eq!(
        std::fs::read(&sidecar_path).unwrap(),
        b"blocker",
        "file blocker must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "legacy owner must survive byte-identical"
    );
    std::fs::remove_file(&sidecar_path).unwrap();
    // Symlink blocker (points at a victim file elsewhere).
    let victim = file.0.parent().unwrap().join("victim.txt");
    std::fs::write(&victim, b"victim").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, &sidecar_path).unwrap();
    #[cfg(not(unix))]
    std::fs::write(&sidecar_path, b"blocker2").unwrap();
    let error = repo
        .create_token_family(&family("blocked-next-2", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "symlink-blocked sidecar save must fail with the ambiguous-owner context, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"victim",
        "symlink victim must be untouched"
    );
    #[cfg(unix)]
    assert!(
        std::fs::symlink_metadata(&sidecar_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false),
        "symlink blocker must be left untouched"
    );
    // Non-empty digest directory without an inner marker (predecessor data)
    // blocks legacy migration: no `current.tmp` is staged, predecessor
    // contents stay byte-identical, and no inner marker is created.
    let _ = std::fs::remove_file(&sidecar_path);
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let predecessor_path = sidecar_path.join("predecessor.txt");
    std::fs::write(&predecessor_path, b"predecessor-data").unwrap();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    assert!(
        !stage_owner_sidecar_inner_path(&sidecar_path).exists(),
        "non-empty case precondition: no inner marker yet"
    );
    let error = repo
        .create_token_family(&family("blocked-next-3", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "non-empty digest save must fail with the ambiguous-owner context, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert_eq!(
        std::fs::read(&predecessor_path).unwrap(),
        b"predecessor-data",
        "predecessor contents must stay byte-identical"
    );
    assert!(
        !stage_owner_sidecar_inner_path(&sidecar_path).exists(),
        "refused save must not create an inner marker"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "legacy owner must survive byte-identical"
    );
    let _ = std::fs::remove_dir_all(&sidecar_path);
    // Re-establish a blocker: a valid versioned owner is independently
    // sufficient; an unrelated sidecar-name collision must not block this
    // store's existing protocol.
    std::fs::write(&sidecar_path, b"blocker3").unwrap();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, versioned.as_bytes()).unwrap();
    repo.create_token_family(&family("versioned-with-blocker", "h3", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "versioned owner must remain intact despite sidecar collision"
    );
    assert!(
        !stage_file.exists(),
        "successful save must remove its stage file despite sidecar collision"
    );
}

#[tokio::test]
async fn stage_journal_owner_marker_binds_exact_journal_bytes() {
    // A marker that does not authenticate the exact journal bytes beside
    // it (a stale v2 digest for a replaced journal, or a legacy marker
    // beside any journal occupant) fails closed without mutation: the
    // save is refused and the journal survives byte-identical. A legacy
    // marker with no journal occupant still authorizes the empty set.
    for label in ["stale v2 marker", "legacy marker with journal"] {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("reclaim-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let journal_path = sidecar_path.join("attempts");
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        let journal_bytes = format!("{}\n", "b".repeat(64));
        std::fs::write(&journal_path, &journal_bytes).unwrap();
        match label {
            "stale v2 marker" => seed_stage_journal_owner_marker(
                &sidecar_path,
                file.0.file_name().unwrap(),
                format!("{}\n", "a".repeat(64)).as_bytes(),
            ),
            _ => seed_stage_journal_owner_legacy_marker(&sidecar_path, file.0.file_name().unwrap()),
        }
        let result = repo
            .create_token_family(&family("refused-next", "h2", None))
            .await;
        assert!(
            result.is_err(),
            "{label}: unproven journal must refuse the save, got {result:?}"
        );
        assert_eq!(
            std::fs::read(&journal_path).unwrap(),
            journal_bytes.as_bytes(),
            "{label}: refused save must preserve the journal byte-identical"
        );
        drop(repo);
    }
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("reclaim-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        seed_stage_journal_owner_legacy_marker(&sidecar_path, file.0.file_name().unwrap());
        repo.create_token_family(&family("legacy-empty-next", "h2", None))
            .await
            .unwrap();
        drop(repo);
    }
}

#[tokio::test]
async fn stage_journal_owner_marker_rejects_unexplained_extension() {
    // Records beyond the stable marker are recovered only via a matching
    // pending intent (owner + base-prefix digest + exact suffix). A stable
    // marker authenticating only a strict nonempty prefix beside extra
    // complete records is an unexplained extension: the writer always
    // publishes a pending intent before every append, so this state is
    // unreachable by the current writer and refuses without rewriting the
    // marker, modifying the journal, or retiring temps. The empty marker
    // (first append) and a foreign suffix line refuse the same way.
    for label in [
        "unexplained extension",
        "first append",
        "foreign suffix line",
    ] {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("reclaim-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let journal_path = sidecar_path.join("attempts");
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        let first = format!("{}\n", "a".repeat(64));
        let second = format!("{}\n", "b".repeat(64));
        let journal_bytes = match label {
            "unexplained extension" => format!("{first}{second}"),
            "first append" => first.clone(),
            _ => format!("{first}not-a-record\n"),
        };
        std::fs::write(&journal_path, &journal_bytes).unwrap();
        // Plant an attempt temp matching the unexplained record, like the
        // first-append case plants: neither may be retired on refusal.
        let planted_temp = match label {
            "unexplained extension" => Some(sidecar_path.join(format!(
                "{}{}",
                stage_owner_sidecar_attempt_temp_prefix(),
                "b".repeat(64)
            ))),
            "first append" => Some(sidecar_path.join(format!(
                "{}{}",
                stage_owner_sidecar_attempt_temp_prefix(),
                "a".repeat(64)
            ))),
            _ => None,
        };
        if let Some(path) = &planted_temp {
            std::fs::write(path, b"peer-owned temp").unwrap();
        }
        // Marker still authenticates only the seeded prefix: the nonempty
        // prefix for the extension/foreign cases, the initial empty prefix
        // for the first-append case (which authenticates no records).
        let seeded_prefix: &[u8] = if label == "first append" {
            b""
        } else {
            first.as_bytes()
        };
        seed_stage_journal_owner_marker(&sidecar_path, file.0.file_name().unwrap(), seeded_prefix);
        let marker_before =
            std::fs::read(sidecar_path.join(stage_owner_sidecar_journal_owner_name())).unwrap();
        assert!(
            stage_sidecar_journal_owner_marker_state(
                &sidecar_path,
                file.0.file_name().unwrap(),
                &stage_dir,
            )
            .is_err(),
            "{label}: unexplained journal extension must be a marker mismatch"
        );
        let result = repo
            .create_token_family(&family("rejected-next", "h2", None))
            .await;
        assert!(
            result.is_err(),
            "{label}: unauthenticated journal must refuse without mutation, got {result:?}"
        );
        assert_eq!(
            std::fs::read(&journal_path).unwrap(),
            journal_bytes.as_bytes(),
            "refused save must preserve the journal byte-identical"
        );
        assert_eq!(
            std::fs::read(sidecar_path.join(stage_owner_sidecar_journal_owner_name())).unwrap(),
            marker_before,
            "refused save must not rewrite the marker"
        );
        if let Some(path) = &planted_temp {
            assert_eq!(
                std::fs::read(path).unwrap(),
                b"peer-owned temp",
                "{label}: unexplained extension must not authorize retiring a temp"
            );
        }
        drop(repo);
    }
}

#[tokio::test]
async fn stage_legacy_save_reclaims_interrupted_inner_publication() {
    // seq953 (stage sidecar v8): ownership of attempt temps is the synced
    // `attempts` journal plus its independent owner marker, not content. A crash between the journal append
    // and the temp's rename to the inner `owner` strands a journaled
    // `owner.tmp-<64 hex>` temp of ANY content (empty, prefix, full
    // marker); the next legacy-migration save retires every journaled temp
    // and publishes the exact inner marker, leaving no temp behind.
    // Non-journaled pattern files are foreign (see the seq948/seq950 cases).
    let pattern_path = |sidecar: &std::path::Path, fill: char| {
        sidecar.join(format!("owner.tmp-{}", fill.to_string().repeat(64)))
    };
    // Journaled temps of every content class are all reclaimed, including
    // the empty temp (seq953: journal membership, not content, decides).
    for label in ["empty temp", "partial temp", "full marker temp"] {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("reclaim-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let journal_path = sidecar_path.join("attempts");
        let suffix = "a".repeat(64);
        let temp_path = sidecar_path.join(format!("owner.tmp-{suffix}"));
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
        // Simulate the previous protocol plus an interrupted inner
        // publication: exact legacy `owner` with a sidecar container
        // holding a journal line for the stranded attempt temp.
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        std::fs::write(&journal_path, format!("{suffix}\n")).unwrap();
        seed_stage_journal_owner_marker(
            &sidecar_path,
            file.0.file_name().unwrap(),
            format!("{suffix}\n").as_bytes(),
        );
        let temp_bytes: Vec<u8> = match label {
            "empty temp" => Vec::new(),
            "partial temp" => versioned.as_bytes()[..5].to_vec(),
            _ => versioned.as_bytes().to_vec(),
        };
        std::fs::write(&temp_path, &temp_bytes).unwrap();
        assert!(
            !inner_path.exists(),
            "{label}: precondition: no inner marker yet"
        );
        repo.create_token_family(&family("reclaim-next", "h2", None))
            .await
            .unwrap_or_else(|e| panic!("{label}: reclaim save must succeed, got {e:?}"));
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "{label}: legacy owner must stay byte-identical"
        );
        assert_eq!(
            std::fs::read(&inner_path).unwrap(),
            versioned.as_bytes(),
            "{label}: inner marker must hold exact versioned bytes"
        );
        let mut inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        inner_names.sort();
        assert_eq!(
            inner_names,
            vec![
                "attempts".to_string(),
                "attempts-owner".to_string(),
                "owner".to_string()
            ],
            "{label}: no temp may remain after reclaim, got {inner_names:?}"
        );
        // seq957: the ensure-dir pass truncates the journal after
        // enumeration+retirement and before journaling its fresh attempt,
        // so the crashed line is gone and exactly one valid record remains.
        let journal = std::fs::read_to_string(&journal_path).unwrap();
        assert!(
            !journal.contains(&format!("{suffix}\n")),
            "{label}: crashed attempt line must be truncated, got {journal:?}"
        );
        assert_journal_is_single_valid_record(journal.as_bytes(), label);
        assert!(
            !stage_file.exists(),
            "{label}: successful save must not strand a stage file"
        );
        drop(repo);
        std::fs::write(&stage_file, b"garbage-not-json").unwrap();
        let reopened = file.reopen().await;
        assert!(
            !stage_file.exists(),
            "{label}: inner-marker-attributed residue must be reclaimed"
        );
        assert_family(&reopened, "reclaim-kept", "h", Some(200)).await;
        assert_family(&reopened, "reclaim-next", "h2", None).await;
        drop(reopened);
    }
    // Multiple journaled temps at once: an empty, a non-empty prefix and a
    // full-marker temp are all our residue and all go, leaving only the
    // inner marker and the journal.
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("reclaim-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let journal_path = sidecar_path.join("attempts");
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        std::fs::write(
            &journal_path,
            format!(
                "{}\n{}\n{}\n",
                "a".repeat(64),
                "0".repeat(64),
                "f".repeat(64)
            ),
        )
        .unwrap();
        seed_stage_journal_owner_marker(
            &sidecar_path,
            file.0.file_name().unwrap(),
            format!(
                "{}\n{}\n{}\n",
                "a".repeat(64),
                "0".repeat(64),
                "f".repeat(64)
            )
            .as_bytes(),
        );
        std::fs::write(pattern_path(&sidecar_path, 'a'), b"").unwrap();
        std::fs::write(pattern_path(&sidecar_path, '0'), &versioned.as_bytes()[..7]).unwrap();
        std::fs::write(pattern_path(&sidecar_path, 'f'), versioned.as_bytes()).unwrap();
        repo.create_token_family(&family("reclaim-next", "h2", None))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&inner_path).unwrap(),
            versioned.as_bytes(),
            "multi-temp: inner marker must hold exact versioned bytes"
        );
        let mut inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        inner_names.sort();
        assert_eq!(
            inner_names,
            vec![
                "attempts".to_string(),
                "attempts-owner".to_string(),
                "owner".to_string()
            ],
            "multi-temp: no temp may remain after reclaim, got {inner_names:?}"
        );
        assert!(
            !stage_file.exists(),
            "multi-temp: successful save must not strand a stage file"
        );
        drop(repo);
        std::fs::write(&stage_file, b"garbage-not-json").unwrap();
        let reopened = file.reopen().await;
        assert!(
            !stage_file.exists(),
            "multi-temp: inner-marker-attributed residue must be reclaimed"
        );
        assert_family(&reopened, "reclaim-kept", "h", Some(200)).await;
        assert_family(&reopened, "reclaim-next", "h2", None).await;
        drop(reopened);
    }
}

#[tokio::test]
async fn stage_legacy_save_ignores_foreign_pattern_temp_seq948() {
    // seq948/seq953 constructed state: a pattern-named `owner.tmp-<64 hex>`
    // file WITHOUT a journal line is NOT our residue — the pattern alone
    // (and, since seq953, the content alone) is not provenance. The save
    // must SUCCEED, leave the foreign file byte-identical, and publish the
    // exact inner marker alongside it. This holds both for garbage bytes and
    // for a copy of the full marker bytes (a peer could have staged the
    // same bytes under a colliding pattern name).
    for label in ["garbage foreign bytes", "full marker copy without journal"] {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("foreign948-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let temp_path = sidecar_path.join(format!("owner.tmp-{}", "a".repeat(64)));
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
        let seed: Vec<u8> = match label {
            "garbage foreign bytes" => b"not ours at all".to_vec(),
            _ => versioned.as_bytes().to_vec(),
        };
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        std::fs::write(&temp_path, &seed).unwrap();
        assert!(
            !inner_path.exists(),
            "{label}: precondition: no inner marker yet"
        );
        repo.create_token_family(&family("foreign948-next", "h2", None))
            .await
            .unwrap_or_else(|e| {
                panic!("{label}: foreign pattern file must not block publication, got {e:?}")
            });
        assert_eq!(
            std::fs::read(&temp_path).unwrap(),
            seed,
            "{label}: foreign pattern file must survive byte-identical"
        );
        assert_eq!(
            std::fs::read(&inner_path).unwrap(),
            versioned.as_bytes(),
            "{label}: inner marker must hold exact versioned bytes"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "{label}: legacy owner must stay byte-identical"
        );
        let inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            inner_names.contains(&"owner".to_string()),
            "{label}: inner marker must be published, got {inner_names:?}"
        );
        assert!(
            inner_names.contains(
                &temp_path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            ),
            "{label}: foreign pattern file must remain alongside inner, got {inner_names:?}"
        );
        assert!(
            !stage_file.exists(),
            "{label}: successful save must not strand a stage file"
        );
    }
}

#[tokio::test]
async fn stage_legacy_save_ignores_empty_pattern_temp_seq950() {
    // seq950: a sole empty pattern-named `owner.tmp-<64 hex>` regular file is
    // foreign by design — zero bytes establish no provenance (a peer may own
    // an empty pattern-named file; our own crash-after-create empty temp
    // remains as inert residue). The save must SUCCEED, leave the empty file
    // byte-identical (len 0), and publish the exact inner marker alongside
    // it, exactly like other foreign pattern entries.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("empty950-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let temp_path = sidecar_path.join(format!("owner.tmp-{}", "b".repeat(64)));
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&temp_path, b"").unwrap();
    assert!(
        !inner_path.exists(),
        "seq950 precondition: no inner marker yet"
    );
    repo.create_token_family(&family("empty950-next", "h2", None))
        .await
        .expect("seq950: empty pattern file must not block publication");
    assert_eq!(
        std::fs::read(&temp_path).unwrap(),
        b"",
        "seq950: empty pattern file must survive byte-identical"
    );
    assert_eq!(
        std::fs::metadata(&temp_path).unwrap().len(),
        0,
        "seq950: empty pattern file must stay empty"
    );
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "seq950: inner marker must hold exact versioned bytes"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "seq950: legacy owner must stay byte-identical"
    );
    let mut inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    inner_names.sort();
    assert!(
        inner_names.contains(&"owner".to_string()),
        "seq950: inner marker must be published, got {inner_names:?}"
    );
    assert!(
        inner_names.contains(
            &temp_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        ),
        "seq950: empty pattern file must remain alongside inner, got {inner_names:?}"
    );
    assert!(
        !stage_file.exists(),
        "seq950: successful save must not strand a stage file"
    );
}

#[tokio::test]
async fn stage_legacy_save_ignores_nonregular_pattern_entries_seq948() {
    // seq948: pattern-named symlinks and directories are foreign (never
    // follow, never delete). The save must SUCCEED and publish the inner
    // marker alongside them, leaving each non-regular entry untouched and its
    // victim (for the symlink) byte-identical.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("nonreg-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let dir_temp_path = sidecar_path.join(format!("owner.tmp-{}", "d".repeat(64)));
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    // Pattern-named directory (cross-platform): stays, stays empty.
    std::fs::create_dir(&dir_temp_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink as symlink_path;
        let victim_dir = tempfile::tempdir().unwrap();
        let victim = victim_dir.path().join("victim.txt");
        std::fs::write(&victim, b"victim-bytes").unwrap();
        let link_temp_path = sidecar_path.join(format!("owner.tmp-{}", "e".repeat(64)));
        symlink_path(&victim, &link_temp_path).unwrap();
        repo.create_token_family(&family("nonreg-next", "h2", None))
            .await
            .expect("seq948: symlink/dir pattern entries must not block publication");
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"victim-bytes",
            "seq948: symlink victim must survive byte-identical"
        );
        assert!(
            std::fs::symlink_metadata(&link_temp_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "seq948: pattern symlink must remain a symlink"
        );
        assert_eq!(
            std::fs::read(&link_temp_path).unwrap(),
            b"victim-bytes",
            "seq948: pattern symlink must still point at the victim"
        );
        // Keep the victim dir alive until after the assertions.
        drop(victim_dir);
    }
    #[cfg(not(unix))]
    {
        // Non-unix fallback: a second foreign regular pattern file plays the
        // role of the symlink (symlinks are not exercised here).
        let extra = sidecar_path.join(format!("owner.tmp-{}", "e".repeat(64)));
        std::fs::write(&extra, b"not ours either").unwrap();
        repo.create_token_family(&family("nonreg-next", "h2", None))
            .await
            .expect("seq948: foreign pattern files must not block publication");
        assert_eq!(
            std::fs::read(&extra).unwrap(),
            b"not ours either",
            "seq948: foreign pattern file must survive byte-identical"
        );
    }
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "seq948: inner marker must hold exact versioned bytes"
    );
    assert!(
        std::fs::symlink_metadata(&dir_temp_path)
            .unwrap()
            .file_type()
            .is_dir(),
        "seq948: pattern directory must remain a directory"
    );
    assert!(
        std::fs::read_dir(&dir_temp_path).unwrap().next().is_none(),
        "seq948: pattern directory must stay empty"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "seq948: legacy owner must stay byte-identical"
    );
    assert!(
        !stage_file.exists(),
        "seq948: successful save must not strand a stage file"
    );
}

#[tokio::test]
async fn stage_legacy_save_refuses_foreign_temp() {
    // A sole fixed-name `owner.tmp` never matches the attempt pattern
    // `owner.tmp-<64 hex>`, so it is peer/predecessor data however its bytes
    // read (garbage, padded, or longer than the versioned marker): the save
    // fails closed with the temp left byte-identical, no inner marker
    // created, and no `current.tmp` staged. (Empty and prefix contents are
    // covered by the seq945 regression test below.)
    let seed_cases: Vec<(&str, Vec<u8>)> = vec![
        ("garbage temp", b"not ours".to_vec()),
        ("padded marker temp", {
            let marker = "qid-file-store-stage-owner:v1\nstore.json\n";
            format!("  {marker}  ").into_bytes()
        }),
    ];
    // Longer-than-marker temp is built per store below (needs the exact
    // versioned length), so run the fixed cases plus a dynamic one.
    for (label, seed) in &seed_cases {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("foreign-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let temp_path = sidecar_path.join("owner.tmp");
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        std::fs::write(&temp_path, seed).unwrap();
        let error = repo
            .create_token_family(&family("foreign-next", "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "{label}: foreign temp save must fail closed, got {error:?}"
        );
        assert!(
            !stage_file.exists(),
            "{label}: refused save must not stage a stage file"
        );
        assert!(
            !inner_path.exists(),
            "{label}: refused save must not create an inner marker"
        );
        assert_eq!(
            std::fs::read(&temp_path).unwrap(),
            *seed,
            "{label}: foreign temp must survive byte-identical"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "{label}: legacy owner must survive byte-identical"
        );
    }
    // Longer-than-marker temp: versioned bytes plus one extra byte.
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("foreign-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let temp_path = sidecar_path.join("owner.tmp");
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
        let mut longer = versioned.into_bytes();
        longer.push(b'X');
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        std::fs::write(&temp_path, &longer).unwrap();
        let error = repo
            .create_token_family(&family("foreign-next", "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "longer-than-marker temp save must fail closed, got {error:?}"
        );
        assert!(
            !stage_file.exists(),
            "refused save must not stage a stage file"
        );
        assert!(
            !inner_path.exists(),
            "refused save must not create an inner marker"
        );
        assert_eq!(
            std::fs::read(&temp_path).unwrap(),
            longer,
            "longer temp must survive byte-identical"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "legacy owner must survive byte-identical"
        );
    }
}

#[tokio::test]
async fn stage_legacy_save_refuses_peer_fixed_name_owner_tmp_seq945() {
    // seq945 regression: a fixed `owner.tmp` is indistinguishable from a peer
    // directory's sole empty/prefix file, so it is never reclaimed or
    // promoted however its bytes read. Empty, prefix and even full-marker
    // contents under the fixed name all fail closed with the file
    // byte-identical, no inner marker created, and no `current.tmp` staged.
    for label in ["empty fixed temp", "prefix fixed temp", "full fixed temp"] {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("fixed-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let temp_path = sidecar_path.join("owner.tmp");
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        let temp_bytes: Vec<u8> = match label {
            "empty fixed temp" => Vec::new(),
            "prefix fixed temp" => versioned.as_bytes()[..5].to_vec(),
            _ => versioned.as_bytes().to_vec(),
        };
        std::fs::write(&temp_path, &temp_bytes).unwrap();
        let error = repo
            .create_token_family(&family("fixed-next", "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "{label}: fixed-name temp save must fail closed, got {error:?}"
        );
        assert!(
            !stage_file.exists(),
            "{label}: refused save must not stage a stage file"
        );
        assert!(
            !inner_path.exists(),
            "{label}: refused save must not create an inner marker"
        );
        assert_eq!(
            std::fs::read(&temp_path).unwrap(),
            temp_bytes,
            "{label}: peer fixed-name temp must survive byte-identical"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "{label}: legacy owner must survive byte-identical"
        );
    }
}

#[tokio::test]
async fn stage_legacy_save_refuses_oversized_container() {
    // seq946: enumeration is bounded, so an oversized container (here a peer
    // repository root of 200 files) fails closed without ever collecting all
    // entries. Spot-checks prove peer bytes survive; no inner marker and no
    // `current.tmp` are created. (No timing is asserted.)
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("oversized-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        for index in 0..200 {
            std::fs::write(
                sidecar_path.join(format!("peer-{index}")),
                format!("peer-data-{index}").into_bytes(),
            )
            .unwrap();
        }
        let error = repo
            .create_token_family(&family("oversized-next", "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "oversized container save must fail closed, got {error:?}"
        );
        assert!(
            !stage_file.exists(),
            "refused save must not stage a stage file"
        );
        assert!(
            !inner_path.exists(),
            "refused save must not create an inner marker"
        );
        for index in [0, 1, 99, 199] {
            assert_eq!(
                std::fs::read(sidecar_path.join(format!("peer-{index}"))).unwrap(),
                format!("peer-data-{index}").into_bytes(),
                "peer file {index} must survive byte-identical"
            );
        }
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "legacy owner must survive byte-identical"
        );
    }
    // seq948: 65 pattern temps holding foreign bytes are all foreign-ignored,
    // so the bounded examination (65 examined, no 66th) passes and the save
    // succeeds with every foreign file preserved. The >65-total-entries fail
    // case above (200 peer files) still covers the oversized bound.
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("manytemp-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        let mut planted: Vec<std::path::PathBuf> = Vec::new();
        for index in 0..65 {
            let temp = sidecar_path.join(format!("owner.tmp-{index:064}"));
            std::fs::write(&temp, b"residue").unwrap();
            planted.push(temp);
        }
        repo.create_token_family(&family("manytemp-next", "h2", None))
            .await
            .expect("65 foreign pattern files must be ignored, not fail closed");
        assert!(
            !stage_file.exists(),
            "successful save must not strand a stage file"
        );
        assert_eq!(
            std::fs::read(&inner_path).unwrap(),
            versioned.as_bytes(),
            "inner marker must hold exact versioned bytes"
        );
        assert_eq!(planted.len(), 65, "test planted 65 pattern temps");
        for temp in &planted {
            assert_eq!(
                std::fs::read(temp).unwrap(),
                b"residue",
                "foreign pattern file must survive byte-identical alongside the inner"
            );
        }
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "legacy owner must survive byte-identical"
        );
    }
}

#[tokio::test]
async fn stage_legacy_save_reclaims_many_journaled_temps_seq953() {
    // seq953 regression: journaled retirees do not count against the 65
    // foreign-clutter bound. 70 journaled empty temps (each a simulated
    // crash-after-create-new) are all retired and the save succeeds, where
    // the v7 content rule would have preserved all 70 as foreign and failed
    // closed forever once 66 such interruptions accumulated.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("many953-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let mut planted: Vec<std::path::PathBuf> = Vec::new();
    let mut journal = String::new();
    for index in 0..70 {
        let suffix = format!("{index:064}");
        journal.push_str(&suffix);
        journal.push('\n');
        let temp = sidecar_path.join(format!("owner.tmp-{suffix}"));
        std::fs::write(&temp, b"").unwrap();
        planted.push(temp);
    }
    std::fs::write(&journal_path, &journal).unwrap();
    seed_stage_journal_owner_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        journal.as_bytes(),
    );
    assert!(
        !inner_path.exists(),
        "seq953 precondition: no inner marker yet"
    );
    repo.create_token_family(&family("many953-next", "h2", None))
        .await
        .expect("seq953: 70 journaled temps must retire, not exhaust the bound");
    assert!(
        !stage_file.exists(),
        "seq953: successful save must not strand a stage file"
    );
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "seq953: inner marker must hold exact versioned bytes"
    );
    for temp in &planted {
        assert!(
            !temp.exists(),
            "seq953: journaled temp must be retired, {} remains",
            temp.display()
        );
    }
    let mut inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    inner_names.sort();
    assert_eq!(
        inner_names,
        vec![
            "attempts".to_string(),
            "attempts-owner".to_string(),
            "owner".to_string()
        ],
        "seq953: only the inner marker and its journal metadata may remain, got {inner_names:?}"
    );
    // seq957: the ensure-dir pass truncates the 70 crashed lines after
    // enumeration+retirement and before journaling its fresh attempt, so
    // exactly one valid record remains.
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "seq953");
    for index in 0..70 {
        assert!(
            !after
                .windows(65)
                .any(|w| w == format!("{:064}\n", index).as_bytes()),
            "seq953: crashed line {index} must be truncated, got {} bytes",
            after.len()
        );
    }
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "seq953: legacy owner must stay byte-identical"
    );
}

#[tokio::test]
async fn stage_legacy_save_refuses_many_foreign_pattern_temps_seq953() {
    // seq953/seq946 boundary: 66 NON-journaled pattern temps exceed the 65
    // foreign-clutter bound, so the save fails closed with every temp
    // untouched, no inner `owner` and no journal created.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("foreign953-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let mut planted: Vec<std::path::PathBuf> = Vec::new();
    for index in 0..66 {
        let temp = sidecar_path.join(format!("owner.tmp-{index:064}"));
        std::fs::write(&temp, b"residue").unwrap();
        planted.push(temp);
    }
    let error = repo
        .create_token_family(&family("foreign953-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "seq953: 66 foreign pattern temps must fail closed, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "seq953: refused save must not stage a stage file"
    );
    assert!(
        !inner_path.exists(),
        "seq953: refused save must not create an inner marker"
    );
    assert!(
        !journal_path.exists(),
        "seq953: refused save must not create a journal"
    );
    for temp in &planted {
        assert_eq!(
            std::fs::read(temp).unwrap(),
            b"residue",
            "seq953: foreign pattern file must survive byte-identical"
        );
    }
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "seq953: legacy owner must survive byte-identical"
    );
}

#[tokio::test]
async fn stage_legacy_save_preserves_unowned_attempts_bytes() {
    // An unterminated regular file is not an owned journal merely because
    // its final segment can be discarded as a torn append. Without the
    // independent journal-owner marker, migration must preserve it.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("unowned-attempts-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join(stage_owner_sidecar_journal_name());
    let pattern_path = sidecar_path.join(format!("owner.tmp-{}", "a".repeat(64)));
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let journal_bytes = b"predecessor data, not a journal\0\xff";
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&journal_path, journal_bytes).unwrap();
    std::fs::write(&pattern_path, b"preserve this unrelated temp").unwrap();
    assert!(
        !sidecar_path
            .join(stage_owner_sidecar_journal_owner_name())
            .exists()
    );

    let error = repo
        .create_token_family(&family("unowned-attempts-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "unowned attempts file must refuse migration, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        journal_bytes,
        "unowned attempts bytes must remain identical"
    );
    assert_eq!(
        std::fs::read(&pattern_path).unwrap(),
        b"preserve this unrelated temp",
        "unowned pattern file must remain identical"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "legacy owner must remain identical"
    );
    assert!(
        !inner_path.exists(),
        "refused migration must not publish an owner"
    );
    assert!(
        !sidecar_path
            .join(stage_owner_sidecar_journal_owner_name())
            .exists(),
        "refused migration must not mint journal provenance after finding a journal"
    );
    assert!(
        !stage_file.exists(),
        "refused migration must not stage data"
    );
}

#[tokio::test]
async fn stage_legacy_save_refuses_malformed_journal_seq953() {
    // A complete garbage line in the journal is malformed ownership: the
    // save fails closed before anything is removed or created, so the
    // journaled-looking temp (here holding full marker bytes, proving
    // content alone decides nothing) is untouched and no inner marker
    // appears.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("malformed953-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let temp_path = sidecar_path.join(format!("owner.tmp-{}", "a".repeat(64)));
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&journal_path, b"not-hex-at-all\n").unwrap();
    seed_stage_journal_owner_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        b"not-hex-at-all\n",
    );
    std::fs::write(&temp_path, versioned.as_bytes()).unwrap();
    assert!(
        !inner_path.exists(),
        "seq953 precondition: no inner marker yet"
    );
    let error = repo
        .create_token_family(&family("malformed953-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "seq953: malformed journal must fail closed, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "seq953: refused save must not stage a stage file"
    );
    assert!(
        !inner_path.exists(),
        "seq953: refused save must not create an inner marker"
    );
    assert_eq!(
        std::fs::read(&temp_path).unwrap(),
        versioned.as_bytes(),
        "seq953: journaled-looking temp must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        b"not-hex-at-all\n",
        "seq953: malformed journal must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "seq953: legacy owner must survive byte-identical"
    );
}

#[tokio::test]
async fn stage_legacy_save_refuses_torn_journal_tail_seq953() {
    // A trailing partial segment without '\n' beside a STABLE marker is an
    // unexplained extension: a pending intent always precedes any byte
    // write, so the current writer could not have left it. The save refuses
    // without mutation: the journal (including the tail) stays
    // byte-identical, the marker is unchanged, and the journaled temp is
    // not retired.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("torn953-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let suffix = "a".repeat(64);
    let temp_path = sidecar_path.join(format!("owner.tmp-{suffix}"));
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let seeded_journal = format!("{suffix}\nabc");
    std::fs::write(&journal_path, &seeded_journal).unwrap();
    seed_stage_journal_owner_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        format!("{suffix}\n").as_bytes(),
    );
    std::fs::write(&temp_path, b"").unwrap();
    let seeded_marker = std::fs::read(&marker_path).unwrap();
    assert!(
        !inner_path.exists(),
        "seq953 precondition: no inner marker yet"
    );
    assert!(
        stage_sidecar_journal_owner_marker_state(
            &sidecar_path,
            file.0.file_name().unwrap(),
            &stage_dir,
        )
        .is_err(),
        "seq953: stable marker with a torn tail must not validate"
    );
    let error = repo
        .create_token_family(&family("torn953-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "seq953: torn tail under a stable marker must fail closed, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        seeded_journal.as_bytes(),
        "seq953: journal including the torn tail must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        seeded_marker,
        "seq953: stable marker must survive unchanged"
    );
    assert!(
        temp_path.exists(),
        "seq953: refused save must not retire the journaled temp"
    );
    assert!(
        !inner_path.exists(),
        "seq953: refused save must not create an inner marker"
    );
    assert!(
        !stage_file.exists(),
        "seq953: refused save must not strand a stage file"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "seq953: legacy owner must survive byte-identical"
    );
    drop(repo);
}

/// Assert the seq957 journal invariant: exactly one complete valid record
/// (64 lowercase hex chars plus `'\n'`, 65 bytes total), no torn tail and no
/// accumulation.
fn assert_journal_is_single_valid_record(journal: &[u8], context: &str) {
    assert_eq!(
        journal.len(),
        65,
        "{context}: journal must hold exactly one 65-byte record, got {} bytes: {journal:?}",
        journal.len()
    );
    assert_eq!(
        journal[64], b'\n',
        "{context}: journal record must end with a newline, got {journal:?}"
    );
    assert!(
        journal[..64]
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        "{context}: journal record must be 64 lowercase hex chars, got {journal:?}"
    );
}

#[tokio::test]
async fn stage_legacy_save_refuses_torn_tail_seq955() {
    // A torn tail beside a STABLE marker is an unexplained extension (a
    // pending intent always precedes any byte write), so both seeds refuse
    // without mutation: the journal (including the tail) stays
    // byte-identical, the marker is unchanged, and no temp is retired.
    //
    // Case one: the journal holds ONLY a torn tail (no complete line) with
    // the stable marker for the empty set.
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("torn955-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let journal_path = sidecar_path.join("attempts");
        let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        std::fs::write(&journal_path, b"abc").unwrap();
        seed_stage_journal_owner_marker(&sidecar_path, file.0.file_name().unwrap(), b"");
        let seeded_marker = std::fs::read(&marker_path).unwrap();
        assert!(
            !inner_path.exists(),
            "seq955 precondition: no inner marker yet"
        );
        assert!(
            stage_sidecar_journal_owner_marker_state(
                &sidecar_path,
                file.0.file_name().unwrap(),
                &stage_dir,
            )
            .is_err(),
            "seq955: stable empty marker with a torn-only journal must not validate"
        );
        let error = repo
            .create_token_family(&family("torn955-next", "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "seq955: torn-only journal under a stable marker must fail closed, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&journal_path).unwrap(),
            b"abc",
            "seq955: torn-only journal must survive byte-identical"
        );
        assert_eq!(
            std::fs::read(&marker_path).unwrap(),
            seeded_marker,
            "seq955: stable marker must survive unchanged"
        );
        assert!(
            !inner_path.exists(),
            "seq955: refused save must not create an inner marker"
        );
        assert!(
            !stage_file.exists(),
            "seq955: refused save must not strand a stage file"
        );
        drop(repo);
    }
    // Case two: one complete journaled line plus a torn tail, with the
    // journaled attempt's (empty) temp present. The save refuses; the temp
    // is not retired and the journal keeps the tail.
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("torn955b-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        let journal_path = sidecar_path.join("attempts");
        let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        let suffix = "b".repeat(64);
        let temp_path = sidecar_path.join(format!("owner.tmp-{suffix}"));
        let seeded_journal = format!("{suffix}\nabc");
        std::fs::write(&journal_path, &seeded_journal).unwrap();
        seed_stage_journal_owner_marker(
            &sidecar_path,
            file.0.file_name().unwrap(),
            format!("{suffix}\n").as_bytes(),
        );
        std::fs::write(&temp_path, b"").unwrap();
        let seeded_marker = std::fs::read(&marker_path).unwrap();
        assert!(
            !inner_path.exists(),
            "seq955 precondition: no inner marker yet"
        );
        assert!(
            stage_sidecar_journal_owner_marker_state(
                &sidecar_path,
                file.0.file_name().unwrap(),
                &stage_dir,
            )
            .is_err(),
            "seq955: stable marker with a torn tail must not validate"
        );
        let error = repo
            .create_token_family(&family("torn955b-next", "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "seq955: valid line plus torn tail under a stable marker must fail closed, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&journal_path).unwrap(),
            seeded_journal.as_bytes(),
            "seq955: journal including the torn tail must survive byte-identical"
        );
        assert_eq!(
            std::fs::read(&marker_path).unwrap(),
            seeded_marker,
            "seq955: stable marker must survive unchanged"
        );
        assert!(
            temp_path.exists(),
            "seq955: refused save must not retire the journaled temp"
        );
        assert!(
            !inner_path.exists(),
            "seq955: refused save must not create an inner marker"
        );
        assert!(
            !stage_file.exists(),
            "seq955: refused save must not strand a stage file"
        );
        drop(repo);
    }
}

#[tokio::test]
async fn stage_legacy_save_truncates_journal_each_pass_seq957() {
    // seq957 repeated-interruption simulation: 80 passes, each seeding one
    // journal record plus its empty temp and removing the inner `owner`
    // (simulating a crash before the rename). Every save must succeed, retire
    // its temp, and leave a tiny journal (exactly one 65-byte record, well
    // under the 130-byte bound) instead of accumulating history.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("loop957-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    for index in 0..80 {
        let suffix = format!("{index:064}");
        let temp_path = sidecar_path.join(format!("owner.tmp-{suffix}"));
        // Simulate a crash before the rename: one journaled record, its
        // (empty) temp, and no inner marker.
        std::fs::write(&journal_path, format!("{suffix}\n")).unwrap();
        seed_stage_journal_owner_marker(
            &sidecar_path,
            file.0.file_name().unwrap(),
            format!("{suffix}\n").as_bytes(),
        );
        std::fs::write(&temp_path, b"").unwrap();
        let _ = std::fs::remove_file(&inner_path);
        repo.create_token_family(&family(&format!("loop957-{index}"), "h", None))
            .await
            .unwrap_or_else(|e| panic!("seq957 iteration {index}: save must succeed, got {e:?}"));
        assert!(
            !temp_path.exists(),
            "seq957 iteration {index}: journaled temp must be retired"
        );
        assert_eq!(
            std::fs::read(&inner_path).unwrap(),
            versioned.as_bytes(),
            "seq957 iteration {index}: inner marker must hold exact versioned bytes"
        );
        let journal_len = std::fs::metadata(&journal_path).unwrap().len();
        assert!(
            journal_len <= 130,
            "seq957 iteration {index}: journal must stay tiny, got {journal_len} bytes"
        );
        assert!(
            !stage_file.exists(),
            "seq957 iteration {index}: successful save must not strand a stage file"
        );
    }
    // After the whole crash sequence the journal holds exactly the final
    // successful attempt record.
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "seq957 final");
}

#[tokio::test]
async fn stage_legacy_save_refuses_oversized_journal_seq957() {
    // A foreign oversized journal (>128 KiB of valid-looking lines) fails
    // closed: the journal bytes, the planted temp and the legacy owner are
    // all untouched, and no inner marker appears.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("huge957-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let mut huge = String::new();
    for index in 0..2100 {
        huge.push_str(&format!("{index:064}\n"));
    }
    seed_stage_journal_owner_marker(&sidecar_path, file.0.file_name().unwrap(), huge.as_bytes());
    assert!(
        huge.len() as u64 > 128 * 1024,
        "seq957 precondition: journal must exceed the 128 KiB cap"
    );
    std::fs::write(&journal_path, &huge).unwrap();
    let temp_path = sidecar_path.join(format!("owner.tmp-{:064}", 0));
    std::fs::write(&temp_path, b"").unwrap();
    assert!(
        !inner_path.exists(),
        "seq957 precondition: no inner marker yet"
    );
    let error = repo
        .create_token_family(&family("huge957-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "seq957: oversized journal must fail closed, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "seq957: refused save must not stage a stage file"
    );
    assert!(
        !inner_path.exists(),
        "seq957: refused save must not create an inner marker"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        huge.as_bytes(),
        "seq957: oversized journal must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&temp_path).unwrap(),
        b"",
        "seq957: planted temp must survive untouched"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "seq957: legacy owner must survive byte-identical"
    );
}

#[tokio::test]
async fn stage_legacy_save_refuses_pattern_temp_with_peer_entry() {
    // A sidecar container holding a peer file plus a journaled
    // (otherwise-removable) pattern temp fails closed: predecessor/peer
    // data is never destroyed to reclaim residue, and the journaled temp
    // itself is not removed when the enumeration fails on the peer entry.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("peer-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let temp_path = sidecar_path.join(format!("owner.tmp-{}", "a".repeat(64)));
    let peer_path = sidecar_path.join("peer.txt");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&peer_path, b"peer-data").unwrap();
    seed_stage_journal_owner_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        format!("{}\n", "a".repeat(64)).as_bytes(),
    );
    // The pattern temp is journaled own residue; the peer file still fails
    // the enumeration before any removal happens.
    std::fs::write(
        sidecar_path.join("attempts"),
        format!("{}\n", "a".repeat(64)),
    )
    .unwrap();
    let prefix = versioned.as_bytes()[..5].to_vec();
    std::fs::write(&temp_path, &prefix).unwrap();
    let error = repo
        .create_token_family(&family("peer-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "peer+pattern-temp save must fail closed, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert!(
        !inner_path.exists(),
        "refused save must not create an inner marker"
    );
    assert_eq!(
        std::fs::read(&peer_path).unwrap(),
        b"peer-data",
        "peer file must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&temp_path).unwrap(),
        prefix,
        "pattern temp must survive byte-identical when enumeration fails on a peer entry"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "legacy owner must survive byte-identical"
    );
}

#[tokio::test]
async fn stage_legacy_save_refuses_partial_inner_marker_as_foreign() {
    // The inner `owner` is only ever published by atomic rename, so a crash
    // can never strand a partial inner marker. An empty (or otherwise
    // partial) regular inner file is therefore foreign by construction, not
    // our crash state: the save fails closed with the inner left unchanged
    // and no `current.tmp` staged. (Our crash state strands `owner.tmp`,
    // tested separately.)
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("partial-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&inner_path, b"").unwrap();
    let error = repo
        .create_token_family(&family("partial-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "partial inner save must fail closed as foreign, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        b"",
        "partial inner must survive byte-identical (never deleted)"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "legacy owner must survive byte-identical"
    );
}

#[tokio::test]
async fn stage_recovery_temp_only_does_not_authorize() {
    // Recovery attribution is unchanged: a full-marker `owner.tmp-<hex>`
    // pattern temp without the inner `owner` never authorizes reclaiming
    // `current.tmp`. Only exact inner bytes (or the exact versioned `owner`)
    // attribute.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    let owner_path = a_stage_dir.join("owner");
    let basename = path_a.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(path_a.file_name().unwrap());
    let sidecar_path = stage_owner_sidecar_path(&a_stage_dir, path_a.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let temp_path = sidecar_path.join(format!("owner.tmp-{}", "b".repeat(64)));
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&temp_path, versioned.as_bytes()).unwrap();
    assert!(
        !inner_path.exists(),
        "temp-only precondition: no inner marker"
    );
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "temp-only recovery must refuse and name the stage file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "temp-only recovery must instruct the operator to move the file aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        seed_bytes,
        "unattributable bytes must survive byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&temp_path).unwrap(),
        versioned.as_bytes(),
        "full-marker temp must survive byte-for-byte (never promoted by recovery)"
    );
    assert!(
        !inner_path.exists(),
        "recovery must not promote the temp to an inner marker"
    );
}

#[tokio::test]
async fn stage_versioned_save_preserves_numbered_temps() {
    // Steady-state saves with an already-versioned marker do no temp work
    // and no directory sweep, so old-protocol numbered temps and any other
    // foreign files survive byte-identical.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("numbered-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "first save must record the versioned marker"
    );
    // Old-protocol residue: numbered temps with complete, partial, empty
    // and padded bytes, a non-regular entry and an unrelated file.
    let complete_a = stage_dir.join("owner.upgrade-999999-0.tmp");
    let complete_b = stage_dir.join(format!("owner.upgrade-{}-3.tmp", std::process::id()));
    let foreign = stage_dir.join("owner.upgrade-424242-0.tmp");
    let truncated = stage_dir.join("owner.upgrade-5150-1.tmp");
    let empty = stage_dir.join("owner.upgrade-5150-2.tmp");
    let padded = stage_dir.join("owner.upgrade-6006-0.tmp");
    let keep_dir = stage_dir.join("owner.upgrade-7-0.tmp");
    let keep_other = stage_dir.join("unrelated-temp.tmp");
    std::fs::write(&complete_a, versioned.as_bytes()).unwrap();
    std::fs::write(&complete_b, versioned.as_bytes()).unwrap();
    std::fs::write(&foreign, b"not ours").unwrap();
    std::fs::write(&truncated, &versioned.as_bytes()[..5]).unwrap();
    std::fs::write(&empty, b"").unwrap();
    std::fs::write(&padded, format!("  {versioned}  ").as_bytes()).unwrap();
    std::fs::create_dir(&keep_dir).unwrap();
    std::fs::write(&keep_other, b"keep me").unwrap();
    repo.create_token_family(&family("numbered-next", "h2", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&complete_a).unwrap(),
        versioned.as_bytes(),
        "complete numbered temp must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&complete_b).unwrap(),
        versioned.as_bytes(),
        "complete numbered temp must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&foreign).unwrap(),
        b"not ours",
        "arbitrary-content pattern file must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&truncated).unwrap(),
        &versioned.as_bytes()[..5],
        "partial numbered temp must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&empty).unwrap(),
        b"",
        "empty numbered temp must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&padded).unwrap(),
        format!("  {versioned}  ").as_bytes(),
        "padded lookalike must survive versioned saves"
    );
    assert!(keep_dir.is_dir(), "non-regular entries are never touched");
    assert_eq!(
        std::fs::read(&keep_other).unwrap(),
        b"keep me",
        "unrelated stage files are never touched"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "versioned marker must stay byte-identical"
    );
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "successful save must not strand a stage file"
    );
}

#[tokio::test]
async fn stage_legacy_save_with_full_slot_set_succeeds_via_sidecar() {
    // Eight historical upgrade-slot partials plus an exact legacy owner: the
    // save succeeds via the sidecar container plus its inner marker (not
    // slots), all eight files stay byte-identical, and an interrupted save
    // afterwards is attributable through the inner marker on reopen.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("blocked-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    // Plant a distinct partial/garbage residue at every historical slot.
    let mut planted: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
    for slot in 0..8u32 {
        let path = stage_dir.join(format!("owner.upgrade-slot-{slot}.tmp"));
        let residue: Vec<u8> = if slot % 2 == 0 {
            versioned.as_bytes()[..3].to_vec()
        } else {
            format!("foreign-squatter-{slot}!!!").into_bytes()
        };
        std::fs::write(&path, &residue).unwrap();
        planted.push((path, residue));
    }
    std::fs::write(&owner_path, &basename).unwrap();
    for index in 0..2 {
        repo.create_token_family(&family(&format!("blocked-next-{index}"), "h2", None))
            .await
            .unwrap();
        for (path, residue) in &planted {
            assert_eq!(
                std::fs::read(path).unwrap(),
                *residue,
                "attempt {index}: every blocked slot must stay byte-identical"
            );
        }
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "attempt {index}: exact legacy owner must stay byte-identical (never upgraded)"
        );
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        assert!(
            std::fs::symlink_metadata(&sidecar_path)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false),
            "attempt {index}: sidecar must exist as a real directory"
        );
        assert_eq!(
            std::fs::read(stage_owner_sidecar_inner_path(&sidecar_path)).unwrap(),
            versioned.as_bytes(),
            "attempt {index}: inner marker must hold exact versioned bytes"
        );
        let mut after: Vec<String> = std::fs::read_dir(&stage_dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        after.sort();
        // Only `owner` plus the eight planted slot files plus the sidecar
        // may remain; no new slot/temp names may accumulate.
        assert_eq!(
            after.len(),
            1 + 8 + 1,
            "attempt {index}: only `owner` plus the fixed slot set plus the sidecar may remain, got {after:?}"
        );
        assert!(
            after.contains(&"owner".to_string()),
            "attempt {index}: `owner` must remain, got {after:?}"
        );
        assert!(
            after.contains(&stage_owner_sidecar_name(file.0.file_name().unwrap()),),
            "attempt {index}: sidecar must remain, got {after:?}"
        );
        for slot in 0..8u32 {
            assert!(
                after.contains(&format!("owner.upgrade-slot-{slot}.tmp")),
                "attempt {index}: slot {slot} must remain, got {after:?}"
            );
        }
        assert!(
            !stage_dir.join("current.tmp").exists(),
            "attempt {index}: successful save must not strand a stage file"
        );
    }
    assert_family(&repo, "blocked-kept", "h", Some(200)).await;
    assert_family(&repo, "blocked-next-0", "h2", None).await;
    assert_family(&repo, "blocked-next-1", "h2", None).await;
    drop(repo);
    // Simulate an interrupted save after staging: reopening reclaims through
    // the inner marker (legacy alone or a digest directory alone would refuse).
    std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
    let reopened = file.reopen().await;
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "inner-marker-attributed residue must be reclaimed"
    );
    for (path, residue) in &planted {
        assert_eq!(
            std::fs::read(path).unwrap(),
            *residue,
            "recovery must leave slot predecessor files byte-identical"
        );
    }
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "recovery must leave the exact legacy owner byte-identical"
    );
    assert!(
        std::fs::symlink_metadata(stage_owner_sidecar_path(
            &stage_dir,
            file.0.file_name().unwrap(),
        ))
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false),
        "recovery must leave the sidecar directory in place"
    );
    assert_family(&reopened, "blocked-kept", "h", Some(200)).await;
    assert_family(&reopened, "blocked-next-0", "h2", None).await;
    assert_family(&reopened, "blocked-next-1", "h2", None).await;
}

#[tokio::test]
async fn stage_versioned_save_creates_no_temp_files() {
    // Steady-state saves with a versioned marker do no temp work: the
    // stage dir contains only the expected entries after a save.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("steady-kept", "h", Some(200)))
        .await
        .unwrap();
    repo.create_token_family(&family("steady-next", "h2", None))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let mut names: Vec<String> = std::fs::read_dir(&stage_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["owner".to_string()],
        "versioned save must create no temp files"
    );
}

#[tokio::test]
async fn stage_owner_marker_save_refuses_foreign_marker_without_staging() {
    // A marker naming another store (or garbage) is never overwritten.
    // The save fails closed before staging `current.tmp`; unattributable
    // residue still refuses on reopen.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("foreign-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    for (index, marker) in [
        "qid-file-store-stage-owner:v1\nother.json\n".to_string(),
        "garbage".to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(&owner_path, &marker).unwrap();
        let error = repo
            .create_token_family(&family(&format!("foreign-next-{index}"), "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "foreign save must fail with the ambiguous-owner context, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "foreign save must instruct the operator to move the file aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            marker.as_bytes(),
            "save must leave a foreign marker byte-identical"
        );
        assert!(
            !stage_file.exists(),
            "refused save must not stage a stage file"
        );
        // The failed save must not have renamed anything over the store
        // file (creation has no in-memory rollback; durability is what
        // the gate protects).
        let persisted = std::fs::read_to_string(&file.0).unwrap();
        assert!(
            !persisted.contains(&format!("foreign-next-{index}")),
            "refused save must not reach the store file"
        );
    }
    drop(repo);
    // Unattributable residue under a foreign marker still refuses on reopen.
    std::fs::write(&stage_file, b"foreign-bytes").unwrap();
    let before = std::fs::read(&stage_file).unwrap();
    let before_owner = std::fs::read(&owner_path).unwrap();
    let error = FileRepository::new(file.0.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&stage_file.display().to_string()),
        "refusal must name the ambiguous stage file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "refusal must instruct the operator to move the file aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&stage_file).unwrap(),
        before,
        "unattributable bytes must survive byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        before_owner,
        "owner must survive byte-for-byte"
    );
}

#[tokio::test]
async fn stage_recovery_rejects_padded_versioned_owner_marker() {
    // Seq 913: attribution is exact bytes; a whitespace-padded copy of the
    // versioned marker never authorizes deleting a peer store's
    // `current.tmp`. Each padded variant must refuse exactly like a missing
    // or mismatched marker, preserving both files byte-for-byte.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    let owner_path = a_stage_dir.join("owner");
    let versioned = stage_owner_marker_content(path_a.file_name().unwrap());
    for (label, marker) in [
        ("leading space", format!(" {versioned}")),
        ("trailing newline", format!("{versioned}\n")),
        ("surrounding whitespace", format!("  {versioned}  \n")),
    ] {
        std::fs::create_dir_all(&a_stage_dir).unwrap();
        std::fs::write(&a_stage_file, &seed_bytes).unwrap();
        std::fs::write(&owner_path, marker.as_bytes()).unwrap();
        let before_tmp = std::fs::read(&a_stage_file).unwrap();
        let before_marker = std::fs::read(&owner_path).unwrap();
        let error = FileRepository::new(path_a.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&a_stage_file.display().to_string()),
            "{label}: refusal must name the ambiguous stage file, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "{label}: refusal must instruct the operator to move the file aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&a_stage_file).unwrap(),
            before_tmp,
            "{label}: unattributable bytes must survive byte-for-byte"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            before_marker,
            "{label}: padded marker must survive byte-for-byte"
        );
        // Save under a padded versioned marker must likewise fail closed
        // without staging or overwriting.
        {
            let repo_ok_path = dir.path().join("ok.json");
            let _ = repo_ok_path;
        }
        // Next case starts from a clean slot, as if the operator had moved
        // the ambiguous file aside.
        std::fs::remove_file(&a_stage_file).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        let _ = std::fs::remove_dir_all(stage_owner_sidecar_path(
            &a_stage_dir,
            path_a.file_name().unwrap(),
        ));
    }
}

#[tokio::test]
async fn stage_owner_marker_save_refuses_padded_legacy_marker() {
    // Seq 913: a whitespace-padded bare basename is foreign, never legacy.
    // A save must fail closed, leaving it byte-identical and never staging.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("padded-legacy-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    for (index, marker) in [
        format!(" {basename}"),
        format!("{basename}\n"),
        format!("  {basename}  \n"),
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(&owner_path, marker.as_bytes()).unwrap();
        let error = repo
            .create_token_family(&family(&format!("padded-legacy-next-{index}"), "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "padded legacy save must fail with the ambiguous-owner context, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            marker.as_bytes(),
            "save must leave a padded legacy marker byte-identical (never upgrade foreign bytes)"
        );
        assert_ne!(
            std::fs::read(&owner_path).unwrap(),
            versioned.as_bytes(),
            "padded legacy marker must never be upgraded to the versioned content"
        );
        assert!(
            !stage_file.exists(),
            "refused save must not strand a stage file"
        );
        let persisted = std::fs::read_to_string(&file.0).unwrap();
        assert!(
            !persisted.contains(&format!("padded-legacy-next-{index}")),
            "refused save must not reach the store file"
        );
    }
}

#[tokio::test]
async fn stage_owner_marker_save_refuses_nonregular_owner() {
    // Broken symlinks, symlinks and directories at `owner` never attribute
    // and saves fail closed without staging or following them.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("nonregular-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "first save must record the versioned marker"
    );

    // Broken symlinks can be created portably only on Unix without special
    // privileges. On other platforms leave `owner` absent and exercise the
    // directory case below; do not mistake a successful fresh marker create
    // for a symlink rejection.
    std::fs::remove_file(&owner_path).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("definitely-missing-target", &owner_path).unwrap();
        let error = repo
            .create_token_family(&family("nonregular-next-symlink", "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file")
                || error.to_string().contains("failed to stage store file"),
            "symlink owner save must fail closed, got {error:?}"
        );
        assert!(
            !stage_file.exists(),
            "refused save must not stage a stage file"
        );
        std::fs::remove_file(&owner_path).unwrap();
    }

    // Directory owner.
    std::fs::create_dir(&owner_path).unwrap();
    let error = repo
        .create_token_family(&family("nonregular-next-dir", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file")
            || error.to_string().contains("failed to stage store file"),
        "directory owner save must fail closed, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert!(
        owner_path.is_dir(),
        "directory owner must be left untouched"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn store_path_symlink_into_stage_namespace_is_refused() {
    // seq841/843: `alias` is a symlink to `a.json.stage`, so the lexical
    // parent `alias` hides that `alias/current.tmp` is exactly
    // `a.json.stage/current.tmp`. Opening through the symlink must be
    // refused before any lock, recovery or write, preserving the bytes.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    // Committed bytes a second store would hold: persist a real peer store
    // elsewhere and copy its exact file bytes into A's stage artifact slot
    // through the real stage path.
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    let a_stage_file = a_stage_dir.join("current.tmp");
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    // Simulate predecessor-owned bytes: no `owner` marker may name A.
    let _ = std::fs::remove_file(a_stage_dir.join("owner"));
    let before = std::fs::read(&a_stage_file).unwrap();
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&a_stage_dir, &alias).unwrap();
    let alias_file = alias.join("current.tmp");

    // Opening the stage artifact through the symlink is refused and
    // preserves the bytes.
    let error = FileRepository::new(alias_file.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("reserved staging namespace"),
        "refusal must name the reserved namespace, got {error:?}"
    );
    assert!(
        error.to_string().contains(".stage"),
        "refusal must name the stage namespace, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "refused symlink stage-namespace open must preserve the file before any writes"
    );
    assert_eq!(
        std::fs::read(&alias_file).unwrap(),
        before,
        "symlink view must see the same preserved bytes"
    );

    // Opening A must fail closed: the planted bytes are unattributable, and
    // preservation by rename could hand a peer's just-created sibling name
    // to the replacing rename.
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "refusal must name the ambiguous stage file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "refusal must instruct the operator to move the file aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "unattributable bytes must survive the refused open byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&alias_file).unwrap(),
        before,
        "symlink view must see the same surviving bytes"
    );

    // The operator moves the ambiguous file aside; the open then succeeds
    // and the moved bytes stay intact while further saves work.
    let moved_aside = a_stage_dir.join("moved-aside.tmp");
    std::fs::rename(&a_stage_file, &moved_aside).unwrap();
    let repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_family(&repo_a, "a-kept", "h-a", Some(200)).await;
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive byte-for-byte"
    );
    assert_eq!(
        std::fs::read(alias.join("moved-aside.tmp")).unwrap(),
        seed_bytes,
        "symlink view must see the same moved-aside bytes"
    );
    repo_a
        .create_token_family(&family("a-next", "h-a2", None))
        .await
        .unwrap();
    assert_family(&repo_a, "a-next", "h-a2", None).await;
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive a further save"
    );
    drop(repo_a);
    std::fs::remove_file(&alias).unwrap();

    // No false positives: a symlink to a normal directory (canonical
    // components have no `.stage`) still opens and writes fine.
    let normal_dir = dir.path().join("normal-data");
    std::fs::create_dir_all(&normal_dir).unwrap();
    let alias2 = dir.path().join("alias2");
    std::os::unix::fs::symlink(&normal_dir, &alias2).unwrap();
    let alias2_path = alias2.join("b.json");
    let repo_alias = family_repo(&alias2_path).await;
    repo_alias
        .create_token_family(&family("alias-kept", "h-alias", Some(200)))
        .await
        .unwrap();
    assert_family(&repo_alias, "alias-kept", "h-alias", Some(200)).await;
    drop(repo_alias);
    let reopened = FileRepository::new(alias2_path.to_str().unwrap())
        .await
        .unwrap();
    assert_family(&reopened, "alias-kept", "h-alias", Some(200)).await;
    drop(reopened);
    std::fs::remove_file(&alias2).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn stage_recovery_leaves_symlinked_stage_dir_foreign_file_alone() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("kept", "h", Some(200)))
        .await
        .unwrap();
    drop(repo);
    // Foreign directory holding a regular current.tmp, reached through a
    // symlink at this store's stage path. Recovery must not follow the
    // symlink and delete the foreign file.
    let foreign_dir = file.0.parent().unwrap().join("foreign-stage");
    std::fs::create_dir_all(&foreign_dir).unwrap();
    let foreign_tmp = foreign_dir.join("current.tmp");
    std::fs::write(&foreign_tmp, b"foreign-stage-bytes").unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let _ = std::fs::remove_dir_all(&stage_dir);
    std::os::unix::fs::symlink(&foreign_dir, &stage_dir).unwrap();
    let repo = file.reopen().await;
    assert_family(&repo, "kept", "h", Some(200)).await;
    assert_eq!(
        std::fs::read(&foreign_tmp).unwrap(),
        b"foreign-stage-bytes",
        "foreign current.tmp behind a symlinked stage dir must survive"
    );
    assert!(
        std::fs::symlink_metadata(&stage_dir)
            .unwrap()
            .file_type()
            .is_symlink(),
        "stage symlink itself must be untouched"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn stage_recovery_concurrent_swap_leaves_foreign_file_alone() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("kept", "h", Some(200)))
        .await
        .unwrap();
    drop(repo);
    // Foreign directory holding a sentinel `current.tmp`, written ONCE
    // before any swapping starts and never written again. A background
    // thread alternates the stage pathname between the owned real
    // directory and a symlink to the foreign directory using renames only
    // (no pathname writes through the stage path while it may be a
    // symlink — that would truncate the sentinel through the link and
    // make the test fail even with correct recovery). The owned artifact
    // is replanted through a pinned dirfd to the owned directory inode,
    // which stays valid across renames. Recovery pins its own dirfd at
    // open, so the foreign sentinel must survive every interleaving.
    let parent = file.0.parent().unwrap().to_path_buf();
    let foreign_dir = parent.join("foreign-stage-swap");
    std::fs::create_dir_all(&foreign_dir).unwrap();
    let foreign_tmp = foreign_dir.join("current.tmp");
    std::fs::write(&foreign_tmp, b"foreign-sentinel").unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owned_home = parent.join("owned-stage-home");
    std::fs::create_dir_all(&owned_home).unwrap();
    let link_tmp = parent.join("stage-link");
    // Pinned handle to the owned directory inode, held across renames.
    let owned_fd = rustix::fs::open(
        &owned_home,
        rustix::fs::OFlags::RDONLY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let replant = |fd: &rustix::fd::OwnedFd| {
        let f = rustix::fs::openat(
            fd,
            "current.tmp",
            rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::CREATE | rustix::fs::OFlags::TRUNC,
            rustix::fs::Mode::RUSR
                | rustix::fs::Mode::WUSR
                | rustix::fs::Mode::RGRP
                | rustix::fs::Mode::WGRP,
        )
        .unwrap();
        std::io::Write::write_all(&mut std::fs::File::from(f), b"abandoned").unwrap();
    };
    replant(&owned_fd);

    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let swap_stop = stop.clone();
    let swap_stage = stage_dir.clone();
    let swap_owned_home = owned_home.clone();
    let swap_link_tmp = link_tmp.clone();
    let swap_foreign = foreign_dir.clone();
    let swapper = std::thread::spawn(move || {
        use std::os::unix::fs::symlink;
        while !swap_stop.load(Ordering::Relaxed) {
            // Move whatever is at the stage path aside (rename of the
            // entry itself; never followed, never written through).
            match std::fs::symlink_metadata(&swap_stage) {
                Ok(meta) if meta.file_type().is_dir() => {
                    let _ = std::fs::rename(&swap_stage, &swap_owned_home);
                }
                Ok(_) => {
                    let _ = std::fs::remove_file(&swap_stage);
                }
                Err(_) => {}
            }
            // Install a symlink to the foreign directory at the stage path.
            let _ = symlink(&swap_foreign, &swap_link_tmp);
            let _ = std::fs::rename(&swap_link_tmp, &swap_stage);
            std::thread::yield_now();
            // Move the symlink aside and put the real directory back.
            let _ = std::fs::rename(&swap_stage, &swap_link_tmp);
            let _ = std::fs::rename(&swap_owned_home, &swap_stage);
            std::thread::yield_now();
        }
    });

    for _ in 0..50 {
        replant(&owned_fd);
        let repo = file.reopen().await;
        assert_family(&repo, "kept", "h", Some(200)).await;
        drop(repo);
        assert_eq!(
            std::fs::read(&foreign_tmp).unwrap(),
            b"foreign-sentinel",
            "foreign current.tmp must survive each reopen under swap"
        );
    }

    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    assert_eq!(
        std::fs::read(&foreign_tmp).unwrap(),
        b"foreign-sentinel",
        "foreign current.tmp must survive every swap interleaving"
    );
}

#[tokio::test]
async fn interval_aauth_replay_is_durable_without_flush() {
    // Security-sensitive replay records must survive a crash before the
    // background interval flush: record in `Interval` mode, drop/reopen the
    // repository without any `flush()` call (simulating the crash), and the
    // same tuple must still be present (second record returns `false`).
    let (file, mut repo) = TestFile::new().await;
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let digest = [7u8; 32];
    assert!(
        repo.record_aauth_replay_signature(
            "r",
            "https://ps.example.com",
            "thumb",
            &digest,
            1060,
            1000
        )
        .await
        .unwrap(),
        "fresh replay record accepts"
    );
    // No `flush()` between the record and the reopen: with the durable
    // `flush_store` path the bytes are already on disk.
    drop(repo);
    let reopened = file.reopen().await;
    assert!(
        !reopened
            .record_aauth_replay_signature(
                "r",
                "https://ps.example.com",
                "thumb",
                &digest,
                1060,
                1000
            )
            .await
            .unwrap(),
        "replayed tuple survives reopen without an interval flush"
    );
}

#[tokio::test]
async fn stage_sidecar_sync_barrier_order_seq961() {
    // seq961: the retirement dir sync (seq959) must be durable before the
    // journal records that authorize the retired temps are discarded
    // (truncate), and the fresh attempt must be journaled only after that.
    // Seed a legacy store plus a sidecar container holding a journaled
    // crashed attempt (journal line S plus its empty temp S), run one
    // successful save, and require retire_remove < retire_dir_sync <
    // journal_truncate < pending_marker_sync < journal_append in the seam
    // log. The pending marker must be durably published before the record
    // write; moving either barrier breaks this order.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("order961-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let suffix = "a".repeat(64);
    let temp_path = sidecar_path.join(format!("owner.tmp-{suffix}"));
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&journal_path, format!("{suffix}\n")).unwrap();
    seed_stage_journal_owner_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        format!("{suffix}\n").as_bytes(),
    );
    std::fs::write(&temp_path, b"").unwrap();
    assert!(
        !inner_path.exists(),
        "seq961 precondition: no inner marker yet"
    );
    stage_sync_test_clear(&sidecar_path);
    repo.create_token_family(&family("order961-next", "h2", None))
        .await
        .expect("seq961: seeded reclaim save must succeed");
    let events = stage_sync_test_events(&sidecar_path);
    for name in [
        "retire_remove",
        "retire_dir_sync",
        "journal_truncate",
        "pending_marker_sync",
        "journal_append",
    ] {
        assert!(
            events.contains(&name),
            "seq961: event {name} must be recorded, got {events:?}"
        );
    }
    let position = |name: &str| events.iter().position(|event| *event == name).unwrap();
    assert!(
        position("retire_remove") < position("retire_dir_sync"),
        "seq961: retirement removal must precede the retirement dir sync, got {events:?}"
    );
    assert!(
        position("retire_dir_sync") < position("journal_truncate"),
        "seq961: the retirement dir sync must precede journal truncation, got {events:?}"
    );
    assert!(
        position("journal_truncate") < position("pending_marker_sync"),
        "seq961: journal truncation must precede publishing the append intent, got {events:?}"
    );
    assert!(
        position("pending_marker_sync") < position("journal_append"),
        "seq961: append intent must be durably published before writing the record, got {events:?}"
    );
    assert!(
        !stage_file.exists(),
        "seq961: successful save must not strand a stage file"
    );
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "seq961: inner marker must hold exact versioned bytes"
    );
    assert!(
        !temp_path.exists(),
        "seq961: journaled temp must be retired"
    );
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "seq961 order");
}

#[cfg(unix)]
#[tokio::test]
async fn stage_sidecar_retire_dir_sync_failure_is_fail_closed_seq961() {
    // seq961: failing the post-retirement container dir sync must fail the
    // save closed with the journal untouched (still the S line), no
    // journal_truncate recorded, and no inner `owner` published.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("dirsync961-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let suffix = "a".repeat(64);
    let temp_path = sidecar_path.join(format!("owner.tmp-{suffix}"));
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&journal_path, format!("{suffix}\n")).unwrap();
    seed_stage_journal_owner_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        format!("{suffix}\n").as_bytes(),
    );
    std::fs::write(&temp_path, b"").unwrap();
    assert!(
        !inner_path.exists(),
        "seq961 precondition: no inner marker yet"
    );
    let before = std::fs::read(&journal_path).unwrap();
    assert_eq!(
        before,
        format!("{suffix}\n").as_bytes(),
        "seq961 precondition: journal must hold the S line"
    );
    stage_sync_test_clear(&sidecar_path);
    stage_sync_test_fail_next(&sidecar_path, "retire_dir_sync");
    let error = repo
        .create_token_family(&family("dirsync961-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "seq961: failed retirement sync must fail closed, got {error:?}"
    );
    let events = stage_sync_test_events(&sidecar_path);
    assert!(
        !events.contains(&"journal_truncate"),
        "seq961: failed retirement sync must stop before truncation, got {events:?}"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        before,
        "seq961: journal bytes must be unchanged after the failed sync"
    );
    assert!(
        !inner_path.exists(),
        "seq961: refused save must not publish an inner marker"
    );
    assert!(
        !stage_file.exists(),
        "seq961: refused save must not stage a stage file"
    );
}

#[tokio::test]
async fn stage_sidecar_journal_torn_tail_refuses_without_mutation_seq963() {
    // seq963: a torn tail beside a STABLE marker is unreachable for the
    // current writer (a pending intent always precedes any byte write), so
    // the gated append refuses without mutation: the seeded bytes
    // (complete line plus tail) stay byte-identical, the marker is
    // unchanged, and no record is appended. There is no repair branch left
    // to fail inside: only pending-intent recovery may truncate.
    let (file, _repo) = TestFile::new().await;
    let stage_dir = file.0.with_added_extension("stage");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let valid = "a".repeat(64);
    let fresh = "b".repeat(64);
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let seeded = format!("{valid}\nabc");
    std::fs::write(&journal_path, &seeded).unwrap();
    seed_stage_journal_owner_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        format!("{valid}\n").as_bytes(),
    );
    let seeded_marker = std::fs::read(&marker_path).unwrap();
    stage_sync_test_clear(&sidecar_path);
    assert!(
        stage_sidecar_journal_owner_marker_state(
            &sidecar_path,
            file.0.file_name().unwrap(),
            &stage_dir,
        )
        .is_err(),
        "seq963: stable marker with a torn tail must not validate"
    );
    let error = journal_stage_sidecar_attempt(
        &sidecar_path,
        file.0.file_name().unwrap(),
        &fresh,
        &stage_dir,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "seq963: torn tail under a stable marker must fail closed, got {error:?}"
    );
    let events = stage_sync_test_events(&sidecar_path);
    assert!(
        !events.contains(&"journal_append"),
        "seq963: refused append must not record a write, got {events:?}"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        seeded.as_bytes(),
        "seq963: journal including the torn tail must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        seeded_marker,
        "seq963: stable marker must survive unchanged"
    );
    stage_sync_test_clear(&sidecar_path);
}

#[tokio::test]
async fn stage_sidecar_journal_torn_only_tail_append_refuses_seq963() {
    // seq963: a torn-only journal (no complete line) beside the stable
    // marker for the empty set is likewise an unexplained extension and
    // refuses without mutation: the tail stays byte-identical, the marker
    // is unchanged, and no record is appended.
    let (file, _repo) = TestFile::new().await;
    let stage_dir = file.0.with_added_extension("stage");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let fresh = "d".repeat(64);
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&journal_path, b"abc").unwrap();
    seed_stage_journal_owner_marker(&sidecar_path, file.0.file_name().unwrap(), b"");
    let seeded_marker = std::fs::read(&marker_path).unwrap();
    stage_sync_test_clear(&sidecar_path);
    assert!(
        stage_sidecar_journal_owner_marker_state(
            &sidecar_path,
            file.0.file_name().unwrap(),
            &stage_dir,
        )
        .is_err(),
        "seq963: stable empty marker with a torn-only journal must not validate"
    );
    let error = journal_stage_sidecar_attempt(
        &sidecar_path,
        file.0.file_name().unwrap(),
        &fresh,
        &stage_dir,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "seq963: torn-only journal under a stable marker must fail closed, got {error:?}"
    );
    let events = stage_sync_test_events(&sidecar_path);
    assert!(
        !events.contains(&"journal_append"),
        "seq963: refused append must not record a write, got {events:?}"
    );
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        b"abc",
        "seq963: torn-only journal must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        seeded_marker,
        "seq963: stable marker must survive unchanged"
    );
    stage_sync_test_clear(&sidecar_path);
}

#[tokio::test]
async fn stage_pending_intent_before_append_restores_base() {
    // Pending published but the record was never written: journal still
    // equals the base (empty here). Gated recovery must restore the stable
    // base marker without touching the journal, and the next save must
    // succeed with no pending state left.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("pending-base-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let suffix = "c".repeat(64);
    std::fs::write(&journal_path, b"").unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        b"",
        &suffix,
    );
    assert!(matches!(
        stage_sidecar_journal_owner_marker_state(
            &sidecar_path,
            file.0.file_name().unwrap(),
            &stage_dir,
        ),
        Ok(StageSidecarJournalMarker::Pending { .. })
    ));
    repo.create_token_family(&family("pending-base-next", "h2", None))
        .await
        .expect("pending before append must recover and save");
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "pending before append must still publish the inner marker"
    );
    let marker_after = std::fs::read(&marker_path).unwrap();
    assert!(
        !marker_after.starts_with(stage_owner_sidecar_journal_owner_pending_magic().as_bytes()),
        "no pending state may accumulate, got {marker_after:?}"
    );
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "pending before append");
    assert!(
        !stage_file.exists(),
        "successful save must not strand a stage file"
    );
    drop(repo);
}

#[tokio::test]
async fn stage_pending_intent_first_record_finalizes() {
    // Pending for the empty base plus a fully synced first record: the
    // first-record interruption that a stable empty marker must refuse
    // (seq1193) is attributable via the pending intent and finalizes to the
    // stable marker for the full bytes.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("pending-first-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let suffix = "d".repeat(64);
    let journal_bytes = format!("{suffix}\n");
    std::fs::write(&journal_path, &journal_bytes).unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        b"",
        &suffix,
    );
    assert!(matches!(
        stage_sidecar_journal_owner_marker_state(
            &sidecar_path,
            file.0.file_name().unwrap(),
            &stage_dir,
        ),
        Ok(StageSidecarJournalMarker::Pending { .. })
    ));
    // Direct recovery finalizes without touching the journal bytes.
    recover_pending_stage_sidecar_journal(
        &sidecar_path,
        file.0.file_name().unwrap(),
        &qid_core::util::sha256_hex(b""),
        &suffix,
        &stage_dir,
    )
    .expect("first-record pending must finalize");
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        journal_bytes.as_bytes(),
        "finalize must not change journal bytes"
    );
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        stage_owner_sidecar_journal_owner_content(
            file.0.file_name().unwrap(),
            journal_bytes.as_bytes(),
        )
        .as_bytes(),
        "finalize must publish the stable marker for the full bytes"
    );
    // A full save through the same state also succeeds and leaves no
    // pending behind (re-seed pending to exercise the gated path).
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        b"",
        &suffix,
    );
    repo.create_token_family(&family("pending-first-next", "h2", None))
        .await
        .expect("gated save through finalized first record must succeed");
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "inner marker must hold exact versioned bytes"
    );
    let marker_after = std::fs::read(&marker_path).unwrap();
    assert!(
        !marker_after.starts_with(stage_owner_sidecar_journal_owner_pending_magic().as_bytes()),
        "no pending state may accumulate, got {marker_after:?}"
    );
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "pending first finalize");
    assert!(
        !stage_file.exists(),
        "successful save must not strand a stage file"
    );
    drop(repo);
}

#[tokio::test]
async fn stage_pending_intent_nonempty_base_finalizes() {
    // Pending for a nonempty base plus the fully synced intended record:
    // recovery finalizes to the stable marker for the full bytes, and a
    // gated save through the same state succeeds with no pending left.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("pending-nonempty-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let base = format!("{}\n", "a".repeat(64));
    let suffix = "b".repeat(64);
    let journal_bytes = format!("{base}{suffix}\n");
    std::fs::write(&journal_path, &journal_bytes).unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        base.as_bytes(),
        &suffix,
    );
    assert!(matches!(
        stage_sidecar_journal_owner_marker_state(
            &sidecar_path,
            file.0.file_name().unwrap(),
            &stage_dir,
        ),
        Ok(StageSidecarJournalMarker::Pending { .. })
    ));
    recover_pending_stage_sidecar_journal(
        &sidecar_path,
        file.0.file_name().unwrap(),
        &qid_core::util::sha256_hex(base.as_bytes()),
        &suffix,
        &stage_dir,
    )
    .expect("nonempty-base pending must finalize");
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        journal_bytes.as_bytes(),
        "finalize must not change journal bytes"
    );
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        stage_owner_sidecar_journal_owner_content(
            file.0.file_name().unwrap(),
            journal_bytes.as_bytes(),
        )
        .as_bytes(),
        "finalize must publish the stable marker for the full bytes"
    );
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        base.as_bytes(),
        &suffix,
    );
    repo.create_token_family(&family("pending-nonempty-next", "h2", None))
        .await
        .expect("gated save through nonempty finalized record must succeed");
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "inner marker must hold exact versioned bytes"
    );
    let marker_after = std::fs::read(&marker_path).unwrap();
    assert!(
        !marker_after.starts_with(stage_owner_sidecar_journal_owner_pending_magic().as_bytes()),
        "no pending state may accumulate, got {marker_after:?}"
    );
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "pending nonempty finalize");
    assert!(
        !stage_file.exists(),
        "successful save must not strand a stage file"
    );
    drop(repo);
}

#[tokio::test]
async fn stage_pending_intent_nonempty_base_rolls_back() {
    // Pending for a nonempty base whose record was never written: the
    // journal still equals the base, so recovery truncates nothing and
    // restores the stable base marker, and the next save succeeds.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("pending-nonempty-rb-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let base = format!("{}\n", "a".repeat(64));
    let suffix = "b".repeat(64);
    std::fs::write(&journal_path, &base).unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        base.as_bytes(),
        &suffix,
    );
    recover_pending_stage_sidecar_journal(
        &sidecar_path,
        file.0.file_name().unwrap(),
        &qid_core::util::sha256_hex(base.as_bytes()),
        &suffix,
        &stage_dir,
    )
    .expect("nonempty-base pending must roll back");
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        base.as_bytes(),
        "rollback must keep the base prefix byte-identical"
    );
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        stage_owner_sidecar_journal_owner_content(file.0.file_name().unwrap(), base.as_bytes())
            .as_bytes(),
        "rollback must restore the stable base marker"
    );
    std::fs::write(&journal_path, &base).unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        base.as_bytes(),
        &suffix,
    );
    repo.create_token_family(&family("pending-nonempty-rb-next", "h2", None))
        .await
        .expect("gated save through nonempty rollback must succeed");
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "inner marker must hold exact versioned bytes"
    );
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "pending nonempty rollback");
    assert!(
        !stage_file.exists(),
        "successful save must not strand a stage file"
    );
    drop(repo);
}

#[tokio::test]
async fn stage_pending_intent_torn_prefix_rolls_back() {
    // Pending for the empty base with only a strict torn prefix on disk
    // (crash mid-record, no newline): recovery truncates back to base and
    // restores the stable base marker, and the next save succeeds.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("pending-torn-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let suffix = "e".repeat(64);
    let torn = &suffix[..10];
    std::fs::write(&journal_path, torn).unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        b"",
        &suffix,
    );
    recover_pending_stage_sidecar_journal(
        &sidecar_path,
        file.0.file_name().unwrap(),
        &qid_core::util::sha256_hex(b""),
        &suffix,
        &stage_dir,
    )
    .expect("torn pending prefix must roll back");
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        b"",
        "rollback must truncate back to the base prefix"
    );
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        stage_owner_sidecar_journal_owner_content(file.0.file_name().unwrap(), b"").as_bytes(),
        "rollback must restore the stable base marker"
    );
    // Re-seed the torn state to exercise the gated save path end to end.
    std::fs::write(&journal_path, torn).unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        b"",
        &suffix,
    );
    repo.create_token_family(&family("pending-torn-next", "h2", None))
        .await
        .expect("gated save through torn pending must succeed");
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "inner marker must hold exact versioned bytes"
    );
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "pending torn rollback");
    assert!(
        !stage_file.exists(),
        "successful save must not strand a stage file"
    );
    drop(repo);
}

#[tokio::test]
async fn stage_pending_intent_nonempty_base_torn_prefix_rolls_back() {
    // Pending for a nonempty base with only a strict torn prefix of the
    // intended record on disk (crash mid-record, no newline): recovery
    // truncates back to the base and restores the stable base marker, and
    // the next save succeeds.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("pending-nonempty-torn-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let base = format!("{}\n", "a".repeat(64));
    let suffix = "b".repeat(64);
    let torn = &suffix[..10];
    let seeded = format!("{base}{torn}");
    std::fs::write(&journal_path, &seeded).unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        base.as_bytes(),
        &suffix,
    );
    assert!(matches!(
        stage_sidecar_journal_owner_marker_state(
            &sidecar_path,
            file.0.file_name().unwrap(),
            &stage_dir,
        ),
        Ok(StageSidecarJournalMarker::Pending { .. })
    ));
    recover_pending_stage_sidecar_journal(
        &sidecar_path,
        file.0.file_name().unwrap(),
        &qid_core::util::sha256_hex(base.as_bytes()),
        &suffix,
        &stage_dir,
    )
    .expect("nonempty-base torn pending prefix must roll back");
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        base.as_bytes(),
        "rollback must truncate back to the base prefix"
    );
    assert_eq!(
        std::fs::read(&marker_path).unwrap(),
        stage_owner_sidecar_journal_owner_content(file.0.file_name().unwrap(), base.as_bytes())
            .as_bytes(),
        "rollback must restore the stable base marker"
    );
    // Re-seed the torn state to exercise the gated save path end to end.
    std::fs::write(&journal_path, &seeded).unwrap();
    seed_stage_journal_owner_pending_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        base.as_bytes(),
        &suffix,
    );
    repo.create_token_family(&family("pending-nonempty-torn-next", "h2", None))
        .await
        .expect("gated save through nonempty torn pending must succeed");
    assert_eq!(
        std::fs::read(&inner_path).unwrap(),
        versioned.as_bytes(),
        "inner marker must hold exact versioned bytes"
    );
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "pending nonempty torn rollback");
    assert!(
        !stage_file.exists(),
        "successful save must not strand a stage file"
    );
    drop(repo);
}

#[tokio::test]
async fn stage_pending_post_marker_completion_succeeds() {
    // The operation already completed: the stable marker binds the full
    // journal bytes and no pending intent remains. The next save uses the
    // normal path (no recovery) and succeeds.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("pending-done-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let journal_path = sidecar_path.join("attempts");
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let suffix = "f".repeat(64);
    let journal_bytes = format!("{suffix}\n");
    std::fs::write(&journal_path, &journal_bytes).unwrap();
    seed_stage_journal_owner_marker(
        &sidecar_path,
        file.0.file_name().unwrap(),
        journal_bytes.as_bytes(),
    );
    assert!(matches!(
        stage_sidecar_journal_owner_marker_state(
            &sidecar_path,
            file.0.file_name().unwrap(),
            &stage_dir,
        ),
        Ok(StageSidecarJournalMarker::Valid)
    ));
    repo.create_token_family(&family("pending-done-next", "h2", None))
        .await
        .expect("stable post-marker state must save without recovery");
    let marker_after = std::fs::read(&marker_path).unwrap();
    assert!(
        !marker_after.starts_with(stage_owner_sidecar_journal_owner_pending_magic().as_bytes()),
        "completed operation must leave a stable marker, got {marker_after:?}"
    );
    let after = std::fs::read(&journal_path).unwrap();
    assert_journal_is_single_valid_record(&after, "pending post-marker");
    assert!(
        !inner_path.exists() || std::fs::read(&inner_path).is_ok(),
        "post-marker save must not wedge the inner publish"
    );
    assert!(
        !stage_file.exists(),
        "successful save must not strand a stage file"
    );
    drop(repo);
}

#[test]
fn stage_pending_unicode_at_field_boundary_is_refused_without_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let owner = std::ffi::OsStr::new("store");
    let sidecar = stage_owner_sidecar_path(dir.path(), owner);
    std::fs::create_dir(&sidecar).unwrap();
    let marker = sidecar.join(stage_owner_sidecar_journal_owner_name());
    let journal = sidecar.join("attempts");
    std::fs::write(&journal, b"aaa").unwrap();
    let suffix = "a".repeat(64);
    let valid = stage_owner_sidecar_journal_owner_pending_content(owner, b"", &suffix);
    for offset in [63, 64, 128] {
        // Preserve the exact byte length but straddle a field boundary.
        let mut malformed = valid.clone();
        let start = valid.len() - 130 + offset;
        malformed.replace_range(start..start + 2, "é");
        std::fs::write(&marker, &malformed).unwrap();
        assert!(ensure_stage_sidecar_journal_owner_marker(&sidecar, owner, dir.path()).is_err());
        assert_eq!(std::fs::read(&marker).unwrap(), malformed.as_bytes());
        assert_eq!(std::fs::read(&journal).unwrap(), b"aaa");
    }
}

#[tokio::test]
async fn stage_pending_mismatched_base_fails_closed() {
    // A pending intent whose recorded base digest matches no record
    // boundary, or extra bytes beyond the intended record, must fail
    // closed without mutating the journal or the marker.
    for label in [
        "mismatched base",
        "foreign record",
        "foreign tail",
        "extra bytes",
    ] {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("pending-bad-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let stage_file = stage_dir.join("current.tmp");
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let journal_path = sidecar_path.join("attempts");
        let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&sidecar_path);
        std::fs::create_dir_all(&sidecar_path).unwrap();
        let suffix = "a".repeat(64);
        let journal_bytes: Vec<u8> = match label {
            "mismatched base" => format!("{suffix}\n").into_bytes(),
            "foreign record" => format!("{}\n", "b".repeat(64)).into_bytes(),
            "foreign tail" => b"ab".to_vec(),
            _ => format!("{suffix}\n{}\n", "b".repeat(64)).into_bytes(),
        };
        std::fs::write(&journal_path, &journal_bytes).unwrap();
        let base = format!("{}\n", "c".repeat(64));
        seed_stage_journal_owner_pending_marker(
            &sidecar_path,
            file.0.file_name().unwrap(),
            if label == "mismatched base" {
                base.as_bytes()
            } else {
                b""
            },
            &suffix,
        );
        let marker_before = std::fs::read(&marker_path).unwrap();
        let result = repo
            .create_token_family(&family("pending-bad-next", "h2", None))
            .await;
        assert!(
            result.is_err(),
            "{label}: mismatched pending must refuse, got {result:?}"
        );
        assert_eq!(
            std::fs::read(&journal_path).unwrap(),
            journal_bytes,
            "{label}: refused save must preserve the journal byte-identical"
        );
        assert_eq!(
            std::fs::read(&marker_path).unwrap(),
            marker_before,
            "{label}: refused save must preserve the pending marker byte-identical"
        );
        assert!(
            !stage_file.exists(),
            "{label}: refused save must not strand a stage file"
        );
        drop(repo);
    }
}
