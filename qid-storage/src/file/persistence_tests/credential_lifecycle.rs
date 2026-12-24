use super::super::*;
use super::support::*;
use tokio::sync::oneshot;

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
    repo.create_session(&Session {
        id: "session".into(),
        realm_id: "test".into(),
        user_id: "user".into(),
        auth_time: 100,
        acr: None,
        amr: vec!["pwd".into()],
        idle_expires_at: 300,
        absolute_expires_at: 400,
        revoked: false,
        created_at: 100,
        cnf: None,
    })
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
    assert_eq!(
        repo.get_session("session").await.unwrap().unwrap().revoked,
        consumed_at.is_some()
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
    current_store_document(&*repo.store.read().await)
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
            expected["store"]["password_reset_tokens"][&token.id] =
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
        let tentative = decode_current_store_bytes(
            &tokio::fs::read(file.0.with_added_extension("stage").join("current.tmp"))
                .await
                .unwrap(),
        );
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
            let disk = decode_current_store_bytes(&after);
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
