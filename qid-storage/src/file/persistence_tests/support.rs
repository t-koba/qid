use super::super::*;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use tokio::sync::oneshot;

pub(crate) fn seed_stage_journal_owner_marker(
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

pub(crate) fn seed_stage_journal_owner_legacy_marker(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
) {
    std::fs::write(
        sidecar_path.join(stage_owner_sidecar_journal_owner_name()),
        stage_owner_sidecar_journal_owner_legacy_content(expected_owner).as_bytes(),
    )
    .unwrap();
}

pub(crate) fn seed_stage_journal_owner_pending_marker(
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

pub(crate) fn stage_paths(file: &std::path::Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let stage_dir = file.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.file_name().unwrap());
    (stage_dir, owner_path, stage_file, sidecar_path)
}

// Consumed once at the configured persistence stage. No global failpoint or
// scheduling sleeps: each test controls exactly one pause and optional failure.
#[derive(Debug)]
pub(crate) struct FlushHook {
    pub(crate) fail: bool,
    pub(crate) after_rename: bool,
    pub(crate) entered: oneshot::Sender<()>,
    pub(crate) resume: oneshot::Receiver<()>,
}

impl FlushHook {
    pub(crate) async fn run(self) -> QidResult<()> {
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

pub(crate) fn fail_next_flush(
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

pub(crate) fn fail_after_rename(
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

pub(crate) fn pause_after_rename(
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
    pub(crate) async fn run_write_hook(&self, after_rename: bool) -> QidResult<()> {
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

pub(crate) fn pause_next_write(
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
pub(crate) struct RotationHook {
    entered: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

impl RotationHook {
    pub(crate) async fn run(self) {
        self.entered.send(()).unwrap();
        self.resume.await.unwrap();
    }
}

pub(crate) fn pause_next_rotation(
    repo: &FileRepository,
) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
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
pub(crate) async fn assert_pending<F: Future>(mut future: Pin<&mut F>) {
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

pub(crate) async fn complete<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("persistence operation deadlocked")
}

pub(crate) struct TestFile(pub(crate) PathBuf);

// Install the registration in memory so the first persistence operation
// remains the family write under test.
pub(crate) async fn family_repo(path: &std::path::Path) -> FileRepository {
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.store.write().await.clients.insert(
        "client".into(),
        qid_core::test_helpers::sample_cross_realm_client("client", "test", "client"),
    );
    repo
}
impl TestFile {
    pub(crate) async fn new() -> (Self, FileRepository) {
        let dir = std::env::temp_dir().join(format!("qid_rotation_{}", ulid::Ulid::new()));
        let file = Self(dir.join("store.json"));
        let repo = family_repo(&file.0).await;
        (file, repo)
    }

    pub(crate) async fn reopen(&self) -> FileRepository {
        FileRepository::new(self.0.to_str().unwrap()).await.unwrap()
    }
}

impl Drop for TestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

pub(crate) fn family(id: &str, hash: &str, deadline: Option<u64>) -> TokenFamily {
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

pub(crate) async fn assert_family(
    repo: &FileRepository,
    id: &str,
    hash: &str,
    deadline: Option<u64>,
) {
    let family = repo.get_token_family(id).await.unwrap().unwrap();
    assert_eq!(family.current_refresh_hash, hash);
    assert_eq!(family.refresh_expires_at, deadline);
}

/// Assert the seq957 journal invariant: exactly one complete valid record
/// (64 lowercase hex chars plus `'\n'`, 65 bytes total), no torn tail and no
/// accumulation.
pub(crate) fn assert_journal_is_single_valid_record(journal: &[u8], context: &str) {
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
