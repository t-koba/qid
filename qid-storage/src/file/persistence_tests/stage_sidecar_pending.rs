use super::super::*;
use super::support::*;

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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
