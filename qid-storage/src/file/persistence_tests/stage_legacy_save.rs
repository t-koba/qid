use super::super::*;
use super::support::*;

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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
        let (stage_dir, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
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
