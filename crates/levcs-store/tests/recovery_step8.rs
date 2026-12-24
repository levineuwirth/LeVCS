// SPDX-FileCopyrightText: 2026 Levi Neuwirth
// SPDX-License-Identifier: Apache-2.0

#![cfg(all(feature = "store-internals", feature = "failpoints"))]

use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use levcs_store::drive::{faults, ShardDrive};
use levcs_store::format::{Manifest, TailRange, JOURNAL_HEADER_LEN};
use levcs_store::journal::Journal;
use levcs_store::segment::{self, RootLayout};
use levcs_store::{DurabilityCounters, NamespaceId};

fn append(drive: &mut ShardDrive, repo_sequence: u64) {
    let frame = drive
        .build_frame(
            NamespaceId([0xA5; 32]),
            repo_sequence,
            vec![repo_sequence as u8; 64],
        )
        .expect("build frame");
    drive
        .append_group_and_fence(&[frame])
        .expect("append and fence");
}

fn only_active_journal(active: &Path) -> PathBuf {
    let mut journals: Vec<PathBuf> = std::fs::read_dir(active)
        .expect("list active")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "journal")
        })
        .collect();
    assert_eq!(
        journals.len(),
        1,
        "write readiness requires one active journal"
    );
    journals.pop().expect("one journal")
}

#[test]
fn nonempty_recovery_preserves_evidence_seals_the_exact_prefix_and_opens_fresh() {
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    let (root_uuid, original_path, original_bytes) = {
        let mut drive = ShardDrive::create(dir.path(), 0, 1).expect("create");
        append(&mut drive, 0);
        append(&mut drive, 1);
        let path = drive.journal_path().to_path_buf();
        (
            drive.root_uuid(),
            path.clone(),
            std::fs::read(path).expect("read crash image"),
        )
    };

    let recovered =
        ShardDrive::reopen_through_recovery(dir.path(), 0).expect("recover nonempty journal");
    assert!(recovered.report.ready);
    assert_eq!(recovered.adopted_shard_sequences, vec![0, 1]);
    let evidence = recovered
        .report
        .preserved_journal
        .as_ref()
        .expect("recovery must retain the original inode");
    assert_eq!(
        std::fs::read(evidence).expect("read evidence"),
        original_bytes,
        "recovery may not truncate or rewrite the crash image"
    );
    assert!(
        !original_path.exists(),
        "the old active name must be retired"
    );

    let paths = RootLayout::new(dir.path()).shard(0);
    let fresh = only_active_journal(&paths.active());
    assert_ne!(fresh, original_path);
    let counters = Arc::new(DurabilityCounters::default());
    let (journal, scan) = Journal::open(&fresh, &root_uuid, counters).expect("open fresh");
    assert!(scan.frames.is_empty());
    assert_eq!(scan.stop_offset, JOURNAL_HEADER_LEN as u64);
    assert_eq!(journal.next_shard_sequence(), 2);
    assert!(
        std::fs::read_dir(paths.segments())
            .expect("segments")
            .all(|entry| !entry
                .expect("entry")
                .path()
                .extension()
                .is_some_and(|extension| extension == "prefix")),
        "a successful recovery may not leak a construction prefix"
    );

    let manifest_generation = recovered.recovered.manifest_generation;
    drop(recovered);
    let second =
        ShardDrive::reopen_through_recovery(dir.path(), 0).expect("idempotent re-recovery");
    assert_eq!(second.recovered.manifest_generation, manifest_generation);
    assert!(second.report.preserved_journal.is_none());
    assert_eq!(only_active_journal(&paths.active()), fresh);
}

#[test]
fn torn_first_frame_is_quarantined_and_replaced_without_an_empty_segment() {
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    let (root_uuid, original_path, original_bytes) = {
        let mut drive = ShardDrive::create(dir.path(), 0, 1).expect("create");
        let frame = drive
            .build_frame(NamespaceId([0xB6; 32]), 0, vec![0x7E; 256])
            .expect("build");
        let encoded = frame.encode().expect("encode");
        let path = drive.journal_path().to_path_buf();
        let file = OpenOptions::new().write(true).open(&path).expect("open");
        file.write_at(&encoded[..encoded.len() / 2], JOURNAL_HEADER_LEN as u64)
            .expect("write torn first frame");
        file.sync_data().expect("fence torn bytes");
        (
            drive.root_uuid(),
            path.clone(),
            std::fs::read(path).expect("read crash image"),
        )
    };

    let recovered =
        ShardDrive::reopen_through_recovery(dir.path(), 0).expect("recover torn first frame");
    assert!(recovered.report.ready);
    assert!(recovered.adopted_shard_sequences.is_empty());
    assert!(recovered.report.quarantined_bytes > 0);
    let evidence = recovered
        .report
        .preserved_journal
        .as_ref()
        .expect("damaged zero-frame journal must be retained");
    assert_eq!(std::fs::read(evidence).expect("evidence"), original_bytes);
    assert_ne!(
        std::fs::read(&original_path).expect("fresh journal at reused sequence name"),
        original_bytes,
        "the sequence-zero pathname may be reused, but it must name a fresh inode"
    );

    let paths = RootLayout::new(dir.path()).shard(0);
    assert!(
        std::fs::read_dir(paths.segments())
            .expect("segments")
            .all(|entry| entry
                .expect("entry")
                .path()
                .extension()
                .and_then(|extension| extension.to_str())
                != Some("seg")),
        "an empty validated prefix is not a segment"
    );
    let fresh = only_active_journal(&paths.active());
    let counters = Arc::new(DurabilityCounters::default());
    let (journal, scan) = Journal::open(&fresh, &root_uuid, counters).expect("open fresh");
    assert!(scan.frames.is_empty());
    assert_eq!(journal.next_shard_sequence(), 0);
}

/// A journal with no complete frame whose first slot reads as zeros, and a
/// complete frame `gap` bytes further on: scope 3.8 step 6's image, frame k
/// lost and frame k+1 whole, with k the first frame. Returns the root uuid,
/// the journal's path and its bytes.
fn empty_journal_with_a_frame_past_a_gap(dir: &Path, gap: u64) -> ([u8; 16], PathBuf, Vec<u8>) {
    let mut drive = ShardDrive::create(dir, 0, 1).expect("create");
    let frame = drive
        .build_frame(NamespaceId([0xC7; 32]), 0, vec![0x5D; 256])
        .expect("build");
    let encoded = frame.encode().expect("encode");
    let path = drive.journal_path().to_path_buf();
    let file = OpenOptions::new().write(true).open(&path).expect("open");
    file.write_at(&encoded, JOURNAL_HEADER_LEN as u64 + gap)
        .expect("write the frame past the gap");
    file.sync_data().expect("fence it");
    (
        drive.root_uuid(),
        path.clone(),
        std::fs::read(path).expect("read crash image"),
    )
}

fn assert_replaced_by_a_fresh_empty_journal(
    dir: &Path,
    root_uuid: &[u8; 16],
    original_path: &Path,
    original_bytes: &[u8],
    recovered: &levcs_store::drive::DriveRecovery,
) {
    assert!(recovered.report.ready);
    assert!(recovered.adopted_shard_sequences.is_empty());
    let evidence = recovered
        .report
        .preserved_journal
        .as_ref()
        .expect("a journal with content in its tail is evidence, and is not kept as the tail");
    assert_eq!(std::fs::read(evidence).expect("evidence"), original_bytes);
    let fresh = only_active_journal(&RootLayout::new(dir).shard(0).active());
    assert_ne!(
        std::fs::read(&fresh).expect("fresh journal"),
        original_bytes,
        "the active journal must be a fresh one: {} still holds the old tail",
        original_path.display()
    );
    let (_, scan) = Journal::open(&fresh, root_uuid, Arc::new(DurabilityCounters::default()))
        .expect("open fresh");
    assert!(scan.frames.is_empty());
}

/// The quarantine record holds at most the first mebibyte of a discarded
/// tail, and recovery judged a tail clean when no record was written. A lost
/// frame longer than that, read back as zeros, hid everything after it: the
/// journal was kept, and the frame beyond the gap stayed where a later
/// append could make the scan reach it.
#[test]
fn content_beyond_the_quarantine_window_still_replaces_a_zero_frame_journal() {
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    let (root_uuid, path, bytes) = empty_journal_with_a_frame_past_a_gap(dir.path(), 2 << 20);

    let recovered = ShardDrive::reopen_through_recovery(dir.path(), 0).expect("recover");
    assert_replaced_by_a_fresh_empty_journal(dir.path(), &root_uuid, &path, &bytes, &recovered);
}

/// A quarantine record is never overwritten, so a recovery that finds one
/// under the name it would write writes nothing. That is the image an
/// earlier recovery leaves when it fails between recording the tail and
/// retiring the journal, and "nothing written" was read as "nothing there".
#[test]
fn an_existing_quarantine_record_does_not_make_a_damaged_tail_clean() {
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    let (root_uuid, path, bytes) = empty_journal_with_a_frame_past_a_gap(dir.path(), 4096);
    let journal_id = {
        let (journal, _) =
            Journal::open(&path, &root_uuid, Arc::new(DurabilityCounters::default()))
                .expect("open");
        journal.journal_id()
    };
    let quarantine = RootLayout::new(dir.path()).quarantine_dir();
    std::fs::create_dir_all(&quarantine).expect("quarantine dir");
    let record = quarantine.join(format!(
        "{}-{}.tail",
        hex::encode(journal_id),
        JOURNAL_HEADER_LEN
    ));
    std::fs::write(&record, b"left by an earlier attempt").expect("earlier record");

    let recovered = ShardDrive::reopen_through_recovery(dir.path(), 0).expect("recover");
    assert_replaced_by_a_fresh_empty_journal(dir.path(), &root_uuid, &path, &bytes, &recovered);
    assert_eq!(
        recovered.report.quarantined.as_deref(),
        Some(record.as_path()),
        "the report still says where the evidence is"
    );
    assert_eq!(
        std::fs::read(&record).expect("record"),
        b"left by an earlier attempt",
        "and the earlier record stands"
    );
}

#[test]
fn healthy_empty_active_journal_is_already_write_ready_and_is_not_replaced() {
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    let (root_uuid, original) = {
        let drive = ShardDrive::create(dir.path(), 0, 1).expect("create");
        (drive.root_uuid(), drive.journal_path().to_path_buf())
    };

    let recovered =
        ShardDrive::reopen_through_recovery(dir.path(), 0).expect("recover healthy empty");
    assert!(recovered.report.ready);
    assert!(recovered.report.preserved_journal.is_none());
    assert_eq!(recovered.recovered.manifest_generation, None);
    let paths = RootLayout::new(dir.path()).shard(0);
    assert_eq!(only_active_journal(&paths.active()), original);
    let (journal, scan) = Journal::open(
        &original,
        &root_uuid,
        Arc::new(DurabilityCounters::default()),
    )
    .expect("open");
    assert!(scan.frames.is_empty());
    assert_eq!(journal.next_shard_sequence(), 0);
}

#[test]
fn rejected_newer_generation_forces_recovery_artifacts_above_every_immutable_name() {
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut drive = ShardDrive::create(dir.path(), 0, 1).expect("create");
        append(&mut drive, 0);
        drive.seal_and_install().expect("generation one");
        append(&mut drive, 1);

        let paths = drive.shard_paths();
        let selected = segment::read_manifest(paths, 1, &drive.root_uuid()).expect("manifest one");
        let rejected = Manifest {
            root_uuid: drive.root_uuid(),
            generation: 100,
            base_generation: 0,
            retained_tail_ranges: selected.retained_tail_ranges.clone(),
            index_runs: vec![(99, "missing.idx".into())],
            checkpoints: Vec::new(),
            committed_shard_sequence: selected.committed_shard_sequence,
        };
        segment::install_manifest(paths, &rejected, 2, &DurabilityCounters::default())
            .expect("publish rejected newer manifest");
    }

    let recovered =
        ShardDrive::reopen_through_recovery(dir.path(), 0).expect("fallback and repair");
    assert_eq!(recovered.recovered.manifest_generation, Some(101));
    assert_eq!(recovered.adopted_shard_sequences, vec![0, 1]);
}

#[test]
fn journal_creation_reuses_one_target_scoped_temp_after_an_interrupted_attempt() {
    // Journal creation is funnel traffic, so it can consume a fault armed by a
    // test running beside it. It was the only test in this binary without the
    // guard, which was harmless until one was armed here at all.
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    let active = dir.path().join("active");
    std::fs::create_dir(&active).expect("active");
    std::fs::write(active.join(".0.journal.tmp"), [0xA5; 31]).expect("partial temp");
    let counters = Arc::new(DurabilityCounters::default());
    let journal = Journal::create(
        &active,
        [7; 16],
        0,
        0,
        [9; 16],
        1 << 20,
        1,
        Arc::clone(&counters),
    )
    .expect("resume partial creation");
    assert_eq!(journal.next_shard_sequence(), 0);
    assert!(!active.join(".0.journal.tmp").exists());
    assert_eq!(only_active_journal(&active), active.join("0.journal"));

    let reopened = Journal::create(&active, [8; 16], 0, 0, [9; 16], 1 << 20, 2, counters)
        .expect("resume after final rename");
    assert_eq!(reopened.journal_id(), [7; 16]);
    assert_eq!(
        std::fs::read_dir(active).expect("active entries").count(),
        1
    );
}

#[test]
fn recovered_prefix_resumes_one_deterministic_partial_copy() {
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    let (root_uuid, journal_path, paths) = {
        let mut drive = ShardDrive::create(dir.path(), 0, 1).expect("create");
        append(&mut drive, 0);
        (
            drive.root_uuid(),
            drive.journal_path().to_path_buf(),
            drive.shard_paths().clone(),
        )
    };
    let original = std::fs::read(&journal_path).expect("original");
    let counters = Arc::new(DurabilityCounters::default());
    let (journal, scan) =
        Journal::open(&journal_path, &root_uuid, Arc::clone(&counters)).expect("open journal");
    let artifact = paths.segments().join(format!(
        ".recovery-{}-1.prefix",
        hex::encode(journal.journal_id())
    ));
    std::fs::write(&artifact, &original[..137]).expect("partial prefix");

    let installed = segment::seal_recovered_prefix(
        journal.file(),
        journal.header(),
        &scan,
        &paths,
        1,
        &counters,
    )
    .expect("resume and seal");
    assert!(installed.exists());
    assert!(!artifact.exists());
    assert_eq!(
        std::fs::read(journal_path).expect("source after seal"),
        original,
        "the source journal must remain byte-for-byte unchanged"
    );
}

/// The crash image `install_manifest` used to refuse forever, rebuilt through
/// production code rather than committed as 350 KB of bytes.
///
/// The preserved image
/// (`shards/00`: `manifests/1.manifest.tmp`, no `CURRENT`, no `1.manifest`,
/// `segments/1-0-126.seg`, `indexes/1.idx`, `active/0.journal` holding all 127
/// frames) is a SIGKILL between step 2 and step 3 of a *recovery's* manifest
/// install: the attempt had sealed its segment and its index run and fenced its
/// temp, and died before the rename published it. The shape is rebuilt here by
/// running one real recovery — which produces exactly the artifacts the dead
/// attempt had produced — and then undoing only what the dead attempt never got
/// to do: the manifest is unpublished, `CURRENT` is removed, the sealed journal
/// is restored to `active/`, and the dead attempt's own temp is put back.
///
/// The temp's bytes differ from what the retry will encode, and that is the
/// whole defect: the retry's manifest names the segment the dead attempt sealed
/// (`retained_tail_ranges`, `committed_shard_sequence`), which the dead
/// attempt's own encoding could not have named. Before the fix this returned
/// `store corruption: manifest temp for generation 1 contains different bytes`
/// — the identical refusal the preserved image produces — and the root was
/// unopenable with no recourse but `rm`.
#[test]
fn a_recovery_interrupted_between_the_manifest_fence_and_its_rename_reopens() {
    let _serial = faults::serial();
    let dir = tempfile::tempdir().expect("tempdir");
    let root_uuid = {
        let mut drive = ShardDrive::create(dir.path(), 0, 1).expect("create");
        for sequence in 0..8 {
            append(&mut drive, sequence);
        }
        drive.root_uuid()
    };
    let paths = RootLayout::new(dir.path()).shard(0);
    let journal_path = paths.active().join("0.journal");
    let crash_image = std::fs::read(&journal_path).expect("crash image");

    // One real recovery, to produce the artifacts the interrupted attempt had
    // already sealed before it died.
    let sealed = ShardDrive::reopen_through_recovery(dir.path(), 0).expect("first recovery");
    assert_eq!(sealed.recovered.manifest_generation, Some(1));
    let published = std::fs::read(paths.manifest(1)).expect("published generation 1");
    drop(sealed);

    // Unwind everything the dead attempt never reached: the rename, the
    // `CURRENT` install, and the unlink of the sealed journal.
    std::fs::remove_file(paths.manifest(1)).expect("unpublish the manifest");
    std::fs::remove_file(paths.current()).expect("remove CURRENT");
    for entry in std::fs::read_dir(paths.active()).expect("active") {
        std::fs::remove_file(entry.expect("entry").path()).expect("clear active");
    }
    std::fs::write(&journal_path, &crash_image).expect("restore the sealed journal");
    for entry in
        std::fs::read_dir(RootLayout::new(dir.path()).quarantine_dir()).expect("quarantine")
    {
        std::fs::remove_file(entry.expect("entry").path()).expect("clear quarantine");
    }

    // The dead attempt's own temp: generation 1, encoded before its segment
    // existed, so it carries no tail range and no committed sequence — exactly
    // the shape of the 113-byte temp in the preserved image.
    let interrupted = Manifest {
        root_uuid,
        generation: 1,
        base_generation: 0,
        retained_tail_ranges: Vec::new(),
        index_runs: vec![(1, "1.idx".into())],
        checkpoints: Vec::new(),
        committed_shard_sequence: 0,
    }
    .encode()
    .expect("encode the interrupted attempt's manifest");
    let temp = paths.manifests().join("1.manifest.tmp");
    std::fs::write(&temp, &interrupted).expect("leftover temp");
    assert_ne!(
        interrupted, published,
        "the leftover temp must differ from what the retry encodes, or this \
         test images the wrong crash"
    );
    assert!(
        std::fs::read_dir(paths.segments())
            .expect("segments")
            .any(|entry| entry
                .expect("entry")
                .path()
                .extension()
                .and_then(|e| e.to_str())
                == Some("seg")),
        "the interrupted attempt's sealed segment must still be on disk"
    );

    // The whole claim: the root opens, and generation 1 is republished.
    let repaired = ShardDrive::reopen_through_recovery(dir.path(), 0)
        .expect("a leftover temp may not make a root unopenable");
    assert!(repaired.report.ready);
    assert_eq!(repaired.recovered.manifest_generation, Some(1));
    assert_eq!(repaired.adopted_shard_sequences, (0..8).collect::<Vec<_>>());
    assert_eq!(
        std::fs::read(paths.manifest(1)).expect("republished generation 1"),
        published,
        "the retry must publish its own encoding, not the dead attempt's"
    );
    assert!(!temp.exists(), "the temp is consumed by the rename");
    let current = segment::read_current(&paths, &root_uuid)
        .expect("CURRENT must read back")
        .expect("CURRENT must name the republished generation");
    assert_eq!(current.generation, 1);
}

/// A shard directory with nothing installed, ready for a manifest install.
fn prepared_shard(dir: &tempfile::TempDir, counters: &DurabilityCounters) -> segment::ShardPaths {
    let layout = RootLayout::new(dir.path());
    segment::initialize_root(&layout, 1, [0xC7; 16], 1, counters).expect("initialize");
    layout.shard(0)
}

fn generation_one() -> Manifest {
    Manifest {
        root_uuid: [0xC7; 16],
        generation: 1,
        base_generation: 0,
        retained_tail_ranges: vec![TailRange {
            generation: 1,
            first_shard_sequence: 0,
            last_shard_sequence: 0,
            filename: "1-0-0.seg".into(),
        }],
        index_runs: Vec::new(),
        checkpoints: Vec::new(),
        committed_shard_sequence: 0,
    }
}

/// `<generation>.manifest.tmp` is unpublished scratch; `<generation>.manifest`
/// is authority. The two names are treated differently on purpose.
///
/// A temp surviving a crash between its fence and its rename holds the *dead*
/// attempt's encoding, and the retry's encoding legitimately differs from it —
/// the interrupted attempt had already sealed a segment and an index run, so
/// the state recovery derives its manifest from has moved. Refusing that
/// difference made an ordinary SIGKILL an unopenable store, so the temp is
/// rewritten. The final name keeps its comparison: two different byte strings
/// published under one generation is a contradiction in durable state.
#[test]
fn manifest_install_rewrites_a_surviving_temp_but_still_refuses_a_differing_final() {
    // Every line below is funnel traffic, and the fault registry is one
    // process-global slot: without this the fence-ordering test's armed
    // `FenceEio` lands here instead of there.
    let _serial = faults::serial();
    let counters = DurabilityCounters::default();
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = prepared_shard(&dir, &counters);
    let manifest = generation_one();
    let encoded = manifest.encode().expect("encode");
    let temp = paths.manifests().join("1.manifest.tmp");

    // Control: the same install onto a shard with no leftover temp at all.
    let control_counters = DurabilityCounters::default();
    let control_dir = tempfile::tempdir().expect("control tempdir");
    let control_paths = prepared_shard(&control_dir, &control_counters);
    let control_before = control_counters.snapshot();
    segment::install_manifest(&control_paths, &manifest, 2, &control_counters)
        .expect("install with no temp present");
    let control = delta(control_before, control_counters.snapshot());

    // A surviving temp holding someone else's bytes, which is what a crash in
    // the one-syscall window between step 2 and step 3 leaves behind.
    std::fs::write(&temp, [0xDD; 64]).expect("differing temp");
    let before = counters.snapshot();
    segment::install_manifest(&paths, &manifest, 2, &counters)
        .expect("a differing temp is scratch, not corruption");
    let observed = delta(before, counters.snapshot());

    assert_eq!(
        std::fs::read(paths.manifest(1)).expect("installed manifest"),
        encoded,
        "the install must publish this attempt's bytes, never the dead one's"
    );
    assert!(!temp.exists(), "the temp is consumed by the rename");
    // Rewritten through the fenced writer rather than adopted, read out of the
    // durability funnel rather than argued from the source. Byte for byte and
    // fence for fence this cost what a fresh temp costs; the one extra counted
    // mutation is the `truncate` that empties the surviving file, which is what
    // says it was emptied and rewritten rather than reused.
    assert_eq!(
        observed.0, control.0,
        "a rewritten temp must be fenced exactly as a fresh one is"
    );
    assert_eq!(
        observed.2, control.2,
        "every published byte must have been written by this attempt"
    );
    assert_eq!(
        observed.1,
        control.1 + 1,
        "the surviving temp must be truncated before it is rewritten"
    );

    // Exact temp, exact final: the ordinary idempotent retry still resumes.
    std::fs::write(&temp, &encoded).expect("exact temp after final");
    segment::install_manifest(&paths, &manifest, 2, &counters)
        .expect("resume after final publication");
    assert!(!temp.exists());

    // The authoritative name is still compared, and still fatal.
    std::fs::write(paths.manifest(1), [0xEE; 64]).expect("differing final");
    std::fs::write(&temp, &encoded).expect("temp alongside a differing final");
    let error = segment::install_manifest(&paths, &manifest, 2, &counters)
        .expect_err("a differing final manifest is corruption");
    assert!(
        error
            .to_string()
            .contains("already exists with different contents"),
        "unexpected error: {error}"
    );
}

/// The temp is written, never read, and never followed.
///
/// The removed branch reached the surviving temp through `Path::exists`,
/// `std::fs::read`, and `File::open`, all of which traverse a symlink at the
/// final component of a name an attacker can plant. The rewrite goes through
/// the no-follow writer instead, which refuses anything that is not a regular
/// file at that name.
#[test]
fn a_symlink_planted_at_the_manifest_temp_is_refused_and_never_written_through() {
    let _serial = faults::serial();
    let counters = DurabilityCounters::default();
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = prepared_shard(&dir, &counters);
    let manifest = generation_one();

    let outside = dir.path().join("outside-the-root");
    std::fs::write(&outside, b"not the store's to write").expect("victim file");
    std::os::unix::fs::symlink(&outside, paths.manifests().join("1.manifest.tmp"))
        .expect("plant the link");

    let error = segment::install_manifest(&paths, &manifest, 2, &counters)
        .expect_err("a symlink at the temp name must not be followed");
    assert!(
        matches!(error, levcs_store::StoreError::UnrecognizedLayout(_)),
        "unexpected error: {error}"
    );
    assert_eq!(
        std::fs::read(&outside).expect("victim survives"),
        b"not the store's to write",
        "the install wrote through the planted link"
    );
    assert!(
        !paths.manifest(1).exists(),
        "nothing may have been published"
    );
}

/// The temp is fenced *before* the rename publishes it, not merely written.
///
/// Injected at the fence rather than argued from the source: with the fence
/// failing, the final name must not exist, which is only possible if the fence
/// precedes the rename.
///
/// **Non-discriminating for the manifest-temp repair, deliberately kept.** This
/// passes against the unrepaired `install_manifest` too, which fenced a
/// surviving temp by reopening it and calling `fdatasync`. It is an ordering
/// invariant the rewrite must not regress — not evidence that the rewrite was
/// made. The three regressions that *are* that evidence are the ones above,
/// each of which fails without the repair with
/// `manifest temp for generation 1 contains different bytes`. Anyone citing
/// this test as proof of the repair is citing the wrong one.
#[test]
fn a_rewritten_manifest_temp_is_fenced_before_the_rename_publishes_it() {
    let serial = faults::serial();
    let counters = DurabilityCounters::default();
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = prepared_shard(&dir, &counters);
    let manifest = generation_one();
    let temp = paths.manifests().join("1.manifest.tmp");
    std::fs::write(&temp, [0xDD; 64]).expect("differing temp");

    faults::arm(&serial, faults::Fault::FenceEio);
    let error = segment::install_manifest(&paths, &manifest, 2, &counters)
        .expect_err("an unfenced manifest must not be published");
    faults::disarm(&serial);

    assert!(
        !paths.manifest(1).exists(),
        "the rename ran despite the fence failing: {error}"
    );
    assert!(
        !paths.current().exists(),
        "nothing may be published behind a failed fence: {error}"
    );
}

fn delta(
    before: levcs_store::DurabilityCounterSnapshot,
    after: levcs_store::DurabilityCounterSnapshot,
) -> (u64, u64, u64) {
    (
        after.fdatasync - before.fdatasync,
        after.write_vectored - before.write_vectored,
        after.bytes_written - before.bytes_written,
    )
}
