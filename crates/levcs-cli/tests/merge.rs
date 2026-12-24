// SPDX-FileCopyrightText: 2026 Levi Neuwirth
// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for the `levcs merge` command.

use std::path::{Path, PathBuf};
use std::process::Command;

fn levcs_bin() -> String {
    env!("CARGO_BIN_EXE_levcs").to_string()
}

fn run(args: &[&str], cwd: &Path, xdg: &Path) -> (i32, String, String) {
    let out = Command::new(levcs_bin())
        .args(args)
        .current_dir(cwd)
        .env("XDG_CONFIG_HOME", xdg)
        .output()
        .expect("run levcs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn tempdir(prefix: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // Tests run in parallel; a timestamp alone can repeat, and a root
    // two tests share is removed under one by the other's cleanup.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let k = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    p.push(format!("{prefix}-{n}-{k}-{}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn init_repo() -> (PathBuf, PathBuf) {
    let work = tempdir("levcs-merge");
    let xdg = work.join("cfg");
    std::fs::create_dir_all(&xdg).unwrap();
    let (code, _, e) = run(&["init", "--key", "alice"], &work, &xdg);
    assert_eq!(code, 0, "init: {e}");
    (work, xdg)
}

#[test]
fn fast_forward_merge_advances_branch() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"one\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "first"], &work, &xdg).0, 0);

    // Create a feature branch off main, switch to it, add a commit.
    assert_eq!(run(&["branch", "--create", "feature"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "feature"], &work, &xdg).0, 0);
    std::fs::write(work.join("b.txt"), b"two\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "add b"], &work, &xdg).0, 0);

    // Switch back to main and merge feature: should fast-forward.
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let (code, _, e) = run(&["merge", "feature"], &work, &xdg);
    assert_eq!(code, 0, "fast-forward merge: {e}");
    assert!(
        e.contains("fast-forward"),
        "expected fast-forward message; got {e}"
    );
    assert!(
        work.join("b.txt").is_file(),
        "feature file should be present"
    );
}

#[test]
fn clean_three_way_merge_then_commit_produces_two_parents() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"hello\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);

    // Branch.
    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);

    // On main: add c.txt.
    std::fs::write(work.join("c.txt"), b"main side\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "main change"], &work, &xdg).0, 0);

    // Switch to feat and add b.txt.
    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("b.txt"), b"feat side\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "feat change"], &work, &xdg).0, 0);

    // Back to main, merge feat: clean (disjoint changes).
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let (code, o, e) = run(&["merge", "feat"], &work, &xdg);
    assert_eq!(code, 0, "merge: {e}");
    assert!(
        o.contains("auto-resolved: 1") || o.contains("auto-resolved: 2"),
        "summary missing: {o}"
    );

    // Both files should be in the working tree now.
    assert!(work.join("b.txt").is_file());
    assert!(work.join("c.txt").is_file());

    // MERGE_HEAD should exist before commit, then disappear after.
    let merge_head = work.join(".levcs/MERGE_HEAD");
    assert!(
        merge_head.exists(),
        "MERGE_HEAD should be set before commit"
    );

    // Finalize.
    let (code, _, e) = run(&["commit", "-m", "merge feat"], &work, &xdg);
    assert_eq!(code, 0, "commit (merge): {e}");
    assert!(
        !merge_head.exists(),
        "MERGE_HEAD should be cleared after commit"
    );

    // Log should show the merge as the most recent commit.
    let (code, log, _) = run(&["log"], &work, &xdg);
    assert_eq!(code, 0);
    assert!(log.contains("merge feat"));
}

#[test]
fn conflicting_merge_writes_state_and_blocks_commit_until_resolved() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"original\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);

    // Modify a.txt on main.
    std::fs::write(work.join("a.txt"), b"main version\n").unwrap();
    assert_eq!(run(&["commit", "-m", "main edit"], &work, &xdg).0, 0);

    // Different modification on feat.
    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"feat version\n").unwrap();
    assert_eq!(run(&["commit", "-m", "feat edit"], &work, &xdg).0, 0);

    // Merge feat into main: conflict.
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let (code, _o, e) = run(&["merge", "feat"], &work, &xdg);
    assert_ne!(code, 0, "conflict should produce non-zero exit");
    assert!(
        e.contains("CONFLICT") || e.contains("conflict"),
        "conflict report missing: {e}"
    );

    // Merge state files exist.
    assert!(work.join(".levcs/MERGE_HEAD").exists());
    assert!(work.join(".levcs/MERGE_BASE").exists());
    assert!(work.join(".levcs/merge-record").exists());

    // The working file has conflict markers.
    let bytes = std::fs::read(work.join("a.txt")).unwrap();
    let s = String::from_utf8_lossy(&bytes);
    assert!(s.contains("<<<<<<<"));
    assert!(s.contains(">>>>>>>"));

    // commit refuses while the file is marked conflicted.
    let (code, _, e) = run(&["commit", "-m", "premature"], &work, &xdg);
    assert_ne!(code, 0, "commit should refuse: {e}");
    assert!(
        e.contains("unresolved conflicts in: a.txt") && e.contains("levcs track"),
        "refusal should name the file and the resolution: {e}"
    );

    // Marking it resolved with the markers still in it is caught too.
    assert_eq!(run(&["track", "a.txt"], &work, &xdg).0, 0);
    let (code, _, e) = run(&["commit", "-m", "premature"], &work, &xdg);
    assert_ne!(code, 0, "commit should refuse: {e}");
    assert!(
        e.contains("conflict markers"),
        "marker check should mention markers: {e}"
    );

    // Resolve, mark it resolved, and commit.
    std::fs::write(work.join("a.txt"), b"resolved\n").unwrap();
    assert_eq!(run(&["track", "a.txt"], &work, &xdg).0, 0);
    let (code, _, e) = run(&["commit", "-m", "merge feat"], &work, &xdg);
    assert_eq!(code, 0, "commit after resolution: {e}");
    assert!(!work.join(".levcs/MERGE_HEAD").exists());
    assert!(!work.join(".levcs/merge-record").exists());
}

#[test]
fn merge_abort_restores_head_and_clears_state() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"original\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"main version\n").unwrap();
    assert_eq!(run(&["commit", "-m", "main edit"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"feat version\n").unwrap();
    assert_eq!(run(&["commit", "-m", "feat edit"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let _ = run(&["merge", "feat"], &work, &xdg);
    assert!(work.join(".levcs/MERGE_HEAD").exists());

    // Abort.
    let (code, _, e) = run(&["merge", "--abort"], &work, &xdg);
    assert_eq!(code, 0, "abort: {e}");
    assert!(!work.join(".levcs/MERGE_HEAD").exists());
    assert!(!work.join(".levcs/merge-record").exists());

    // Working tree restored to main's content.
    let s = std::fs::read_to_string(work.join("a.txt")).unwrap();
    assert_eq!(s, "main version\n");
}

#[test]
fn commit_refuses_merge_record_with_handler_outside_repo_policy() {
    // Set up a merge whose merge-record we'll then hand-edit to reference a
    // disallowed plugin handler. The repo's `.levcs/merge.toml` enforces
    // builtin-only.
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"hello\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"main side\n").unwrap();
    assert_eq!(run(&["commit", "-m", "main"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("b.txt"), b"feat side\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "feat"], &work, &xdg).0, 0);

    // Switch to main, then write a builtin-only policy and merge.
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    std::fs::write(
        work.join(".levcs/merge.toml"),
        b"[policy]\nallowed_handlers = [\"builtin\"]\n",
    )
    .unwrap();
    let (code, _, _) = run(&["merge", "feat"], &work, &xdg);
    assert_eq!(code, 0, "clean merge against built-ins should pass policy");

    // Hand-edit the merge-record to reference a forbidden plugin.
    let record_path = work.join(".levcs/merge-record");
    let mut record = std::fs::read_to_string(&record_path).unwrap();
    record.push_str(
        "\n[[file]]\npath = \"x.proto\"\nhandler = \"tree-sitter:protobuf\"\nhandler_hash = \"blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nstatus = \"auto\"\n",
    );
    std::fs::write(&record_path, &record).unwrap();

    let (code, _, e) = run(&["commit", "-m", "merge feat"], &work, &xdg);
    assert_ne!(code, 0, "commit must refuse a record outside policy");
    assert!(
        e.contains("tree-sitter:protobuf"),
        "error must name the bad handler: {e}"
    );
}

#[test]
fn merge_format_json_emits_structured_report_on_clean_merge() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"hello\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("c.txt"), b"main side\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "main change"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("b.txt"), b"feat side\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "feat change"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let (code, stdout, _) = run(&["merge", "--format=json", "feat"], &work, &xdg);
    assert_eq!(code, 0, "clean merge with --format=json must exit 0");
    // stdout must be a single line of valid JSON, parseable.
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("parse JSON report");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["conflicts"], 0);
    assert!(v["auto_resolved"].as_u64().unwrap() >= 1);
    assert!(v["base"].as_str().unwrap().starts_with("blake3:"));
    let files = v["files"].as_array().expect("files array");
    // The human-readable summary must NOT appear on stdout.
    assert!(
        !stdout.contains("merge summary:"),
        "JSON mode must suppress prose summary; got: {stdout}"
    );
    // Each file record carries path + handler + status.
    for f in files {
        assert!(f["path"].is_string());
        assert!(f["handler"].is_string());
        let status = f["status"].as_str().unwrap();
        assert!(
            matches!(status, "merged" | "conflict" | "not_applicable"),
            "unexpected status {status}"
        );
    }
}

#[test]
fn merge_format_json_reports_conflicts_and_exits_nonzero() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"original\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"main version\n").unwrap();
    assert_eq!(run(&["commit", "-m", "main edit"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"feat version\n").unwrap();
    assert_eq!(run(&["commit", "-m", "feat edit"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let (code, stdout, _) = run(&["merge", "--format=json", "feat"], &work, &xdg);
    assert_ne!(code, 0, "conflicting merge must exit non-zero");
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("parse JSON");
    assert!(v["conflicts"].as_u64().unwrap() >= 1);
    let files = v["files"].as_array().unwrap();
    let conflicted: Vec<_> = files.iter().filter(|f| f["status"] == "conflict").collect();
    assert!(!conflicted.is_empty(), "must report at least one conflict");
    // Conflict regions array is present for conflicted files.
    let f = conflicted[0];
    assert!(f["conflict_regions"].as_u64().unwrap() >= 1);
}

#[test]
fn merge_format_json_rejects_unknown_value() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"x\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "x"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--create", "f"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"y\n").unwrap();
    assert_eq!(run(&["commit", "-m", "y"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let (code, _, e) = run(&["merge", "--format=xml", "f"], &work, &xdg);
    assert_ne!(code, 0, "unknown format value must error out");
    assert!(e.contains("--format"), "error must mention --format: {e}");
}

#[test]
fn merge_local_toml_can_demote_handler() {
    // Repo config pins `*.txt` to prose (rank 1); the user's local
    // override demotes it to textual (rank 0). Merge should then use
    // the textual handler — verify by checking the JSON report's
    // handler field.
    let (work, xdg) = init_repo();
    std::fs::write(work.join("note.txt"), b"original\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("note.txt"), b"main side\n").unwrap();
    assert_eq!(run(&["commit", "-m", "main"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("note.txt"), b"feat side\n").unwrap();
    assert_eq!(run(&["commit", "-m", "feat"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);

    // Repo says: prose for *.txt. Local says: textual for *.txt (demote).
    std::fs::write(
        work.join(".levcs/merge.toml"),
        b"schema_version = 1\n\n[[rule]]\nglob = \"*.txt\"\nhandler = \"prose\"\n",
    )
    .unwrap();
    std::fs::write(
        work.join(".levcs/merge.local.toml"),
        b"schema_version = 1\n\n[[rule]]\nglob = \"*.txt\"\nhandler = \"textual\"\n",
    )
    .unwrap();

    let (code, stdout, _) = run(&["merge", "--format=json", "feat"], &work, &xdg);
    // Conflict expected (both sides changed); the interesting bit is
    // that the handler chosen is `textual`, not `prose`.
    assert_ne!(code, 0);
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    let txt = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "note.txt")
        .expect("note.txt in report");
    assert_eq!(
        txt["handler"], "textual",
        "demoted handler must be in effect"
    );
}

#[test]
fn merge_local_toml_promotion_is_rejected() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("note.txt"), b"x\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--create", "f"], &work, &xdg).0, 0);
    // Both sides move, so the merge is three-way and has to pick a handler:
    // a branch merely behind or ahead of main never reads the merge config.
    assert_eq!(run(&["branch", "--switch", "f"], &work, &xdg).0, 0);
    std::fs::write(work.join("note.txt"), b"y\n").unwrap();
    assert_eq!(run(&["commit", "-m", "f"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    std::fs::write(work.join("other.txt"), b"z\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "main"], &work, &xdg).0, 0);

    // Repo: textual. Local tries to select tree-sitter:rust instead.
    std::fs::write(
        work.join(".levcs/merge.toml"),
        b"schema_version = 1\n\n[[rule]]\nglob = \"*.txt\"\nhandler = \"textual\"\n",
    )
    .unwrap();
    std::fs::write(
        work.join(".levcs/merge.local.toml"),
        b"schema_version = 1\n\n[[rule]]\nglob = \"*.txt\"\nhandler = \"tree-sitter:rust\"\n",
    )
    .unwrap();
    let (code, _, e) = run(&["merge", "f"], &work, &xdg);
    assert_ne!(code, 0, "promotion must error out");
    assert!(
        e.contains("merge.local.toml"),
        "error must name the offending file: {e}"
    );
    assert!(
        e.contains("only keep the repository's handler or choose textual"),
        "error must state the rule: {e}"
    );
}

/// Regression test for the dirty-tree merge precondition. Before this
/// guard, `levcs merge` would silently overwrite uncommitted edits to
/// tracked files — clobbering work the user hadn't yet committed.
#[test]
fn merge_refuses_when_workdir_has_uncommitted_changes() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"original\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);

    // Create feat branch with a divergent change so a real merge would run.
    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("b.txt"), b"feat side\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "feat add"], &work, &xdg).0, 0);

    // Back on main, dirty `a.txt` *without committing*.
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"local-uncommitted-edit\n").unwrap();

    // Merge must refuse and name the dirty file in the error.
    let (code, _o, e) = run(&["merge", "feat"], &work, &xdg);
    assert_ne!(code, 0, "merge must refuse on dirty tree: stderr={e}");
    assert!(
        e.contains("uncommitted changes") && e.contains("a.txt"),
        "error must explain refusal and name the file: {e}"
    );

    // Critically: the local edit must NOT have been overwritten, and no
    // merge state should have been created.
    let bytes = std::fs::read(work.join("a.txt")).unwrap();
    assert_eq!(
        bytes, b"local-uncommitted-edit\n",
        "user's uncommitted edit must be preserved when merge is refused"
    );
    assert!(!work.join(".levcs/MERGE_HEAD").exists());
    assert!(!work.join(".levcs/merge-record").exists());
}

/// When the merge engine produces a record that violates the repo's
/// `[policy].allowed_handlers`, the merge must fail BEFORE touching the
/// working tree. Previously the policy check ran after `fs::write`, so
/// a rejected merge still left half-merged content on disk and stale
/// blob hashes in the index.
#[test]
fn policy_violation_rejects_merge_before_writing_working_tree() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"original\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);

    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"main side\n").unwrap();
    assert_eq!(run(&["commit", "-m", "main"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"feat side\n").unwrap();
    assert_eq!(run(&["commit", "-m", "feat"], &work, &xdg).0, 0);

    // Switch to main and write a policy that forbids EVERYTHING — every
    // file the engine touches will be flagged. (An empty allow-list with
    // a non-empty handlers field on every record entry guarantees a
    // mismatch; we want to verify that even though the engine produced
    // a complete merge plan, the writes never landed.)
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let main_a = std::fs::read(work.join("a.txt")).unwrap();
    std::fs::write(
        work.join(".levcs/merge.toml"),
        b"[policy]\nallowed_handlers = [\"this-handler-does-not-exist\"]\n",
    )
    .unwrap();

    let (code, _, e) = run(&["merge", "feat"], &work, &xdg);
    assert_ne!(code, 0, "merge must fail under restrictive policy");
    assert!(
        e.contains("not in repository policy"),
        "error must explain policy mismatch: {e}"
    );

    // Working tree must be untouched: `a.txt` still holds main's content,
    // not a partial merge result. And no merge state was committed.
    let after = std::fs::read(work.join("a.txt")).unwrap();
    assert_eq!(
        after, main_a,
        "policy-rejected merge must not modify the working tree"
    );
    assert!(
        !work.join(".levcs/MERGE_HEAD").exists(),
        "policy-rejected merge must not leave MERGE_HEAD behind"
    );
    assert!(
        !work.join(".levcs/merge-record").exists(),
        "policy-rejected merge must not persist a merge-record"
    );
}

#[test]
fn explain_dumps_merge_record() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("a.txt"), b"original\n").unwrap();
    assert_eq!(run(&["track", "--all"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "base"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--create", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"main version\n").unwrap();
    assert_eq!(run(&["commit", "-m", "main"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "feat"], &work, &xdg).0, 0);
    std::fs::write(work.join("a.txt"), b"feat version\n").unwrap();
    assert_eq!(run(&["commit", "-m", "feat"], &work, &xdg).0, 0);
    assert_eq!(run(&["branch", "--switch", "main"], &work, &xdg).0, 0);
    let _ = run(&["merge", "feat"], &work, &xdg);

    let (code, o, _) = run(&["merge", "--explain"], &work, &xdg);
    assert_eq!(code, 0);
    assert!(o.contains("schema_version"));
    assert!(o.contains("a.txt"));
}

/// Merges that read a merge commit's tree: ours a merge commit (the same
/// branch merged again right after), then a merge commit as the base. Such
/// a tree holds `.levcs/merge-record`, history rather than a file; a merge
/// reconciles files only, so the entry is neither merged, nor written over
/// the record of the merge in progress, nor listed in it. `merge` used to
/// filter the entry out itself; it is now left out where every tree is read
/// for comparison, which `diff` shares.
#[test]
fn merges_over_merge_commits_reconcile_files_only() {
    let (work, xdg) = init_repo();
    let ok = |args: &[&str]| {
        let (code, out, e) = run(args, &work, &xdg);
        assert_eq!(code, 0, "{args:?}: {e}");
        out + &e
    };
    let id_of = |printed: String| {
        printed
            .split(['[', ']'])
            .nth(1)
            .expect("commit prints [id]")
            .to_string()
    };
    let record = || std::fs::read_to_string(work.join(".levcs").join("merge-record")).unwrap();
    std::fs::write(work.join("a.txt"), b"a\n").unwrap();
    std::fs::write(work.join("b.txt"), b"b\n").unwrap();
    ok(&["track", "--all"]);
    ok(&["commit", "-m", "first"]);
    ok(&["branch", "--create", "side"]);
    ok(&["branch", "--switch", "side"]);
    std::fs::write(work.join("b.txt"), b"b side\n").unwrap();
    ok(&["commit", "-m", "side"]);
    ok(&["branch", "--switch", "main"]);
    std::fs::write(work.join("a.txt"), b"a main\n").unwrap();
    ok(&["commit", "-m", "main"]);
    ok(&["merge", "side"]);
    ok(&["commit", "-m", "first merge"]);

    // ours is the merge commit just made.
    ok(&["branch", "--switch", "side"]);
    std::fs::write(work.join("b.txt"), b"b side again\n").unwrap();
    ok(&["commit", "-m", "side again"]);
    ok(&["branch", "--switch", "main"]);
    let out = ok(&["merge", "side"]);
    assert!(out.contains("clean merge"), "{out}");
    assert!(!out.contains(".levcs"), "{out}");
    let r = record();
    assert!(r.contains("b.txt") && !r.contains("merge-record"), "{r}");
    let second = id_of(ok(&["commit", "-m", "second merge"]));
    assert_eq!(
        std::fs::read(work.join("b.txt")).unwrap(),
        b"b side again\n"
    );

    // The merge commit is the base: both lines of work go on from it.
    ok(&["branch", "--create", "later", &second]);
    ok(&["branch", "--switch", "later"]);
    std::fs::write(work.join("b.txt"), b"b later\n").unwrap();
    ok(&["commit", "-m", "later"]);
    ok(&["branch", "--switch", "main"]);
    std::fs::write(work.join("a.txt"), b"a main again\n").unwrap();
    ok(&["commit", "-m", "main again"]);
    let out = ok(&["merge", "later"]);
    assert!(out.contains("clean merge"), "{out}");
    assert!(!out.contains(".levcs"), "{out}");
    let r = record();
    assert!(r.contains("b.txt") && !r.contains("merge-record"), "{r}");
    ok(&["commit", "-m", "third merge"]);
    assert_eq!(
        std::fs::read(work.join("a.txt")).unwrap(),
        b"a main again\n"
    );
    assert_eq!(std::fs::read(work.join("b.txt")).unwrap(), b"b later\n");
    ok(&["verify"]);
}

/// Write `name`, track it, and commit.
fn commit_file(work: &Path, xdg: &Path, name: &str, content: &str, message: &str) {
    std::fs::write(work.join(name), content).unwrap();
    let (code, _, e) = run(&["track", "--all"], work, xdg);
    assert_eq!(code, 0, "track {name}: {e}");
    let (code, _, e) = run(&["commit", "-m", message], work, xdg);
    assert_eq!(code, 0, "commit {message}: {e}");
}

fn switch(work: &Path, xdg: &Path, branch: &str) {
    let (code, _, e) = run(&["branch", "--switch", branch], work, xdg);
    assert_eq!(code, 0, "switch to {branch}: {e}");
}

fn create_branch(work: &Path, xdg: &Path, branch: &str) {
    let (code, _, e) = run(&["branch", "--create", branch], work, xdg);
    assert_eq!(code, 0, "create {branch}: {e}");
}

/// The base of a merge is the nearest common ancestor, whatever the order
/// of a merge commit's parents on the other side.
///
/// History: `R - A1 - A2` on main, where A1 changes `f.txt` and A2 changes
/// it back. `feature` leaves main at A1; `side` leaves it at R. `feature`
/// merges `side`, so its tip has parents `[F1, S1]`. Merging `feature` into
/// main has two common ancestors, A1 and R, and A1 is the base. With R as
/// the base, `f.txt` looks changed by theirs alone (base and ours agree),
/// and the merge silently undoes A2's revert.
#[test]
fn merge_base_is_the_nearest_common_ancestor() {
    let (work, xdg) = init_repo();
    commit_file(&work, &xdg, "f.txt", "v0\n", "R");
    create_branch(&work, &xdg, "side");
    commit_file(&work, &xdg, "f.txt", "v1\n", "A1");
    create_branch(&work, &xdg, "feature");
    commit_file(&work, &xdg, "f.txt", "v0\n", "A2: revert A1");

    switch(&work, &xdg, "side");
    commit_file(&work, &xdg, "s.txt", "side\n", "S1");

    switch(&work, &xdg, "feature");
    commit_file(&work, &xdg, "g.txt", "feature\n", "F1");
    let (code, _, e) = run(&["merge", "side"], &work, &xdg);
    assert_eq!(code, 0, "merge side into feature: {e}");
    let (code, _, e) = run(&["commit", "-m", "M: merge side"], &work, &xdg);
    assert_eq!(code, 0, "commit the merge on feature: {e}");

    switch(&work, &xdg, "main");
    assert_eq!(std::fs::read_to_string(work.join("f.txt")).unwrap(), "v0\n");
    let (code, _, e) = run(&["merge", "feature"], &work, &xdg);
    assert_eq!(code, 0, "merge feature into main: {e}");
    assert_eq!(
        std::fs::read_to_string(work.join("f.txt")).unwrap(),
        "v0\n",
        "A2 reverted A1 after feature left main; the merge must keep the revert"
    );
    assert!(work.join("g.txt").is_file());
    assert!(work.join("s.txt").is_file());
}

/// Merging something HEAD already contains is "already up to date": no
/// merge state is written, and the next commit is not a merge commit.
#[test]
fn merging_an_ancestor_of_head_is_already_up_to_date() {
    let (work, xdg) = init_repo();
    commit_file(&work, &xdg, "a.txt", "one\n", "first");
    create_branch(&work, &xdg, "old");
    commit_file(&work, &xdg, "b.txt", "two\n", "second");

    let (code, o, e) = run(&["merge", "old"], &work, &xdg);
    assert_eq!(code, 0, "merge old: {e}");
    assert!(
        e.contains("already up to date"),
        "expected an up-to-date message; stdout {o:?}, stderr {e:?}"
    );
    for name in ["MERGE_HEAD", "MERGE_BASE", "merge-record"] {
        assert!(
            !work.join(".levcs").join(name).exists(),
            "{name} written for a merge with nothing to merge"
        );
    }
}

/// Two branches that have each merged the other's earlier tip have two
/// nearest common ancestors. The merge picks one, the same one each time,
/// and says that it chose.
#[test]
fn criss_cross_merge_picks_one_base_and_says_so() {
    let (work, xdg) = init_repo();
    commit_file(&work, &xdg, "r.txt", "root\n", "R");
    create_branch(&work, &xdg, "b");
    commit_file(&work, &xdg, "a.txt", "a\n", "A");
    create_branch(&work, &xdg, "a-tip");

    switch(&work, &xdg, "b");
    commit_file(&work, &xdg, "b.txt", "b\n", "B");
    create_branch(&work, &xdg, "b-tip");

    switch(&work, &xdg, "main");
    assert_eq!(run(&["merge", "b-tip"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "M1"], &work, &xdg).0, 0);
    commit_file(&work, &xdg, "m.txt", "main\n", "after M1");

    switch(&work, &xdg, "b");
    assert_eq!(run(&["merge", "a-tip"], &work, &xdg).0, 0);
    assert_eq!(run(&["commit", "-m", "M2"], &work, &xdg).0, 0);
    commit_file(&work, &xdg, "n.txt", "b side\n", "after M2");

    switch(&work, &xdg, "main");
    let (code, _, e) = run(&["merge", "b"], &work, &xdg);
    assert_eq!(code, 0, "criss-cross merge: {e}");
    assert!(
        e.contains("2 nearest common ancestors"),
        "the choice between two bases should be reported: {e}"
    );
    let base = std::fs::read_to_string(work.join(".levcs/MERGE_BASE")).unwrap();

    // The same question asked again has the same answer.
    assert_eq!(run(&["merge", "--abort"], &work, &xdg).0, 0);
    assert_eq!(run(&["merge", "b"], &work, &xdg).0, 0);
    assert_eq!(
        std::fs::read_to_string(work.join(".levcs/MERGE_BASE")).unwrap(),
        base
    );
    assert!(work.join("n.txt").is_file());
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o111 != 0
}

#[cfg(unix)]
fn set_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(perms.mode() | 0o755);
    std::fs::set_permissions(path, perms).unwrap();
}

/// A three-way merge carries the executable bit as a fast-forward does:
/// a file theirs made executable becomes executable, a file theirs added
/// as executable arrives executable, and a file that was executable on
/// both sides stays so, on disk, in the index and in the merge commit.
#[cfg(unix)]
#[test]
fn three_way_merge_keeps_and_merges_the_executable_bit() {
    let (work, xdg) = init_repo();
    std::fs::write(work.join("kept.sh"), "#!/bin/sh\n").unwrap();
    set_executable(&work.join("kept.sh"));
    std::fs::write(work.join("tool.sh"), "#!/bin/sh\necho tool\n").unwrap();
    commit_file(&work, &xdg, "a.txt", "base\n", "base");
    assert!(is_executable(&work.join("kept.sh")));
    assert!(!is_executable(&work.join("tool.sh")));
    create_branch(&work, &xdg, "feat");

    // Main moves, so the merge is three-way.
    commit_file(&work, &xdg, "main.txt", "main\n", "main change");

    // Theirs: tool.sh becomes executable with the same bytes, and a new
    // executable file arrives.
    switch(&work, &xdg, "feat");
    set_executable(&work.join("tool.sh"));
    std::fs::write(work.join("new.sh"), "#!/bin/sh\necho new\n").unwrap();
    set_executable(&work.join("new.sh"));
    let (code, _, e) = run(&["track", "--all"], &work, &xdg);
    assert_eq!(code, 0, "track: {e}");
    let (code, _, e) = run(&["commit", "-m", "modes"], &work, &xdg);
    assert_eq!(code, 0, "commit modes: {e}");

    switch(&work, &xdg, "main");
    assert!(!is_executable(&work.join("tool.sh")), "main has no +x yet");
    let (code, _, e) = run(&["merge", "feat"], &work, &xdg);
    assert_eq!(code, 0, "merge feat: {e}");

    assert!(
        is_executable(&work.join("tool.sh")),
        "theirs made tool.sh executable; the merge dropped it"
    );
    assert!(
        is_executable(&work.join("new.sh")),
        "theirs added new.sh executable; the merge wrote it without the bit"
    );
    assert!(is_executable(&work.join("kept.sh")));

    // The index agrees with the working tree: nothing is modified between
    // the merge and its commit.
    let (code, status, e) = run(&["status"], &work, &xdg);
    assert_eq!(code, 0, "status: {e}");
    for line in status.lines() {
        assert!(
            !(line.contains("modified") && line.contains(".sh")),
            "status reports a script as modified after the merge: {status}"
        );
    }

    let (code, _, e) = run(&["commit", "-m", "merge feat"], &work, &xdg);
    assert_eq!(code, 0, "commit the merge: {e}");

    // The merge commit records the bits: leave and come back.
    switch(&work, &xdg, "feat");
    switch(&work, &xdg, "main");
    assert!(
        is_executable(&work.join("tool.sh")),
        "tool.sh in the commit"
    );
    assert!(is_executable(&work.join("new.sh")), "new.sh in the commit");
    assert!(
        is_executable(&work.join("kept.sh")),
        "kept.sh in the commit"
    );
}

/// `merge --abort` says so when it cannot remove merge state. It used to
/// ignore the failure and report success; a MERGE_HEAD left behind in
/// silence turns the next commit into a merge commit over HEAD's own tree.
#[test]
fn merge_abort_reports_state_it_cannot_remove() {
    let (work, xdg) = init_repo();
    commit_file(&work, &xdg, "a.txt", "original\n", "base");
    create_branch(&work, &xdg, "feat");
    commit_file(&work, &xdg, "a.txt", "main version\n", "main edit");
    switch(&work, &xdg, "feat");
    commit_file(&work, &xdg, "a.txt", "feat version\n", "feat edit");
    switch(&work, &xdg, "main");
    let _ = run(&["merge", "feat"], &work, &xdg);
    assert!(work.join(".levcs/MERGE_HEAD").exists());

    // Something `remove_file` cannot remove stands where the record was.
    let record = work.join(".levcs/merge-record");
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir(&record).unwrap();

    let (code, _, e) = run(&["merge", "--abort"], &work, &xdg);
    assert_ne!(
        code, 0,
        "abort reported success with state left behind: {e}"
    );
    assert!(e.contains("merge-record"), "the error names the file: {e}");
    // What could be undone was: the tree is HEAD's, and the marker that
    // would make the next commit a merge is gone.
    assert_eq!(
        std::fs::read_to_string(work.join("a.txt")).unwrap(),
        "main version\n"
    );
    assert!(!work.join(".levcs/MERGE_HEAD").exists());
}

/// `merge --abort` takes back the files the merge brought in: one that
/// only theirs has is removed again, as the working tree goes back to HEAD.
#[test]
fn merge_abort_removes_files_the_merge_added() {
    let (work, xdg) = init_repo();
    commit_file(&work, &xdg, "a.txt", "base\n", "base");
    create_branch(&work, &xdg, "feat");
    commit_file(&work, &xdg, "main.txt", "main\n", "main change");
    switch(&work, &xdg, "feat");
    commit_file(&work, &xdg, "b.txt", "theirs\n", "feat adds b");
    switch(&work, &xdg, "main");
    assert_eq!(run(&["merge", "feat"], &work, &xdg).0, 0);
    assert!(work.join("b.txt").is_file());

    let (code, _, e) = run(&["merge", "--abort"], &work, &xdg);
    assert_eq!(code, 0, "abort: {e}");
    assert!(
        !work.join("b.txt").exists(),
        "b.txt came from the merge and survived its abort"
    );
    assert!(work.join("main.txt").is_file());
    let (code, status, _) = run(&["status"], &work, &xdg);
    assert_eq!(code, 0);
    assert!(!status.contains("b.txt"), "status after abort: {status}");
}
