//! Deterministic crash driver (scope 4-A3 deliverable 1).
//!
//! **Owned by A3 StoreHarness.**
//!
//! The parent arms a failpoint by name and a physical fault by name; this
//! child runs a scripted, seed-deterministic workload — through the
//! journal-level `drive.rs` seam or through the production
//! `StoreEngine::submit`; the
//! failpoint fires (`Fail`, `Panic`, or `HardExit` via `_exit(3)`, which runs
//! no destructor and flushes no buffer); the parent reopens through production
//! recovery and classifies.
//!
//! # One classifier, two readers
//!
//! `reconcile` is the classifier, and it is the only place that decides what
//! recovery concluded. Both paths feed it the same [`Reopened`] observation —
//! sequences the reopened store holds, acknowledged operations it cannot
//! account for — and exactly one block classifies, prints, and refuses. What
//! differs is the *reader*: [`reopen_through_drive`] asks
//! `ShardDrive::reopen_through_recovery` which frames it adopted, and
//! [`reopen_through_engine`] asks `StoreEngine::transaction_status` about every
//! operation the external journal says was acknowledged. Running `reconcile` as
//! a separate process is deliberate: scope 3.7 requires recovery to re-read
//! from the device with a *fresh descriptor* before classifying a failed or
//! ambiguous fence, and a separate process cannot accidentally reuse the
//! writer's.
//!
//! # Where the kill lands
//!
//! `soak --path submit` runs a live [`StoreEngine`] in the child, so a
//! `SIGKILL` can land inside a real publication rather than inside a frame
//! append. Which of those actually happened is **observed, not assumed**: the
//! child appends one unbuffered line per phase transition to the `--trace`
//! file, which lives outside the store root and therefore cannot influence
//! recovery, and `reconcile` reads the last line each submitter reached and
//! asks the recovered store about the operation that was in flight there. A
//! submitter whose last line is `submit` and whose in-flight operation reads
//! back `Committed` was killed after its group was fenced and before its caller
//! held the receipt — the publication window — and the count of those is
//! reported per cycle rather than argued for.
//!
//! # Output
//!
//! Every subcommand prints `key=value` lines on stdout and nothing else, so
//! `scripts/verify-store-recovery.sh` and `tests/crash_matrix.rs` parse the
//! same bytes. Diagnostics go to stderr.
//!
//! # Exit codes
//!
//! | Code | Meaning |
//! |---|---|
//! | 0 | the scripted workload ran to completion; no fault fired |
//! | 3 | `HardExit`: `_exit(3)` from inside `failpoints::hit` |
//! | 64 | usage error |
//! | 65 | the store returned an error (a `Fail` action, or a real refusal) |
//! | 70 | harness-internal error |
//! | 101 | Rust panic (the `Panic` action, unwinding with destructors) |

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use levcs_core::ObjectId;
use levcs_protocol::oracle::{AckRecord, ExternalAckJournal};
use levcs_store::drive::faults::Fault;
use levcs_store::drive::points::{Failpoint, FailpointAction};
use levcs_store::drive::{DriveRecovery, ShardDrive, DRIVE_PREALLOCATE_BYTES};
use levcs_store::format::{frame_total_len, FRAME_HEADER_LEN, JOURNAL_HEADER_LEN};
use levcs_store::types::NamespaceId;
use levcs_store::{StoreEngine, StoreOptions};

/// The adopted-sequence property, shared with `store-bench` and with
/// `tests/support/group_model.rs`. See that file for why it is one checker.
#[path = "support/adopted_set.rs"]
mod adopted_set;

use adopted_set::{classify_adopted_set, AdoptedSetReport};

const EX_USAGE: u8 = 64;
const EX_DATAERR: u8 = 65;
const EX_SOFTWARE: u8 = 70;

/// Payload length of a scripted frame. Fixed so the short-write offset that
/// tears the victim frame is computable without asking A1's encoder, which
/// keeps the tear deterministic across format churn within a storage version.
const SCRIPTED_PAYLOAD_LEN: usize = 512;

// ---------------------------------------------------------------------------
// Deterministic workload
// ---------------------------------------------------------------------------

fn xof(domain: &str, seed: u64, index: u64, out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&seed.to_le_bytes());
    hasher.update(&index.to_le_bytes());
    hasher.finalize_xof().fill(out);
}

fn object_id_for(domain: &str, seed: u64, index: u64) -> ObjectId {
    let mut bytes = [0u8; 32];
    xof(domain, seed, index, &mut bytes);
    ObjectId(bytes)
}

fn namespace_for(seed: u64) -> NamespaceId {
    let mut bytes = [0u8; 32];
    xof("levcs-store-crash-driver/namespace/v1", seed, 0, &mut bytes);
    NamespaceId(bytes)
}

/// One scripted transaction. Everything about it is a pure function of
/// `(seed, ordinal)`, so the parent can recompute any of it without the child
/// reporting it — which matters because a `HardExit` child reports nothing.
struct ScriptedTransaction {
    ordinal: u64,
    repo_sequence: u64,
    operation_id: [u8; 16],
    payload: Vec<u8>,
}

impl ScriptedTransaction {
    fn new(seed: u64, ordinal: u64) -> Self {
        let mut operation_id = [0u8; 16];
        xof(
            "levcs-store-crash-driver/operation-id/v1",
            seed,
            ordinal,
            &mut operation_id,
        );
        let mut payload = vec![0u8; SCRIPTED_PAYLOAD_LEN];
        xof(
            "levcs-store-crash-driver/payload/v1",
            seed,
            ordinal,
            &mut payload,
        );
        Self {
            ordinal,
            repo_sequence: ordinal + 1,
            operation_id,
            payload,
        }
    }

    /// The acknowledgment record for this transaction.
    ///
    /// `repo_sequence` carries the assigned `shard_sequence`. In the drive
    /// path the two domains coincide one-for-one because the seam drives a
    /// single namespace with one frame per transaction; plan §4 transaction
    /// invariant 8 forbids interchanging them in *store* state, and this is
    /// harness bookkeeping outside the store, recorded here so a reader does
    /// not mistake it for the store conflating the two.
    fn ack_record(&self, seed: u64, shard_sequence: u64) -> AckRecord {
        AckRecord {
            repo_id: ObjectId(*namespace_for(seed).as_bytes()),
            operation_id: self.operation_id,
            operation_digest: object_id_for(
                "levcs-store-crash-driver/operation-digest/v1",
                seed,
                self.ordinal,
            ),
            receipt_digest: object_id_for(
                "levcs-store-crash-driver/receipt-digest/v1",
                seed,
                self.ordinal,
            ),
            repo_sequence: shard_sequence,
            blob_ids: vec![object_id_for(
                "levcs-store-crash-driver/blob/v1",
                seed,
                self.ordinal,
            )],
            tree_ids: vec![object_id_for(
                "levcs-store-crash-driver/tree/v1",
                seed,
                self.ordinal,
            )],
            commit_ids: vec![object_id_for(
                "levcs-store-crash-driver/commit/v1",
                seed,
                self.ordinal,
            )],
        }
    }
}

/// Byte offset at which a short write tears frame `victim` of a group.
///
/// Every frame in the scripted workload has the same payload length, so this
/// is exact arithmetic over the frozen `frame_total_len`, not a guess. Tearing
/// at the midpoint of the victim guarantees the trailer — the bytes that
/// certify the whole frame (scope 3.3) — is absent.
fn short_write_prefix_for(victim: usize) -> usize {
    let one = frame_total_len(SCRIPTED_PAYLOAD_LEN as u64) as usize;
    victim * one + one / 2
}

// ---------------------------------------------------------------------------
// Submission paths
// ---------------------------------------------------------------------------

/// Which API the scripted group goes through.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DrivePath {
    /// Wave A: the `store-internals` journal seam.
    Drive,
    /// Wave B: the production `StoreEngine::submit`.
    Submit,
}

impl DrivePath {
    fn parse(value: &str) -> Option<Self> {
        if value == "drive" {
            Some(DrivePath::Drive)
        } else if value == "submit" {
            Some(DrivePath::Submit)
        } else {
            None
        }
    }
}

/// Append one scripted group at the journal seam.
///
/// Wave A's submission call. Its production counterpart is
/// [`submit_through_engine`]; everything around the two — workload generation,
/// acknowledgment journaling, and classification — is shared, which is what
/// scope 4-A3 deliverable 1 means by "the two drive paths share one classifier;
/// only the submission call differs".
fn append_group_through_drive(
    drive: &mut ShardDrive,
    group: &[ScriptedTransaction],
    namespace: NamespaceId,
) -> Result<Vec<u64>, String> {
    let mut frames = Vec::with_capacity(group.len());
    for transaction in group {
        let frame = drive
            .build_frame(
                namespace,
                transaction.repo_sequence,
                transaction.payload.clone(),
            )
            .map_err(|e| format!("build_frame: {e}"))?;
        frames.push(frame);
    }
    drive
        .append_group_and_fence(&frames)
        .map_err(|e| format!("append_group_and_fence: {e}"))
}

// ---------------------------------------------------------------------------
// The production submit path: a live engine in the child
// ---------------------------------------------------------------------------
//
// Until this existed, `scripts/verify-store-recovery.sh` killed a writer that
// was appending and fencing a frame. That is one step of a publication, and it
// is not the step where the status root, the sequencer, the acknowledgment, and
// the checkpoint install are at risk, so every ordering hazard that lives only
// between the fence and the response went untested at any cycle count. The move
// was blocked on `StoreEngine::open` refusing to build an absent root; B1 landed
// that startup state, so the child can now open the production engine itself and
// the block is gone.

/// Signature bytes for the engine's commit evidence.
///
/// The store never verifies a signature — plan §5.1 forbids it from deciding
/// who may sign — so this does not need to be Ed25519, and the crash driver's
/// feature set deliberately does not carry `bench-harness`. What it does need
/// to be is a pure function of the digest it is handed, so a crash image is a
/// function of the seed and nothing else.
struct SoakSigner;

impl levcs_store::types::CommitEvidenceSigner for SoakSigner {
    fn key_epoch(&self) -> u64 {
        1
    }

    fn public_key(&self) -> [u8; 32] {
        [0x5a; 32]
    }

    fn sign_event(
        &self,
        signing_digest: &ObjectId,
    ) -> Result<[u8; 64], levcs_store::types::SignerError> {
        let mut signature = [0u8; 64];
        let first = blake3::hash(signing_digest.as_bytes());
        let second = blake3::hash(first.as_bytes());
        signature[..32].copy_from_slice(first.as_bytes());
        signature[32..].copy_from_slice(second.as_bytes());
        Ok(signature)
    }
}

/// Journal preallocation for a soak root.
///
/// Smaller than the shipping default for the same reason
/// [`DRIVE_PREALLOCATE_BYTES`] is: a hundred cycles each preallocating 256 MiB
/// would move a quarter of a terabyte to measure kills that land in the first
/// second, and the file is discarded when the cycle ends. It is the one
/// configured value here, and it is a bound on how long a cycle can run rather
/// than a change to what the store does — 4,000 transactions fit inside it,
/// against the 85 or so a cycle actually reaches, and a cycle that ran out
/// would say so through `child_stopped` rather than ending quietly.
const SOAK_PREALLOCATE_BYTES: u64 = 16 * 1024 * 1024;

/// Concurrent submitters, one repository each, unless told otherwise.
///
/// More than one, because a group of one is a group whose publication cannot be
/// torn: `torn_transactions` is a statement about a group whose frames are
/// neither wholly present nor wholly absent, and a soak that only ever formed
/// singleton groups would report it as zero for a reason that has nothing to do
/// with the store. Four rather than `group_len`, because the figure that has to
/// be reachable is a *kill inside a publication*, and every extra submitter
/// spends CPU the child needs to reach one.
const DEFAULT_SUBMITTERS: usize = 4;

/// One 1 KiB blob, one tree, one commit — the canonical single-commit
/// transaction, matching `bench/workloads/small-commit.toml`.
const SOAK_BLOB_BYTES: usize = 1024;
const SOAK_TREE_BYTES: usize = 96;
const SOAK_COMMIT_BYTES: usize = 192;

/// The options a submit-path root is created and reopened with.
///
/// One function, used by the child that writes the image and by the parent that
/// recovers it, so the two cannot disagree about the store they are talking
/// about.
///
/// **`max_index_runs` is left at the shipping default.** `store-bench` raises it
/// to a million and discloses the weakening, and this was written the same way
/// out of sympathy — then checked: a bounded soak of 4,000 transactions through
/// `submit` completes under the default ceiling of 64 with no refusal, so index
/// sealing keeps up and the raise bought nothing. A soak that configured around
/// a limit it never reached would be killing a writer inside a store nobody
/// ships, for no reason at all. If the ceiling is ever reached the cycle stops
/// on a `NotImplemented`, which `child_stopped` reports and the script fails on
/// — a limit that announces itself rather than one configured out of view.
fn submit_options(root: &Path, shard_count: u16, group_len: usize) -> StoreOptions {
    let mut options = StoreOptions::new(root);
    options.shard_count = shard_count;
    options.max_group_transactions = group_len.max(1) as u32;
    options.max_group_bytes = 8 * 1024 * 1024;
    options.max_group_idle = Duration::from_millis(2);
    options.journal_preallocate_bytes = SOAK_PREALLOCATE_BYTES;
    options.signer = Some(Arc::new(SoakSigner));
    options
}

/// A namespace routed to `shard`, found by search against the store's own
/// routing rule rather than by arithmetic this file would then own a copy of.
fn submit_namespace(
    seed: u64,
    submitter: u64,
    shard: u16,
    shard_count: u16,
) -> Result<NamespaceId, String> {
    for attempt in 0..8192u64 {
        let mut bytes = [0u8; 32];
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"levcs-store-crash-driver/submit-namespace/v1\0");
        hasher.update(&seed.to_le_bytes());
        hasher.update(&submitter.to_le_bytes());
        hasher.update(&attempt.to_le_bytes());
        hasher.finalize_xof().fill(&mut bytes);
        let namespace = NamespaceId(bytes);
        if StoreOptions::shard_of(&namespace, shard_count) == shard {
            return Ok(namespace);
        }
    }
    Err(format!(
        "no namespace routed to shard {shard} of {shard_count} in 8192 attempts"
    ))
}

/// The external acknowledgment journal for one submitter.
///
/// One journal per repository rather than one shared by every submitter, and
/// the reason is a measurement one rather than a stylistic one. `append_durable`
/// fences, so a shared journal is a lock every submitter queues behind for the
/// length of an `fsync`: with it in place exactly one submitter was ever inside
/// `submit`, every group the writer formed held one transaction, and
/// `torn_transactions` was structurally unable to observe a group torn in half.
/// Splitting the journal is what lets several publications actually overlap,
/// which is the state the kill is supposed to interrupt. The oracle is not
/// weakened by the split: every record still carries its `repo_id`, and the
/// classifier groups by that rather than by which file a record came out of.
fn ack_journal_for(base: &Path, submitter: u64) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".{submitter}"));
    PathBuf::from(name)
}

/// The genesis authority object of a soak repository.
fn submit_authority(namespace: &NamespaceId) -> (ObjectId, Vec<u8>) {
    let mut raw = vec![0u8; 64];
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"levcs-store-crash-driver/submit-authority/v1\0");
    hasher.update(namespace.as_bytes());
    hasher.finalize_xof().fill(&mut raw);
    (ObjectId(*blake3::hash(&raw).as_bytes()), raw)
}

fn submit_object(domain: &str, seed: &[u8], len: usize) -> (ObjectId, Vec<u8>) {
    let mut raw = vec![0u8; len];
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(seed);
    hasher.finalize_xof().fill(&mut raw);
    (ObjectId(*blake3::hash(&raw).as_bytes()), raw)
}

/// The operation identifier for one scripted submit-path transaction.
///
/// A pure function of `(seed, submitter, ordinal)` for the same reason
/// [`ScriptedTransaction`] is: the parent has to be able to name the operation
/// that was in flight when the child died, and a child that died reports
/// nothing.
fn submit_operation_id(seed: u64, submitter: u64, ordinal: u64) -> levcs_store::types::OperationId {
    let mut bytes = [0u8; 16];
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"levcs-store-crash-driver/submit-operation/v1\0");
    hasher.update(&seed.to_le_bytes());
    hasher.update(&submitter.to_le_bytes());
    hasher.update(&ordinal.to_le_bytes());
    hasher.finalize_xof().fill(&mut bytes);
    levcs_store::types::OperationId(bytes)
}

fn submit_evidence() -> levcs_protocol::v2::TransactionEvidenceV1 {
    levcs_protocol::v2::TransactionEvidenceV1::AdministrativeV1 {
        actor: [0x7e; 32],
        actor_key_epoch: 1,
        command_digest: ObjectId([0x33; 32]),
        signature: [0x44; 64],
    }
}

fn submit_now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// Drive one future to completion on this thread.
///
/// `levcs-store` starts no runtime and takes no executor dependency, so neither
/// does its crash driver. `None` is a real answer and not a failure: scope 6.3
/// makes a failure to wake a waiter a *hung request*, never an absent
/// transaction, and a harness that cannot represent a hang cannot report one.
fn block_on_until<F: std::future::Future>(future: F, deadline: Duration) -> Option<F::Output> {
    use std::task::{Context, Poll, Wake, Waker};

    struct ThreadWaker(std::thread::Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    let started = std::time::Instant::now();
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return Some(output),
            Poll::Pending => {
                let elapsed = started.elapsed();
                if elapsed >= deadline {
                    return None;
                }
                std::thread::park_timeout(deadline - elapsed);
            }
        }
    }
}

/// Submit one scripted transaction through `StoreEngine::submit`.
///
/// Wave B's submission call, and the production one: sequencer, signer, status
/// root, index, committed-root publication, and receipt. The typed ref CAS is
/// real and chained on the previous commit, so the sequencer evaluates a
/// precondition rather than waving one through.
#[allow(clippy::too_many_arguments)]
fn submit_through_engine(
    engine: &StoreEngine,
    namespace: NamespaceId,
    authority: ObjectId,
    branch: &str,
    expected: Option<ObjectId>,
    seed: u64,
    submitter: u64,
    ordinal: u64,
) -> Result<
    (
        levcs_store::types::CommitReceipt,
        ObjectId,
        ObjectId,
        ObjectId,
        ObjectId,
    ),
    SubmitOutcome,
> {
    use levcs_store::transaction::StagedObject;
    use levcs_store::types::PrivilegedConstruction;
    use levcs_store::ValidatedTransaction;

    let mut key = Vec::with_capacity(24);
    key.extend_from_slice(&seed.to_le_bytes());
    key.extend_from_slice(&submitter.to_le_bytes());
    key.extend_from_slice(&ordinal.to_le_bytes());

    let (blob, blob_raw) = submit_object(
        "levcs-store-crash-driver/submit-blob/v1",
        &key,
        SOAK_BLOB_BYTES,
    );
    let (tree, tree_raw) = submit_object(
        "levcs-store-crash-driver/submit-tree/v1",
        &key,
        SOAK_TREE_BYTES,
    );
    let (commit, commit_raw) = submit_object(
        "levcs-store-crash-driver/submit-commit/v1",
        &key,
        SOAK_COMMIT_BYTES,
    );
    let digest = ObjectId(*blake3::hash(&key).as_bytes());

    let transaction = ValidatedTransaction::builder(PrivilegedConstruction::assert_validated())
        .namespace(namespace)
        .operation(
            submit_operation_id(seed, submitter, ordinal),
            digest,
            submit_now_micros() + 600_000_000,
        )
        .objects(vec![
            StagedObject {
                id: blob,
                object_type: levcs_core::ObjectType::Blob,
                raw: blob_raw,
            },
            StagedObject {
                id: tree,
                object_type: levcs_core::ObjectType::Tree,
                raw: tree_raw,
            },
            StagedObject {
                id: commit,
                object_type: levcs_core::ObjectType::Commit,
                raw: commit_raw,
            },
        ])
        .refs(vec![levcs_protocol::v2::TypedRefCas {
            target: levcs_protocol::v2::RefTarget::Branch(branch.to_string()),
            expected,
            mutation: levcs_protocol::v2::RefMutation::Set(commit),
            force: false,
        }])
        .authority(Some(authority), Some(authority))
        .evidence(submit_evidence())
        .build()
        .map_err(|e| SubmitOutcome::Refused(format!("build push: {e}")))?;

    match block_on_until(engine.submit(transaction), Duration::from_secs(30)) {
        Some(Ok(receipt)) => Ok((receipt, digest, blob, tree, commit)),
        // Backpressure, not a refusal: scope §7 makes the queue bound a signal
        // to retry rather than an answer about the transaction. Counting it as
        // a refusal would end a cycle on the store working as specified.
        Some(Err(levcs_store::types::StoreError::Overloaded { .. })) => SubmitOutcome::retry(),
        Some(Err(error)) => Err(SubmitOutcome::Refused(format!("{error}"))),
        None => Err(SubmitOutcome::Hung),
    }
}

/// What a submit that did not produce a receipt was.
enum SubmitOutcome {
    /// The queue was full. The transaction was never admitted, so re-forming
    /// and re-submitting it is sound and the ordinal does not advance.
    Retry,
    /// The store answered, and the answer was not a receipt.
    Refused(String),
    /// No answer inside the deadline. A hung request is not an absent
    /// transaction and is reported as itself.
    Hung,
}

impl SubmitOutcome {
    fn retry<T>() -> Result<T, SubmitOutcome> {
        Err(SubmitOutcome::Retry)
    }
}

// ---------------------------------------------------------------------------
// The kill-site trace
// ---------------------------------------------------------------------------

/// An append-only record of the phase each submitter last reached.
///
/// It exists so that "the kill landed inside a publication" is an observation
/// rather than an argument. Three properties make it usable as evidence:
///
/// * it lives **outside the store root**, so it is not part of the crash image
///   and cannot change what recovery adopts;
/// * every line is one unbuffered `write` of a short buffer to an `O_APPEND`
///   descriptor, so `SIGKILL` and `_exit(3)` can land between lines but not
///   inside one, and a truncated trailing line is discarded by the reader
///   rather than parsed;
/// * it is **never fenced**. A trace that fsynced would change the timing of
///   the very workload it is measuring, and it does not need to survive
///   anything: `SIGKILL` and `_exit(3)` both leave completed `write` calls in
///   the page cache, and the parent reads them from the same kernel.
struct KillTrace {
    file: Option<Mutex<File>>,
}

impl KillTrace {
    fn open(path: Option<&Path>) -> Result<Self, String> {
        match path {
            None => Ok(Self { file: None }),
            Some(path) => {
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| format!("opening the kill trace {}: {e}", path.display()))?;
                Ok(Self {
                    file: Some(Mutex::new(file)),
                })
            }
        }
    }

    fn record(&self, line: &str) {
        if let Some(file) = self.file.as_ref() {
            let mut handle = file.lock().unwrap_or_else(|p| p.into_inner());
            // A failed trace write must not change what the workload does, and
            // it cannot be a silent hole either: the reader treats an absent
            // line as "this submitter never reached that phase", which is the
            // conservative reading in every classification below.
            let _ = handle.write_all(line.as_bytes());
        }
    }
}

/// The phase a submitter had reached when the process died.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum KillSite {
    /// `submit` had been called and had not returned.
    InsideSubmit,
    /// `submit` had returned a receipt that was not yet acknowledged.
    BetweenReceiptAndAcknowledgment,
    /// The acknowledgment was durable.
    AfterAcknowledgment,
}

impl KillSite {
    fn name(self) -> &'static str {
        match self {
            Self::InsideSubmit => "inside_submit",
            Self::BetweenReceiptAndAcknowledgment => "between_receipt_and_acknowledgment",
            Self::AfterAcknowledgment => "after_acknowledgment",
        }
    }
}

/// What the trace says about one cycle.
#[derive(Default)]
struct TraceReading {
    /// True once `StoreEngine::open` has returned in the child. Its absence
    /// means the kill landed inside root creation, where nothing has been
    /// promised and there is nothing to lose.
    opened: bool,
    /// True once every repository has been created.
    created: bool,
    /// The last phase each submitter reached, and the ordinal it was at.
    last: BTreeMap<u64, (KillSite, u64)>,
    /// A submit the store answered with something other than a receipt, or one
    /// that never answered. Either ends the cycle's workload for reasons that
    /// have nothing to do with the kill, so it is reported rather than left to
    /// look like a quiet run.
    stopped: Option<String>,
}

/// Read a kill trace, discarding an incomplete trailing line.
fn read_kill_trace(path: &Path) -> Result<TraceReading, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TraceReading::default())
        }
        Err(error) => {
            return Err(format!(
                "reading the kill trace {}: {error}",
                path.display()
            ))
        }
    };
    // Everything up to the last newline, and nothing after it. A line the
    // writer did not finish is not evidence, and parsing it would let a
    // partially written phase marker decide a classification.
    let complete = match bytes.iter().rposition(|byte| *byte == b'\n') {
        Some(index) => &bytes[..index],
        None => &[][..],
    };
    let text = std::str::from_utf8(complete)
        .map_err(|e| format!("the kill trace {} is not UTF-8: {e}", path.display()))?;

    let mut reading = TraceReading::default();
    for line in text.split('\n') {
        // A trace with nothing in it is the ordinary shape of a kill that
        // landed inside `StoreEngine::open`, and `split` yields one empty
        // string for it. Refusing that line — which is what this did until a
        // hundred-cycle run produced it at cycle 41 — turns the most common
        // early kill into a harness error and loses the cycle.
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        match fields.as_slice() {
            ["open"] => reading.opened = true,
            ["created"] => reading.created = true,
            ["submit", submitter, ordinal] => {
                reading.note(submitter, ordinal, KillSite::InsideSubmit)?;
            }
            ["receipt", submitter, ordinal, _sequence] => {
                reading.note(
                    submitter,
                    ordinal,
                    KillSite::BetweenReceiptAndAcknowledgment,
                )?;
            }
            ["ack", submitter, ordinal] => {
                reading.note(submitter, ordinal, KillSite::AfterAcknowledgment)?;
            }
            ["stopped", rest @ ..] => reading.stopped = Some(rest.join(" ")),
            _ => return Err(format!("unparsable kill-trace line {line:?}")),
        }
    }
    Ok(reading)
}

impl TraceReading {
    fn note(&mut self, submitter: &str, ordinal: &str, site: KillSite) -> Result<(), String> {
        let submitter = submitter
            .parse::<u64>()
            .map_err(|_| format!("unparsable submitter index {submitter:?}"))?;
        let ordinal = ordinal
            .parse::<u64>()
            .map_err(|_| format!("unparsable ordinal {ordinal:?}"))?;
        self.last.insert(submitter, (site, ordinal));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Arming
// ---------------------------------------------------------------------------

fn parse_action(value: &str) -> Option<FailpointAction> {
    if value == "continue" {
        Some(FailpointAction::Continue)
    } else if value == "fail" {
        Some(FailpointAction::Fail)
    } else if value == "panic" {
        Some(FailpointAction::Panic)
    } else if value == "hard-exit" {
        Some(FailpointAction::HardExit)
    } else {
        None
    }
}

/// Named physical faults, exactly the set scope 4-A3 deliverable 4 requires:
/// short write, `ENOSPC`, `EIO` on the fence, `EIO` on a positioned read, and
/// the unexpected-cursor condition that a short write plus a resumed append
/// produces. `dm-flakey` and power cuts are the reviewed root-only scripts of
/// plan §10 and belong to Phase 4/5; this is the userspace layer that lets the
/// matrix run unprivileged in CI.
fn parse_fault(value: &str, victim: usize) -> Result<Option<Fault>, String> {
    if value == "none" {
        return Ok(None);
    }
    if value == "short-write-tears-victim" {
        return Ok(Some(Fault::ShortWrite {
            prefix_bytes: short_write_prefix_for(victim),
        }));
    }
    if value == "no-space" {
        return Ok(Some(Fault::NoSpace));
    }
    if value == "fence-eio" {
        return Ok(Some(Fault::FenceEio));
    }
    if value == "read-eio" {
        return Ok(Some(Fault::ReadEio));
    }
    if value == "dir-sync-eio" {
        return Ok(Some(Fault::DirSyncEio));
    }
    if let Some(rest) = value.strip_prefix("short-write:") {
        let prefix_bytes = rest
            .parse::<usize>()
            .map_err(|_| format!("short-write: expects a byte count, got {rest:?}"))?;
        return Ok(Some(Fault::ShortWrite { prefix_bytes }));
    }
    Err(format!("unknown fault {value:?}"))
}

// ---------------------------------------------------------------------------
// Subcommand: append
// ---------------------------------------------------------------------------

struct AppendArgs {
    root: PathBuf,
    shard: u16,
    shard_count: u16,
    seed: u64,
    group_len: usize,
    /// Retained for the record even though the tear offset is computed in
    /// `parse_fault`: a campaign log that does not say which frame was the
    /// victim cannot be replayed.
    victim: usize,
    point: Option<Failpoint>,
    action: FailpointAction,
    fault: Option<Fault>,
    ack_journal: Option<PathBuf>,
    create: bool,
    path: DrivePath,
    /// Seal and install a manifest after the group is acknowledged.
    seal: bool,
    /// A fault armed immediately before that seal, so the seal/rotate/`CURRENT`
    /// ordering points of scope 3.4 and 3.5 can be attacked one at a time.
    seal_fault: Option<Fault>,
}

fn run_append(args: AppendArgs) -> ExitCode {
    // Deliberately still a refusal, and named as one. The eight Wave B
    // failpoint rows are driven through `StoreEngine::submit` in
    // `tests/crash_matrix.rs`, in process, because the four fields those rows
    // add are statements about a *live* engine that a dead child cannot be
    // asked about (scope 6.6 deliverable 2). Driving them from here instead
    // would need this subcommand to reproduce those in-process assertions
    // across a process boundary, which is a separate package. What the
    // carry-forward asked for — a `SIGKILL` that lands inside a real
    // publication — is closed by `soak --path submit` below, not by this.
    if args.path == DrivePath::Submit {
        eprintln!(
            "store-crash-driver: append --path submit is not wired: the Wave B failpoint \
             rows are driven in process by tests/crash_matrix.rs. The randomized SIGKILL \
             cycles do drive StoreEngine::submit — see `soak --path submit`."
        );
        println!("driver_phase=failed");
        return ExitCode::from(EX_USAGE);
    }
    let namespace = namespace_for(args.seed);
    let group: Vec<ScriptedTransaction> = (0..args.group_len as u64)
        .map(|ordinal| ScriptedTransaction::new(args.seed, ordinal))
        .collect();

    let mut drive = if args.create {
        match ShardDrive::create(&args.root, args.shard, args.shard_count) {
            Ok(drive) => drive,
            Err(error) => {
                eprintln!("store-crash-driver: create: {error}");
                return ExitCode::from(EX_DATAERR);
            }
        }
    } else {
        match ShardDrive::open_raw(&args.root, args.shard) {
            Ok(drive) => drive,
            Err(error) => {
                eprintln!("store-crash-driver: open_raw: {error}");
                return ExitCode::from(EX_DATAERR);
            }
        }
    };

    // Exclusive use of both registries, held for the rest of the run. This
    // process drives one shard on one thread, so the token is never contended
    // here — but `arm` requires it, and that is the point: the requirement is
    // what makes every arming site in the crate provably guarded rather than
    // guarded by whoever remembered.
    let serial = levcs_store::drive::faults::serial();

    // Arm last, immediately before the call under test, so nothing in setup
    // consumes the one-shot arming.
    if let Some(fault) = args.fault {
        levcs_store::drive::faults::arm(&serial, fault);
    }
    if let Some(point) = args.point {
        levcs_store::drive::points::arm(&serial, point, args.action);
    }

    println!("driver_schema=1");
    println!("driver_phase=submitting");
    println!("victim_frame={}", args.victim);
    println!("group_len={}", args.group_len);

    match append_group_through_drive(&mut drive, &group, namespace) {
        Ok(sequences) => {
            // The fence returned. Acknowledgment is permitted only after the
            // acknowledgment is itself durable, so the ACK journal append and
            // its own fence happen here, before anything counts the operation
            // (scope 4-A3 deliverable 5).
            if let Some(ack_path) = args.ack_journal.as_ref() {
                if let Err(error) = journal_acks(ack_path, args.seed, &group, &sequences) {
                    eprintln!("store-crash-driver: ack journal: {error}");
                    return ExitCode::from(EX_SOFTWARE);
                }
            }
            let rendered: Vec<String> = sequences.iter().map(|s| s.to_string()).collect();
            println!("driver_phase=acknowledged");
            println!("appended_sequences={}", rendered.join(","));
            println!("acknowledged_count={}", sequences.len());

            // Sealing after acknowledgment is where a directory-fsync failure
            // matters: the frames are already durable and already promised, so
            // a seal that fails must not be able to unmake either.
            if args.seal {
                if let Some(fault) = args.seal_fault {
                    levcs_store::drive::faults::arm(&serial, fault);
                }
                match drive.seal_and_install() {
                    Ok(generation) => println!("sealed_generation={generation}"),
                    Err(error) => {
                        eprintln!("store-crash-driver: seal: {error}");
                        println!("driver_phase=seal_failed");
                        return ExitCode::from(EX_DATAERR);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("store-crash-driver: {error}");
            println!("driver_phase=failed");
            ExitCode::from(EX_DATAERR)
        }
    }
}

fn journal_acks(
    path: &Path,
    seed: u64,
    group: &[ScriptedTransaction],
    sequences: &[u64],
) -> Result<(), String> {
    if sequences.len() != group.len() {
        return Err(format!(
            "the writer reported {} sequences for a group of {}",
            sequences.len(),
            group.len()
        ));
    }
    let mut journal = ExternalAckJournal::open(path).map_err(|e| e.to_string())?;
    for (transaction, sequence) in group.iter().zip(sequences.iter()) {
        journal
            .append_durable(&transaction.ack_record(seed, *sequence))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Subcommand: damage — deterministic physical crash-image generators
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DamageKind {
    SealedFrameCorruption,
    CrossShardJournalMovement,
}

impl DamageKind {
    fn parse(value: &str) -> Option<Self> {
        if value == "sealed-frame-corruption" {
            Some(Self::SealedFrameCorruption)
        } else if value == "cross-shard-journal-movement" {
            Some(Self::CrossShardJournalMovement)
        } else {
            None
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::SealedFrameCorruption => "sealed-frame-corruption",
            Self::CrossShardJournalMovement => "cross-shard-journal-movement",
        }
    }
}

struct DamageArgs {
    root: PathBuf,
    kind: DamageKind,
    shard: u16,
    source_shard: u16,
    destination_shard: u16,
}

/// Return the only file with `extension` under `directory`.
///
/// These generators deliberately require an unambiguous source image. Picking
/// an arbitrary segment or journal from a larger store would make a passing
/// campaign depend on directory iteration order and could mutate an
/// unreferenced artifact instead of the production authority.
fn only_file_with_extension(directory: &Path, extension: &str) -> Result<PathBuf, String> {
    let mut matches = Vec::new();
    let entries =
        fs::read_dir(directory).map_err(|e| format!("reading {}: {e}", directory.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|e| format!("reading an entry under {}: {e}", directory.display()))?
            .path();
        if path
            .extension()
            .is_some_and(|candidate| candidate == extension)
        {
            matches.push(path);
        }
    }
    matches.sort();
    if matches.len() != 1 {
        return Err(format!(
            "{} must contain exactly one .{extension} file, found {}",
            directory.display(),
            matches.len()
        ));
    }
    Ok(matches.pop().expect("length checked"))
}

fn sync_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| format!("syncing directory {}: {e}", path.display()))
}

fn run_damage(args: DamageArgs) -> ExitCode {
    println!("damage_schema=1");
    println!("damage_kind={}", args.kind.name());

    let result = match args.kind {
        DamageKind::SealedFrameCorruption => damage_sealed_frame(&args.root, args.shard),
        DamageKind::CrossShardJournalMovement => {
            damage_cross_shard_journal(&args.root, args.source_shard, args.destination_shard)
        }
    };

    match result {
        Ok(path) => {
            println!("damage_phase=complete");
            println!("damaged_path={}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("damage_phase=failed");
            eprintln!("store-crash-driver: damage: {error}");
            ExitCode::from(EX_DATAERR)
        }
    }
}

/// Flip one byte in the first sealed frame's payload and fence the mutation.
///
/// The source must be a real segment created by `ShardDrive::seal_and_install`;
/// the generator does not synthesize a footer, frame, manifest, or checksum.
/// The changed byte lies after both the journal and frame headers, so the
/// segment footer remains structurally valid while production frame
/// verification must reject the referenced authority.
fn damage_sealed_frame(root: &Path, shard: u16) -> Result<PathBuf, String> {
    let segments = root
        .join("shards")
        .join(format!("{shard:02}"))
        .join("segments");
    let segment = only_file_with_extension(&segments, "seg")?;
    let offset = (JOURNAL_HEADER_LEN + FRAME_HEADER_LEN) as u64;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&segment)
        .map_err(|e| format!("opening {}: {e}", segment.display()))?;
    if file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", segment.display()))?
        .len()
        <= offset
    {
        return Err(format!(
            "{} has no first-frame payload byte at offset {offset}",
            segment.display()
        ));
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seeking {}: {e}", segment.display()))?;
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte)
        .map_err(|e| format!("reading {}: {e}", segment.display()))?;
    byte[0] ^= 0x80;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seeking {}: {e}", segment.display()))?;
    file.write_all(&byte)
        .map_err(|e| format!("writing {}: {e}", segment.display()))?;
    file.sync_data()
        .map_err(|e| format!("fencing {}: {e}", segment.display()))?;
    sync_directory(&segments)?;
    Ok(segment)
}

/// Move the only active journal from one shard directory into another.
///
/// This reproduces the Wave A review's same-root cross-shard image. A footer
/// cannot detect it: the journal header's `shard_index` is the authority, and
/// production recovery must bind that value to the directory it is opening.
fn damage_cross_shard_journal(
    root: &Path,
    source_shard: u16,
    destination_shard: u16,
) -> Result<PathBuf, String> {
    if source_shard == destination_shard {
        return Err("source and destination shards must differ".to_string());
    }
    let shards = root.join("shards");
    let source_dir = shards.join(format!("{source_shard:02}")).join("active");
    let destination_dir = shards
        .join(format!("{destination_shard:02}"))
        .join("active");
    let source = only_file_with_extension(&source_dir, "journal")?;
    let name = source
        .file_name()
        .ok_or_else(|| format!("{} has no file name", source.display()))?;
    let destination = destination_dir.join(name);
    if destination.exists() {
        return Err(format!(
            "destination {} is already occupied",
            destination.display()
        ));
    }
    fs::rename(&source, &destination).map_err(|e| {
        format!(
            "moving {} to {}: {e}",
            source.display(),
            destination.display()
        )
    })?;
    sync_directory(&source_dir)?;
    sync_directory(&destination_dir)?;
    Ok(destination)
}

// ---------------------------------------------------------------------------
// Subcommand: soak
// ---------------------------------------------------------------------------

struct SoakArgs {
    root: PathBuf,
    shard: u16,
    shard_count: u16,
    seed: u64,
    group_len: usize,
    ack_journal: PathBuf,
    max_groups: u64,
    path: DrivePath,
    /// Concurrent submitters on the submit path, one repository each.
    ///
    /// One repository per submitter, not one shared by all of them, and that is
    /// what makes the accounting exact rather than approximately right: within
    /// a repository the acknowledgment order is the sequence order, because one
    /// thread submits and acknowledges in a loop, so `classify_adopted_set` can
    /// be applied to the recovered sequences in acknowledgment order and a
    /// regression means what it says. Two submitters sharing a repository would
    /// interleave receipts, and every out-of-order acknowledgment would read as
    /// a sequence regression the store never made.
    submitters: usize,
    /// Where the child records the phase each submitter last reached.
    trace: Option<PathBuf>,
}

/// Append groups until something kills the process.
///
/// This is what `scripts/verify-store-recovery.sh` drives for its randomized
/// `SIGKILL` cycles. There is no failpoint and no injected fault: the fault is
/// the signal, and the property under test is that every acknowledgment
/// already in the external journal survives.
fn run_soak(args: SoakArgs) -> ExitCode {
    match args.path {
        DrivePath::Drive => run_soak_drive(args),
        DrivePath::Submit => run_soak_submit(args),
    }
}

fn run_soak_drive(args: SoakArgs) -> ExitCode {
    let namespace = namespace_for(args.seed);

    let mut drive = match ShardDrive::create(&args.root, args.shard, args.shard_count) {
        Ok(drive) => drive,
        Err(_) => match ShardDrive::open_raw(&args.root, args.shard) {
            Ok(drive) => drive,
            Err(error) => {
                eprintln!("store-crash-driver: soak open: {error}");
                return ExitCode::from(EX_DATAERR);
            }
        },
    };

    let mut journal = match ExternalAckJournal::open(&args.ack_journal) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("store-crash-driver: soak ack journal: {error}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };

    println!("driver_schema=1");
    println!("driver_phase=soaking");

    let group_bytes = frame_total_len(SCRIPTED_PAYLOAD_LEN as u64) * args.group_len as u64;
    let mut journal_bytes = JOURNAL_HEADER_LEN as u64;

    let mut ordinal = 0u64;
    let mut groups = 0u64;
    while groups < args.max_groups {
        // Rotate rather than stop. A soak that ran out of journal after three
        // seconds would only ever be killed during an append, and the
        // randomized cycles would never sample a kill during a seal or a
        // manifest install — which are the ordering points scope 5 charter
        // item 5 says to attack.
        if journal_bytes + group_bytes > DRIVE_PREALLOCATE_BYTES {
            if let Err(error) = drive.seal_and_install() {
                eprintln!("store-crash-driver: soak seal: {error}");
                return ExitCode::from(EX_DATAERR);
            }
            journal_bytes = JOURNAL_HEADER_LEN as u64;
        }
        journal_bytes += group_bytes;

        let group: Vec<ScriptedTransaction> = (0..args.group_len as u64)
            .map(|offset| ScriptedTransaction::new(args.seed, ordinal + offset))
            .collect();
        let sequences = match append_group_through_drive(&mut drive, &group, namespace) {
            Ok(sequences) => sequences,
            Err(error) => {
                eprintln!("store-crash-driver: soak submit: {error}");
                return ExitCode::from(EX_DATAERR);
            }
        };
        for (transaction, sequence) in group.iter().zip(sequences.iter()) {
            if let Err(error) =
                journal.append_durable(&transaction.ack_record(args.seed, *sequence))
            {
                eprintln!("store-crash-driver: soak ack: {error}");
                return ExitCode::from(EX_SOFTWARE);
            }
        }
        ordinal += args.group_len as u64;
        groups += 1;
    }
    println!("driver_phase=soak_complete");
    println!("soak_groups={groups}");
    ExitCode::SUCCESS
}

/// Submit transactions through the production engine until something kills the
/// process.
///
/// The whole point of this function is *where* the kill can land. On the drive
/// path the only thing in flight is a frame append and its fence; here the
/// thing in flight is a publication — sequence, sign, append, fence, remove the
/// status entry, CAS the committed root, wake the waiter, hand back the receipt
/// — and the acknowledgment that follows it. Every ordering hazard between
/// those steps is now inside the kill window, and `reconcile --path submit`
/// reports which of them the kill actually reached rather than assuming it
/// reached any.
fn run_soak_submit(args: SoakArgs) -> ExitCode {
    use levcs_store::transaction::StagedObject;
    use levcs_store::types::PrivilegedConstruction;
    use levcs_store::ValidatedTransaction;
    use std::sync::atomic::{AtomicBool, Ordering};

    let trace = match KillTrace::open(args.trace.as_deref()) {
        Ok(trace) => trace,
        Err(error) => {
            eprintln!("store-crash-driver: {error}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };

    println!("driver_schema=1");
    println!("driver_phase=soaking");
    println!("soak_path=submit");

    let submitters = args.submitters.max(1);
    let namespaces: Vec<NamespaceId> = {
        let mut collected = Vec::with_capacity(submitters);
        for submitter in 0..submitters as u64 {
            match submit_namespace(args.seed, submitter, args.shard, args.shard_count) {
                Ok(namespace) => collected.push(namespace),
                Err(error) => {
                    eprintln!("store-crash-driver: soak namespace: {error}");
                    return ExitCode::from(EX_SOFTWARE);
                }
            }
        }
        collected
    };

    // The store the cycle is about is built by the entry point a consumer
    // calls. Nothing here seeds a root: B1 landed `StoreEngine::open`'s startup
    // state 1, which is the block this whole move was waiting on, and a soak
    // that seeded its own root would be killing a writer inside a store
    // production never built.
    let engine =
        match StoreEngine::open(submit_options(&args.root, args.shard_count, args.group_len)) {
            Ok(engine) => engine,
            Err(error) => {
                eprintln!("store-crash-driver: soak open: {error}");
                return ExitCode::from(EX_DATAERR);
            }
        };
    // Recorded *after* `open` returns, so its absence is a fact about the
    // cycle: the kill landed inside root creation, before any repository
    // existed and before anything could be promised.
    trace.record("open\n");

    for (submitter, namespace) in namespaces.iter().enumerate() {
        let (authority, raw) = submit_authority(namespace);
        let transaction = ValidatedTransaction::builder(PrivilegedConstruction::assert_validated())
            .namespace(*namespace)
            .operation(
                submit_operation_id(args.seed, submitter as u64, 0),
                ObjectId(*namespace.as_bytes()),
                submit_now_micros() + 600_000_000,
            )
            .create_repository(authority)
            .objects(vec![StagedObject {
                id: authority,
                object_type: levcs_core::ObjectType::Authority,
                raw,
            }])
            .refs(Vec::new())
            .authority(None, Some(authority))
            .evidence(submit_evidence())
            .build();
        let transaction = match transaction {
            Ok(transaction) => transaction,
            Err(error) => {
                eprintln!("store-crash-driver: soak build create: {error}");
                return ExitCode::from(EX_SOFTWARE);
            }
        };
        match block_on_until(engine.submit(transaction), Duration::from_secs(30)) {
            Some(Ok(_)) => {}
            Some(Err(error)) => {
                eprintln!("store-crash-driver: soak create repository {submitter}: {error}");
                return ExitCode::from(EX_DATAERR);
            }
            None => {
                eprintln!("store-crash-driver: soak create repository {submitter} never completed");
                return ExitCode::from(EX_DATAERR);
            }
        }
    }
    trace.record("created\n");

    // Repository creation is deliberately **not** acknowledged. It is setup,
    // its receipt is never promised to anyone, and journaling it would put a
    // sequence in the acknowledgment record that no submitter loop produced —
    // which would then have to be excused in the classifier rather than simply
    // absent from it.
    let stop = AtomicBool::new(false);
    let failed: Mutex<Option<String>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for (submitter, namespace) in namespaces.iter().enumerate() {
            let engine = &engine;
            let trace = &trace;
            let stop = &stop;
            let failed = &failed;
            let namespace = *namespace;
            let seed = args.seed;
            let max = args.max_groups;
            let ack_base = args.ack_journal.clone();
            scope.spawn(move || {
                let submitter = submitter as u64;
                let mut journal =
                    match ExternalAckJournal::open(&ack_journal_for(&ack_base, submitter)) {
                        Ok(journal) => journal,
                        Err(error) => {
                            *failed.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(format!("soak ack journal {submitter}: {error}"));
                            stop.store(true, Ordering::Relaxed);
                            return;
                        }
                    };
                let (authority, _) = submit_authority(&namespace);
                let branch = format!("refs/heads/soak-{submitter}");
                let mut expected: Option<ObjectId> = None;
                let mut ordinal = 1u64;
                while ordinal <= max && !stop.load(Ordering::Relaxed) {
                    trace.record(&format!("submit {submitter} {ordinal}\n"));
                    let submitted = submit_through_engine(
                        engine, namespace, authority, &branch, expected, seed, submitter, ordinal,
                    );
                    let (receipt, digest, blob, tree, commit) = match submitted {
                        Ok(values) => values,
                        Err(SubmitOutcome::Retry) => {
                            std::thread::yield_now();
                            continue;
                        }
                        Err(SubmitOutcome::Refused(reason)) => {
                            trace.record(&format!(
                                "stopped submitter {submitter} ordinal {ordinal} refused {reason}\n"
                            ));
                            stop.store(true, Ordering::Relaxed);
                            return;
                        }
                        Err(SubmitOutcome::Hung) => {
                            trace.record(&format!(
                                "stopped submitter {submitter} ordinal {ordinal} hung\n"
                            ));
                            stop.store(true, Ordering::Relaxed);
                            return;
                        }
                    };
                    // First thing after the receipt and before anything else,
                    // so the window in which a kill is misread as "inside
                    // submit" is a handful of instructions rather than the
                    // whole acknowledgment.
                    trace.record(&format!(
                        "receipt {submitter} {ordinal} {}\n",
                        receipt.repo_sequence
                    ));

                    // Acknowledgment is permitted only once the acknowledgment
                    // is itself durable, so this happens before anything counts
                    // the operation (scope 4-A3 deliverable 5).
                    let record = AckRecord {
                        repo_id: ObjectId(*namespace.as_bytes()),
                        operation_id: submit_operation_id(seed, submitter, ordinal).0,
                        operation_digest: digest,
                        receipt_digest: ObjectId(*blake3::hash(&receipt.operation_id.0).as_bytes()),
                        repo_sequence: receipt.repo_sequence,
                        blob_ids: vec![blob],
                        tree_ids: vec![tree],
                        commit_ids: vec![commit],
                    };
                    if let Err(error) = journal.append_durable(&record) {
                        trace.record(&format!(
                            "stopped submitter {submitter} ordinal {ordinal} unaccounted {error}\n"
                        ));
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                    trace.record(&format!("ack {submitter} {ordinal}\n"));
                    expected = Some(commit);
                    ordinal += 1;
                }
            });
        }
    });

    // Reached only when `--max-groups` bounded the run or a submitter stopped.
    // The randomized cycles never get here, which is the point: the fault is
    // the signal.
    if let Some(failure) = failed.into_inner().unwrap_or_else(|p| p.into_inner()) {
        eprintln!("store-crash-driver: {failure}");
        return ExitCode::from(EX_SOFTWARE);
    }
    println!("driver_phase=soak_complete");
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// Subcommand: reconcile — the shared classifier
// ---------------------------------------------------------------------------

struct ReconcileArgs {
    root: PathBuf,
    shard: u16,
    shard_count: u16,
    seed: u64,
    group_len: usize,
    submitters: usize,
    ack_journal: Option<PathBuf>,
    trace: Option<PathBuf>,
    path: DrivePath,
    /// A fault armed immediately before production recovery runs.
    ///
    /// `Fault::ReadEio` is the one that matters: the frozen profile has
    /// `write_cache = enabled` and `power_loss_protection = false`, so the
    /// device can return `EIO` for a write it acknowledged. Scope 3.8 step 5
    /// requires recovery to treat that as "the tail ends here", never as a
    /// fatal store error — getting it wrong turns an ordinary crash into an
    /// unopenable store. Arming it in *this* process rather than the writer's
    /// is not a detail: the fault registry is process-global, and recovery
    /// runs here.
    fault: Option<Fault>,
}

/// What a reopen through production recovery observed.
///
/// The two readers below produce exactly this and nothing else, so the
/// classification, the printing, and the refusal happen once rather than once
/// per path. A second copy of the refusal block is how a path acquires a
/// threshold the other one does not have.
#[derive(Default)]
struct Reopened {
    /// The sequences the recovered store holds, **one run per sequence
    /// domain**, each in the order the store reported them.
    ///
    /// A vector of runs rather than one flat vector because
    /// `classify_adopted_set` is a statement about a single monotone domain:
    /// concatenating two repositories' sequences would manufacture a regression
    /// at every boundary. The drive path has exactly one run — the shard's
    /// adopted frames — and the submit path has one per repository.
    runs: Vec<Vec<u64>>,
    /// Acknowledged operations the recovered store cannot account for.
    acknowledged_loss: u64,
    /// What was lost, named so a failure can be reproduced rather than counted.
    lost: Vec<String>,
    ack_records: u64,
    /// Reader-specific observations, printed verbatim as `key=value`.
    detail: Vec<(String, String)>,
    /// Findings only this reader can name.
    ///
    /// Carried out rather than returned as an error, because a reader that
    /// refused on the spot would skip the printing: the script dumps this
    /// summary when a cycle fails, and a summary missing every counter is a
    /// failure nobody can reproduce. The shared block prints first and refuses
    /// afterwards, so a refusal never costs the evidence for it.
    refusals: Vec<String>,
}

impl Reopened {
    fn note(&mut self, key: &str, value: impl std::fmt::Display) {
        self.detail.push((key.to_string(), value.to_string()));
    }
}

/// What recovery concluded, plus the external reconciliation.
///
/// `acknowledged_loss` is the only detector for a device that lost a *fenced*
/// write (scope 3.8). Recovery cannot distinguish that from an unfenced tail
/// by inspection — nothing on the device says so. A non-zero value here is a
/// hardware finding that invalidates the run; it is never a store bug to
/// tolerate, and the harness must not "handle" it.
fn run_reconcile(args: ReconcileArgs) -> ExitCode {
    println!("reconcile_schema=1");
    println!("shard={}", args.shard);
    println!(
        "reconcile_path={}",
        match args.path {
            DrivePath::Drive => "drive",
            DrivePath::Submit => "submit",
        }
    );

    // Same token, same reason as `run_append`. Armed before the reopen because
    // that is the call under test here, and nothing in this function reads the
    // funnel ahead of it that could consume the one-shot arming.
    let serial = levcs_store::drive::faults::serial();
    if let Some(fault) = args.fault {
        levcs_store::drive::faults::arm(&serial, fault);
    }

    let observed = match args.path {
        DrivePath::Drive => reopen_through_drive(&args),
        DrivePath::Submit => reopen_through_engine(&args),
    };
    let observed = match observed {
        Ok(observed) => observed,
        Err(failure) => {
            println!("recovery_ok=false");
            println!("recovery_error={}", failure.reason);
            eprintln!("store-crash-driver: recovery: {}", failure.reason);
            return ExitCode::from(failure.code);
        }
    };
    println!("recovery_ok=true");
    for (key, value) in &observed.detail {
        println!("{key}={value}");
    }

    let adopted_count: usize = observed.runs.iter().map(Vec::len).sum();
    let rendered: Vec<String> = observed
        .runs
        .iter()
        .map(|run| {
            run.iter()
                .map(u64::to_string)
                .collect::<Vec<String>>()
                .join(",")
        })
        .collect();
    println!("adopted_count={adopted_count}");
    // Runs are separated by `;` and members by `,`. The drive path emits one
    // run, so its line is byte-identical to the one it emitted before.
    println!("adopted_sequences={}", rendered.join(";"));

    // The adopted set must be a strictly increasing contiguous run. Checking
    // only for forward gaps — the defect this replaces — accepts
    // `0,1,2,3,0,1,2,3` and calls it a contiguous prefix.
    //
    // The three faults are reported apart because they are different findings.
    // A hole means recovery adopted a frame sitting after an incomplete one,
    // which recovery step 6 forbids unconditionally; it is published as
    // `torn_transactions` because what it publishes is a group whose frames are
    // neither wholly present nor wholly absent. A duplicate or a regression
    // means the same frames were adopted twice, which is a different bug — a
    // segment counted alongside the journal that supersedes it, say — and
    // folding it into `torn_transactions` would misname it.
    let mut sequences = AdoptedSetReport::default();
    for run in &observed.runs {
        let report = classify_adopted_set(run);
        sequences.duplicates += report.duplicates;
        sequences.regressions += report.regressions;
        sequences.forward_gaps += report.forward_gaps;
        sequences.missing_sequences += report.missing_sequences;
        if sequences.first_fault.is_none() {
            sequences.first_fault = report.first_fault;
        }
    }
    println!("torn_transactions={}", sequences.missing_sequences);
    println!("adopted_forward_gaps={}", sequences.forward_gaps);
    println!("adopted_duplicates={}", sequences.duplicates);
    println!("adopted_regressions={}", sequences.regressions);
    println!("prefix_contiguous={}", sequences.is_strictly_contiguous());
    match &sequences.first_fault {
        Some(fault) => println!("first_sequence_fault={fault:?}"),
        None => println!("first_sequence_fault=none"),
    }

    println!("ack_records={}", observed.ack_records);
    println!("acknowledged_loss={}", observed.acknowledged_loss);
    println!("lost_sequences={}", observed.lost.join(","));

    if observed.acknowledged_loss != 0 {
        eprintln!(
            "store-crash-driver: {} acknowledged operation(s) are absent from the recovered \
             store. Per scope 3.8 this is a hardware finding that invalidates the run, not a \
             store bug to tolerate.",
            observed.acknowledged_loss
        );
        return ExitCode::from(EX_DATAERR);
    }
    if sequences.forward_gaps != 0 {
        eprintln!(
            "store-crash-driver: recovery adopted a frame past a hole ({:?}); recovery step 6 \
             forbids it",
            sequences.first_fault
        );
        return ExitCode::from(EX_DATAERR);
    }
    if sequences.repeated_adoptions() != 0 {
        eprintln!(
            "store-crash-driver: recovery adopted the same sequence twice ({:?}); the adopted set \
             must be strictly increasing, and a repeat means a frame was counted twice rather \
             than a group torn once",
            sequences.first_fault
        );
        return ExitCode::from(EX_DATAERR);
    }
    // Reader-specific findings last, and printed rather than returned, so the
    // counters above are on stdout whatever this decides.
    for refusal in &observed.refusals {
        eprintln!("store-crash-driver: {refusal}");
    }
    if !observed.refusals.is_empty() {
        return ExitCode::from(EX_DATAERR);
    }
    ExitCode::SUCCESS
}

/// A reopen that produced no observation, and the exit code that names why.
struct ReopenFailure {
    reason: String,
    code: u8,
}

/// Wave A's reader: what the journal seam adopted.
fn reopen_through_drive(args: &ReconcileArgs) -> Result<Reopened, ReopenFailure> {
    let recovery: DriveRecovery = ShardDrive::reopen_through_recovery(&args.root, args.shard)
        .map_err(|error| ReopenFailure {
            reason: error.to_string(),
            code: EX_DATAERR,
        })?;

    let mut observed = Reopened {
        runs: vec![recovery.adopted_shard_sequences.clone()],
        ..Reopened::default()
    };
    match recovery.tail_stop_offset {
        Some(offset) => observed.note("tail_stop_offset", offset),
        None => observed.note("tail_stop_offset", "none"),
    }
    observed.note("quarantined_bytes", recovery.quarantined_bytes);
    observed.note("used_manifest_fallback", recovery.used_manifest_fallback);

    if let Some(ack_path) = args.ack_journal.as_ref() {
        let records = ExternalAckJournal::recover(ack_path).map_err(|error| ReopenFailure {
            reason: format!("ack journal: {error}"),
            code: EX_SOFTWARE,
        })?;
        let adopted: std::collections::BTreeSet<u64> =
            recovery.adopted_shard_sequences.iter().copied().collect();
        observed.ack_records = records.len() as u64;
        for record in &records {
            if !adopted.contains(&record.repo_sequence) {
                observed.acknowledged_loss += 1;
                observed.lost.push(record.repo_sequence.to_string());
            }
        }
    }
    Ok(observed)
}

/// Wave B's reader: what the production store says about every acknowledged
/// operation, plus where in a publication the kill landed.
///
/// The reopen is `StoreEngine::open`, so production recovery runs — the same
/// call a restarting instance makes — and the readback is
/// `StoreEngine::transaction_status`, so an acknowledgment is reconciled
/// against the store's own answer about the operation rather than against a
/// sequence number's membership in a set. That difference is the whole point of
/// moving off the journal seam: a sequence can be adopted while the status root
/// and the committed root disagree about what it published, and only the status
/// read can see that.
fn reopen_through_engine(args: &ReconcileArgs) -> Result<Reopened, ReopenFailure> {
    use levcs_store::types::TransactionStatus as Status;

    let mut observed = Reopened::default();

    // What the child managed to reach. Read before the engine is opened, so a
    // cycle that died inside root creation is classified from the trace rather
    // than from an `open` that is entitled to refuse an unfinished root.
    let reading = match args.trace.as_ref() {
        Some(path) => read_kill_trace(path).map_err(|reason| ReopenFailure {
            reason,
            code: EX_SOFTWARE,
        })?,
        None => TraceReading::default(),
    };
    // The trace is written by the child and read here; a submitter index it
    // names that this reconcile was not told about would mean the two processes
    // disagree about the workload, and every namespace derived below would then
    // be derived for a submitter that does not exist.
    if let Some(&stray) = reading
        .last
        .keys()
        .find(|submitter| **submitter >= args.submitters.max(1) as u64)
    {
        return Err(ReopenFailure {
            reason: format!(
                "the kill trace names submitter {stray} but this reconcile was told there \
                 are {}. The child and the parent disagree about the workload, so nothing \
                 derived from the seed describes the image on disk.",
                args.submitters.max(1)
            ),
            code: EX_SOFTWARE,
        });
    }
    observed.note("child_opened_store", reading.opened);
    observed.note("child_created_repositories", reading.created);
    match &reading.stopped {
        Some(reason) => observed.note("child_stopped", reason),
        None => observed.note("child_stopped", "none"),
    }
    if !reading.opened {
        // `StoreEngine::open` had not returned, so no repository existed, no
        // transaction was sequenced, and nothing was acknowledged. There is
        // nothing to reconcile and — startup state 2 being a named B1
        // deliverable rather than a promise — nothing this reader may demand of
        // a half-built root. Reported as its own outcome so a run whose kills
        // all land here is visible rather than looking like clean cycles.
        observed.note("submit_reconciled", false);
        return Ok(observed);
    }

    let engine = StoreEngine::open(submit_options(&args.root, args.shard_count, args.group_len))
        .map_err(|error| ReopenFailure {
            reason: error.to_string(),
            code: EX_DATAERR,
        })?;

    // One journal per submitter, recovered in submitter order. A journal that
    // does not exist is a submitter that never acknowledged anything, which is
    // an ordinary outcome of a kill: it promised nothing, so there is nothing
    // to reconcile for it. A journal that exists and cannot be recovered is
    // not, and is refused.
    let mut records: Vec<AckRecord> = Vec::new();
    if let Some(base) = args.ack_journal.as_ref() {
        for submitter in 0..args.submitters.max(1) as u64 {
            let path = ack_journal_for(base, submitter);
            if !path.exists() {
                continue;
            }
            let recovered = ExternalAckJournal::recover(&path).map_err(|error| ReopenFailure {
                reason: format!("ack journal {}: {error}", path.display()),
                code: EX_SOFTWARE,
            })?;
            records.extend(recovered);
        }
    }
    observed.ack_records = records.len() as u64;

    // Grouped by repository, in acknowledgment order. `ExternalAckJournal`
    // returns records in append order and one thread appends per repository, so
    // within a group this is submission order — which is what makes a
    // regression in the recovered sequences mean the store went backwards
    // rather than the harness having interleaved two writers.
    let mut promised: BTreeMap<[u8; 32], Vec<&AckRecord>> = BTreeMap::new();
    for record in &records {
        promised.entry(record.repo_id.0).or_default().push(record);
    }

    let mut reassigned = 0u64;
    for (repo, records) in &promised {
        let namespace = NamespaceId(*repo);

        // The harness's own promise record must itself be a contiguous run
        // before a subset of it can be read as one. A hole here is a harness or
        // sequencer finding at *submit* time and would make every conclusion
        // drawn from the recovered subset meaningless, so it is refused by name
        // rather than folded into `torn_transactions`.
        let promised_sequences: Vec<u64> = records.iter().map(|r| r.repo_sequence).collect();
        let promise = classify_adopted_set(&promised_sequences);
        if !promise.is_strictly_contiguous() {
            observed.refusals.push(format!(
                "the acknowledgments for repository {} are not a contiguous run ({:?}); the \
                 recovered subset cannot be read as a prefix of a record that is not one",
                hex::encode(repo),
                promise.first_fault
            ));
        }

        let mut committed = Vec::with_capacity(records.len());
        for record in records {
            let operation = levcs_store::types::OperationId(record.operation_id);
            // Every variant named. A fallback arm would fold "the store refused
            // the read" into "the operation is missing", and those are
            // different findings: the first invalidates the reconciliation, the
            // second invalidates the run.
            match engine.transaction_status(namespace, operation) {
                Ok(Status::Committed(receipt)) => {
                    if receipt.repo_sequence != record.repo_sequence {
                        reassigned += 1;
                    }
                    committed.push(receipt.repo_sequence);
                }
                Ok(Status::Unknown)
                | Ok(Status::Resolving { .. })
                | Ok(Status::Pending { .. })
                | Ok(Status::Expired { .. }) => {
                    observed.acknowledged_loss += 1;
                    observed
                        .lost
                        .push(format!("{}", hex::encode(record.operation_id)));
                }
                Err(error) => {
                    return Err(ReopenFailure {
                        reason: format!(
                            "reading back acknowledged operation {} failed: {error}. The \
                             reconciliation cannot distinguish a lost commit from a failed \
                             read, so the cycle is void rather than counted.",
                            hex::encode(record.operation_id)
                        ),
                        code: EX_DATAERR,
                    })
                }
            }
        }
        observed.runs.push(committed);
    }
    observed.note("sequence_reassignments", reassigned);

    // Where the kill landed, from the store rather than from the clock.
    //
    // A submitter whose last trace line is `submit` never held its receipt. If
    // the recovered store nonetheless reports that operation `Committed`, its
    // group was fenced and published before the process died, so the kill fell
    // strictly between the durable fence and the response — the window this
    // whole re-point exists to reach. If it reports anything else, the kill
    // fell at or before the fence, which is the window the journal seam already
    // covered.
    let mut inside_publication = 0u64;
    let mut before_fence = 0u64;
    let mut unacknowledged_receipts = 0u64;
    let mut sites = Vec::new();
    for (submitter, (site, ordinal)) in &reading.last {
        sites.push(format!("{submitter}:{}:{ordinal}", site.name()));
        if *site == KillSite::AfterAcknowledgment {
            continue;
        }
        let namespace = submit_namespace(args.seed, *submitter, args.shard, args.shard_count)
            .map_err(|reason| ReopenFailure {
                reason,
                code: EX_SOFTWARE,
            })?;
        let operation = submit_operation_id(args.seed, *submitter, *ordinal);
        let status = engine
            .transaction_status(namespace, operation)
            .map_err(|error| ReopenFailure {
                reason: format!("reading back the in-flight operation failed: {error}"),
                code: EX_DATAERR,
            })?;
        let durable = matches!(status, Status::Committed(_));
        match (site, durable) {
            (KillSite::InsideSubmit, true) => inside_publication += 1,
            (KillSite::InsideSubmit, false) => before_fence += 1,
            // The receipt was in the caller's hand and the acknowledgment was
            // not yet durable. Counted apart because it is the *other* half of
            // the window: nothing was promised, so nothing may be expected to
            // survive, and a harness that expected it would be asserting a
            // guarantee the store does not make.
            (KillSite::BetweenReceiptAndAcknowledgment, _) => unacknowledged_receipts += 1,
            (KillSite::AfterAcknowledgment, _) => {}
        }
    }
    observed.note("kill_sites", sites.join(","));
    observed.note("killed_inside_publication", inside_publication);
    observed.note("killed_at_or_before_fence", before_fence);
    observed.note("killed_before_acknowledgment", unacknowledged_receipts);
    observed.note("submit_reconciled", true);

    if reassigned != 0 {
        observed.refusals.push(format!(
            "{reassigned} acknowledged operation(s) read back under a different repo_sequence \
             than the receipt that acknowledged them. A durable sequence that moves is not a \
             recovered store, whatever the status says."
        ));
    }
    Ok(observed)
}

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

struct Args {
    subcommand: String,
    values: Vec<(String, String)>,
}

impl Args {
    fn parse(mut raw: impl Iterator<Item = String>) -> Result<Self, String> {
        let subcommand = raw.next().ok_or_else(|| "missing subcommand".to_string())?;
        let mut values = Vec::new();
        while let Some(flag) = raw.next() {
            let name = flag
                .strip_prefix("--")
                .ok_or_else(|| format!("expected a --flag, got {flag:?}"))?
                .to_string();
            if name == "create" || name == "seal" {
                values.push((name, "true".to_string()));
                continue;
            }
            let value = raw
                .next()
                .ok_or_else(|| format!("--{name} requires a value"))?;
            values.push((name, value));
        }
        Ok(Self { subcommand, values })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn required(&self, name: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("--{name} is required"))
    }

    fn parsed<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.get(name) {
            Some(value) => value
                .parse::<T>()
                .map_err(|_| format!("--{name} has an invalid value {value:?}")),
            None => Ok(default),
        }
    }
}

const USAGE: &str = "\
store-crash-driver <append|damage|soak|reconcile> [flags]

  append     --root P --shard N [--shard-count N] [--create] --seed U64
             --group-len N [--victim N] [--point NAME] [--action ACTION]
             [--fault FAULT] [--ack-journal P] [--path drive|submit]
             [--seal] [--seal-fault FAULT]
  damage     --root P --kind sealed-frame-corruption [--shard N]
  damage     --root P --kind cross-shard-journal-movement
             [--source-shard N] [--destination-shard N]
  soak       --root P --shard N [--shard-count N] --seed U64 --group-len N
             --ack-journal P [--max-groups N] [--path drive|submit]
             [--submitters N] [--trace P]
  reconcile  --root P --shard N [--ack-journal P] [--fault FAULT]
             [--path drive|submit] [--seed U64] [--group-len N]
             [--shard-count N] [--submitters N] [--trace P]

  ACTION  continue | fail | panic | hard-exit
  FAULT   none | short-write-tears-victim | short-write:BYTES | no-space
          | fence-eio | read-eio | dir-sync-eio
";

fn main() -> ExitCode {
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("store-crash-driver: {error}\n\n{USAGE}");
            return ExitCode::from(EX_USAGE);
        }
    };

    match dispatch(&args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("store-crash-driver: {error}\n\n{USAGE}");
            ExitCode::from(EX_USAGE)
        }
    }
}

fn dispatch(args: &Args) -> Result<ExitCode, String> {
    if args.subcommand == "append" {
        let victim = args.parsed::<usize>("victim", 0)?;
        let point = match args.get("point") {
            Some(name) => Some(
                Failpoint::from_name(name).ok_or_else(|| format!("unknown failpoint {name:?}"))?,
            ),
            None => None,
        };
        let action = match args.get("action") {
            Some(value) => {
                parse_action(value).ok_or_else(|| format!("unknown action {value:?}"))?
            }
            None => FailpointAction::HardExit,
        };
        let fault = parse_fault(args.get("fault").unwrap_or("none"), victim)?;
        let path = DrivePath::parse(args.get("path").unwrap_or("drive"))
            .ok_or_else(|| "--path must be drive or submit".to_string())?;
        return Ok(run_append(AppendArgs {
            root: PathBuf::from(args.required("root")?),
            shard: args.parsed::<u16>("shard", 0)?,
            shard_count: args.parsed::<u16>("shard-count", 1)?,
            seed: args.parsed::<u64>("seed", 0)?,
            group_len: args.parsed::<usize>("group-len", 1)?,
            victim,
            point,
            action,
            fault,
            ack_journal: args.get("ack-journal").map(PathBuf::from),
            create: args.get("create").is_some(),
            path,
            seal: args.get("seal").is_some(),
            seal_fault: parse_fault(args.get("seal-fault").unwrap_or("none"), victim)?,
        }));
    }

    if args.subcommand == "soak" {
        let path = DrivePath::parse(args.get("path").unwrap_or("drive"))
            .ok_or_else(|| "--path must be drive or submit".to_string())?;
        return Ok(run_soak(SoakArgs {
            root: PathBuf::from(args.required("root")?),
            shard: args.parsed::<u16>("shard", 0)?,
            shard_count: args.parsed::<u16>("shard-count", 1)?,
            seed: args.parsed::<u64>("seed", 0)?,
            group_len: args.parsed::<usize>("group-len", 8)?,
            ack_journal: PathBuf::from(args.required("ack-journal")?),
            max_groups: args.parsed::<u64>("max-groups", u64::MAX)?,
            path,
            submitters: args.parsed::<usize>("submitters", DEFAULT_SUBMITTERS)?,
            trace: args.get("trace").map(PathBuf::from),
        }));
    }

    if args.subcommand == "damage" {
        let kind_name = args.required("kind")?;
        let kind = DamageKind::parse(kind_name)
            .ok_or_else(|| format!("unknown damage kind {kind_name:?}"))?;
        return Ok(run_damage(DamageArgs {
            root: PathBuf::from(args.required("root")?),
            kind,
            shard: args.parsed::<u16>("shard", 0)?,
            source_shard: args.parsed::<u16>("source-shard", 1)?,
            destination_shard: args.parsed::<u16>("destination-shard", 0)?,
        }));
    }

    if args.subcommand == "reconcile" {
        let path = DrivePath::parse(args.get("path").unwrap_or("drive"))
            .ok_or_else(|| "--path must be drive or submit".to_string())?;
        return Ok(run_reconcile(ReconcileArgs {
            root: PathBuf::from(args.required("root")?),
            shard: args.parsed::<u16>("shard", 0)?,
            shard_count: args.parsed::<u16>("shard-count", 1)?,
            seed: args.parsed::<u64>("seed", 0)?,
            group_len: args.parsed::<usize>("group-len", 8)?,
            submitters: args.parsed::<usize>("submitters", DEFAULT_SUBMITTERS)?,
            ack_journal: args.get("ack-journal").map(PathBuf::from),
            trace: args.get("trace").map(PathBuf::from),
            path,
            fault: parse_fault(args.get("fault").unwrap_or("none"), 0)?,
        }));
    }

    Err(format!("unknown subcommand {:?}", args.subcommand))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_transactions_are_a_pure_function_of_seed_and_ordinal() {
        let a = ScriptedTransaction::new(7, 3);
        let b = ScriptedTransaction::new(7, 3);
        assert_eq!(a.operation_id, b.operation_id);
        assert_eq!(a.payload, b.payload);
        assert_eq!(a.repo_sequence, b.repo_sequence);

        let other = ScriptedTransaction::new(8, 3);
        assert_ne!(
            a.payload, other.payload,
            "a different seed must give a different workload, or two campaigns \
             would share a corpus"
        );
    }

    #[test]
    fn the_ack_record_is_canonical_and_round_trips() {
        let transaction = ScriptedTransaction::new(11, 0);
        let record = transaction.ack_record(11, 42);
        assert_eq!(record.repo_sequence, 42);
        // `ExternalAckJournal` rejects a record whose triplets are not unique
        // or whose counts disagree; encoding proves this one is canonical.
        ExternalAckJournal::encoded_record_len(&record).expect("record must be canonical");
    }

    #[test]
    fn the_short_write_tears_the_victim_frame_and_leaves_earlier_frames_whole() {
        let one = frame_total_len(SCRIPTED_PAYLOAD_LEN as u64) as usize;
        for victim in 0..8 {
            let prefix = short_write_prefix_for(victim);
            assert_eq!(
                prefix / one,
                victim,
                "the truncation must land inside frame {victim}"
            );
            assert!(
                prefix % one > 0 && prefix % one < one,
                "the victim must be genuinely partial, never absent and never whole"
            );
            assert!(
                prefix % one < one - 48,
                "the tear must remove the 48-byte trailer, which is what makes \
                 the frame incomplete under scope 3.3 condition 4"
            );
        }
    }

    #[test]
    fn every_named_fault_parses_and_an_unknown_one_is_refused() {
        for name in [
            "none",
            "short-write-tears-victim",
            "no-space",
            "fence-eio",
            "read-eio",
            "dir-sync-eio",
            "short-write:17",
        ] {
            parse_fault(name, 0).unwrap_or_else(|e| panic!("{name} must parse: {e}"));
        }
        assert!(parse_fault("dm-flakey", 0).is_err());
    }

    #[test]
    fn every_failpoint_action_parses_by_name() {
        assert_eq!(parse_action("continue"), Some(FailpointAction::Continue));
        assert_eq!(parse_action("fail"), Some(FailpointAction::Fail));
        assert_eq!(parse_action("panic"), Some(FailpointAction::Panic));
        assert_eq!(parse_action("hard-exit"), Some(FailpointAction::HardExit));
        assert_eq!(parse_action("explode"), None);
    }

    /// Write `bytes` to a scratch file and read it back as a kill trace.
    fn trace_of(bytes: &str) -> Result<TraceReading, String> {
        let directory = std::env::temp_dir().join(format!(
            "levcs-crash-driver-trace-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&directory).expect("scratch directory");
        let path = directory.join("trace");
        fs::write(&path, bytes).expect("writing the scratch trace");
        let reading = read_kill_trace(&path);
        fs::remove_dir_all(&directory).ok();
        reading
    }

    /// A kill inside `StoreEngine::open` leaves an empty trace, and that is an
    /// ordinary cycle rather than a harness error.
    ///
    /// It read as an error until a hundred-cycle run produced it: the reader
    /// refused the single empty line `split` yields for an empty file, the
    /// reconcile exited 70 before printing anything, and the script counted a
    /// recovery failure for a store that had simply not finished being created.
    #[test]
    fn an_empty_kill_trace_is_a_cycle_that_never_opened_a_store() {
        let reading = trace_of("").expect("an empty trace is readable");
        assert!(!reading.opened);
        assert!(!reading.created);
        assert!(reading.last.is_empty());
        assert!(reading.stopped.is_none());

        // And so is an absent one: the child is killed before it can create the
        // file at all.
        let absent = read_kill_trace(Path::new("/nonexistent/levcs/kill/trace"))
            .expect("an absent trace is readable");
        assert!(!absent.opened);
    }

    /// The last phase each submitter reached is what the reader keeps, and a
    /// line the writer did not finish is not evidence.
    #[test]
    fn the_kill_trace_keeps_the_last_complete_phase_per_submitter() {
        let reading =
            trace_of("open\ncreated\nsubmit 0 1\nreceipt 0 1 1\nack 0 1\nsubmit 0 2\nsubmit 1 1\n")
                .expect("a complete trace is readable");
        assert!(reading.opened && reading.created);
        assert_eq!(reading.last.get(&0), Some(&(KillSite::InsideSubmit, 2)));
        assert_eq!(reading.last.get(&1), Some(&(KillSite::InsideSubmit, 1)));

        // The same trace with the writer killed midway through the final line.
        // Parsing the fragment would report submitter 0 as still inside a
        // submit it had already returned from, which is precisely the
        // misclassification `killed_inside_publication` must not make.
        let torn = trace_of("open\ncreated\nsubmit 0 1\nreceipt 0 1 1\nack 0 1\nsub")
            .expect("a torn trace is readable");
        assert_eq!(
            torn.last.get(&0),
            Some(&(KillSite::AfterAcknowledgment, 1)),
            "an unterminated line must be discarded, not parsed"
        );
    }

    /// A line the reader does not recognise is a refusal, never a skip.
    ///
    /// A trace it silently ignored could report a submitter as killed one phase
    /// earlier than it was, and the whole point of the file is that the phase
    /// is what it says.
    #[test]
    fn an_unrecognised_kill_trace_line_is_refused() {
        assert!(trace_of("open\nfenced 0 1\n").is_err());
        assert!(trace_of("open\nsubmit 0\n").is_err());
        assert!(trace_of("open\nsubmit zero 1\n").is_err());
        let stopped = trace_of("open\nstopped submitter 0 ordinal 3 refused nope\n")
            .expect("a stop reason is readable");
        assert_eq!(
            stopped.stopped.as_deref(),
            Some("submitter 0 ordinal 3 refused nope")
        );
    }

    /// One acknowledgment journal per submitter, distinct by name.
    #[test]
    fn each_submitter_acknowledges_into_its_own_journal() {
        let base = Path::new("/tmp/cycle-7.ack");
        assert_eq!(
            ack_journal_for(base, 0),
            PathBuf::from("/tmp/cycle-7.ack.0")
        );
        assert_ne!(ack_journal_for(base, 0), ack_journal_for(base, 1));
    }

    /// The submit path's identities are a pure function of the seed, so the
    /// parent can name the operation that was in flight when the child died —
    /// and a child that died reports nothing.
    #[test]
    fn submit_path_identities_are_a_pure_function_of_seed_submitter_and_ordinal() {
        assert_eq!(
            submit_operation_id(9, 2, 5).0,
            submit_operation_id(9, 2, 5).0
        );
        assert_ne!(
            submit_operation_id(9, 2, 5).0,
            submit_operation_id(9, 3, 5).0
        );
        assert_ne!(
            submit_operation_id(9, 2, 5).0,
            submit_operation_id(9, 2, 6).0
        );
        assert_ne!(
            submit_operation_id(8, 2, 5).0,
            submit_operation_id(9, 2, 5).0
        );

        let namespace = submit_namespace(9, 2, 0, 4).expect("a routed namespace");
        assert_eq!(namespace, submit_namespace(9, 2, 0, 4).expect("stable"));
        assert_eq!(
            levcs_store::StoreOptions::shard_of(&namespace, 4),
            0,
            "a namespace that does not route to the shard under test would put \
             the workload somewhere the reconcile never looks"
        );
    }

    #[test]
    fn argument_parsing_refuses_a_bare_positional_and_a_dangling_flag() {
        let owned = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        assert!(Args::parse(owned(&["append", "root"]).into_iter()).is_err());
        assert!(Args::parse(owned(&["append", "--root"]).into_iter()).is_err());
        let args = Args::parse(owned(&["append", "--root", "/tmp/x", "--create"]).into_iter())
            .expect("valid");
        assert_eq!(args.get("root"), Some("/tmp/x"));
        assert_eq!(args.get("create"), Some("true"));
    }
}
