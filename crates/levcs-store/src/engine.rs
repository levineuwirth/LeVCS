// SPDX-FileCopyrightText: 2026 Levi Neuwirth
// SPDX-License-Identifier: Apache-2.0

//! `StoreEngine`: shard routing, startup and recovery, lifecycle, and the
//! `ArcSwap` committed/status roots.
//!
//! One [`RecoverySession`] holds the root lock across all shards. A writer
//! per shard groups validated submissions, fences their journal append, and
//! publishes the shard's new state into the committed root. A repository
//! snapshot captures one committed root for the lifetime of the read.
//!
//! # The ordering that matters most in this file
//!
//! Scope 6.3 steps 7, 8, and 9, in that order and never another. The committed
//! root is published first, the status entries are removed second, and waiters
//! are woken third. Removing a status entry before the receipt is visible
//! manufactures `Unknown` for a transaction that is already durable — the
//! exact race the mandatory committed-root B read exists to close, reintroduced
//! from the write side where no read can fix it. Waking before publication
//! would let a caller act on a receipt no other reader can see yet.

use std::collections::BTreeMap;
use std::sync::atomic::{fence, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, TrySendError};
use im::Vector;
use levcs_core::{ObjectId, ObjectType};
use levcs_protocol::oracle::{self, AppendDeadlinePhase, DeadlineDecision};
use levcs_protocol::v2::{
    self as protocol, AppliedRefV1, CommittedTransactionV1, DurabilityResultV1, RefMutation,
    RefStateV1, SignedCommittedTransactionV1, StagedProjectionInstallV1,
};

use crate::checkpoint::{ReceiptRecord, RefRecord};
use crate::completion::SharedCompletion;
use crate::failpoints::{self, Failpoint, FailpointAction};
use crate::format::{
    frame_total_len, object_type_code, Frame, FrameHeader, FrameObjectV1, FrameObjectsV1,
    FrameReceiptFieldsV1, Manifest, RepositoryCreateV1, TailRange, TransactionFramePayloadV1,
    JOURNAL_HEADER_LEN,
};
use crate::index::{
    delta_pressure, DeltaPressure, IndexDelta, IndexKey, IndexLocation, IndexRun, IndexRunBuilder,
    NamespaceCatalog, NamespaceLifecycle, NamespaceRecord, NamespaceStorageMode,
};
use std::path::{Path, PathBuf};

use crate::journal::{GroupBuilder, Journal};
use crate::options::StoreOptions;
use crate::recovery::{RecoveredShard, RecoveryConfig, RecoverySession};
use crate::roots::{
    CommittedRoot, GenerationId, GenerationMap, LayeredObjectIndex, OperationKey,
    OperationStatusMetricSnapshot, OperationStatusMetrics, OperationStatusRoot, PinnedFile,
    RepoMap, RepoState, RetainedGeneration, RetainedIndexRun, RetainedReceipt,
    RetainedSegment as RootRetainedSegment, RetainedTail, ShardSequenceMap, ShardSubtree,
    StatusEntry, StatusReservation, TerminalStatusEntry, TerminalStatusMap, TypedRefMap,
};
use crate::segment::{self, RootLayout, SegmentReader};
use crate::snapshot::RepoSnapshot;
use crate::staging::{
    ProjectionAdoptionOutcome, ProjectionRecoveryResolver, ProjectionStaging,
    RecoveredProjectionArtifacts,
};
use crate::transaction::{AdoptionSlot, ValidatedTransaction};
use crate::types::{
    CommitEvidenceSigner, CommitReceipt, DurabilityCounterSnapshot, DurabilityCounters,
    NamespaceId, OperationId, PendingPhase, StoreError, TransactionStatus,
};

/// The durable transaction service.
///
/// Owns one `ArcSwap<CommittedRoot>` and one bounded
/// `ArcSwap<OperationStatusRoot>`; neither uses `RwLock<Arc<_>>` (plan §5.1).
/// The committed-root swap is the visibility boundary.
pub struct StoreEngine {
    shared: Arc<EngineShared>,
    shards: Vec<ShardHandle>,
}

/// A held checkpoint export lease. Pins the referenced generation's segments,
/// indexes, and checkpoints against reclamation until dropped.
///
/// The pin is the exact `RetainedGeneration` each shard published, so it holds
/// open file descriptors for segments and checkpoints and the mappings behind
/// index runs — the same objects the committed root pins, kept alive
/// independently of it. Count-based retention cannot stand in for this: two
/// further checkpoints prune the generation this lease names, and a lease that
/// stopped being true after two unrelated operations would not be a lease.
///
/// Nothing reads the field, and that is what it is for. Holding it is the whole
/// contract; dropping it releases the pin.
pub struct CheckpointLease {
    #[allow(dead_code)]
    generations: Vec<Arc<RetainedGeneration>>,
}

impl std::fmt::Debug for StoreEngine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoreEngine")
            .field("root", &self.shared.options.root)
            .field("shard_count", &self.shared.shard_count)
            .finish_non_exhaustive()
    }
}

/// Everything a shard writer and a reader share.
///
/// The [`RecoverySession`] is in here rather than in `StoreEngine` for one
/// reason: it holds the root-wide `LOCK`, and it must stay held for exactly as
/// long as anything in this process can write to the root. Tying its lifetime
/// to the shared state rather than to the handle makes "the lock outlives every
/// writer" a fact about ownership instead of a rule about drop order.
struct EngineShared {
    options: StoreOptions,
    signer: Arc<dyn CommitEvidenceSigner>,
    shard_count: u16,
    root_uuid: [u8; 16],
    committed: ArcSwap<CommittedRoot>,
    status: ArcSwap<OperationStatusRoot>,
    status_metrics: OperationStatusMetrics,
    /// The one `ProjectionStaging` for this root.
    ///
    /// Constructed exactly once, by [`StoreEngine::open`], under the already
    /// held [`RecoverySession`], and kept alive for exactly as long as that
    /// session holds `LOCK`. Staging's ceilings are root-global, and a second
    /// handle built outside the lock would carry its own independent accounting
    /// — two handles, or two processes, each admitting up to the full global
    /// limit. Ownership here is what makes "root-global" true rather than
    /// asserted.
    staging: Arc<ProjectionStaging>,
    /// Shared with [`EngineShared::staging`], which retains its own clone.
    /// Whichever is dropped last releases `LOCK`.
    _session: Arc<RecoverySession>,
    /// What startup state 1 actually cost, or `None` when this open did not
    /// initialize.
    ///
    /// Charter item 7: "state 1 created the tree and fsynced it" is otherwise
    /// a claim about [`initialize_root_state_1`] rather than an observation. A
    /// test that opens an absent root can read the directory fsyncs the
    /// initialization performed instead of inferring them from the tree it
    /// left behind — and, just as importantly, an open of state 2 can assert
    /// this is `None`, which is the only direct evidence that reopening a
    /// formatted root writes nothing.
    ///
    /// `#[cfg(test)]` because exposing it is a frozen-surface change; see the
    /// interface request in this deliverable's report.
    #[cfg(test)]
    initialization: Option<DurabilityCounterSnapshot>,
    /// What recovery concluded about each shard during this open, in shard
    /// order.
    ///
    /// The engine consumes these reports and keeps only their effects, which
    /// is right for production and leaves nothing to compare against the drive
    /// seam — `DriveRecovery` retains its report precisely so the two can be
    /// compared, and the engine side had no counterpart. `#[cfg(test)]` for
    /// the same reason as [`EngineShared::initialization`].
    /// Names of index runs this session's recovery reclaimed, per shard.
    ///
    /// The `.idx` a reclamation leaves on the device is forensic evidence the
    /// recovery report points at (contract review 2026-07-30-G), and
    /// compaction's sweep spares these names for the lifetime of the session
    /// that reported them. Kept as names rather than the whole reports — the
    /// engine consumes reports and keeps only their effects, and this is the
    /// one effect production needs.
    reclaimed_run_names: Vec<(u16, String)>,
    /// The whole reports, for a build that checks recovery and not for one
    /// that serves: a report lists every sequence recovery adopted, which is
    /// one integer per frame in the root.
    #[cfg(any(test, feature = "store-internals"))]
    recovery_reports: Vec<crate::recovery::ShardRecoveryReport>,
    /// Observed committed-root CAS contention.
    ///
    /// Charter item 7: the re-merge path is otherwise only reachable as a race,
    /// so a test that claims to have exercised it has to be able to count it.
    #[cfg(test)]
    root_cas_retries: std::sync::atomic::AtomicU64,
}

struct ShardHandle {
    /// `Option` so `Drop` can close the channel before joining. A shard thread
    /// exits on disconnect, so dropping the sender is the shutdown signal.
    submissions: Option<Sender<Command>>,
    thread: Option<JoinHandle<()>>,
    /// **Not reachable from outside the crate yet.** The counters are the only
    /// witness for "one fence per group", and B4's harness will need them
    /// through the public API; adding a public accessor is a frozen-surface
    /// change and therefore an interface request, not an edit. In-crate tests
    /// read them today.
    #[cfg_attr(not(test), allow(dead_code))]
    counters: Arc<DurabilityCounters>,
}

struct Submission {
    transaction: ValidatedTransaction,
    completion: SharedCompletion,
}

/// What a shard writer accepts, on the one channel that reaches it.
///
/// A checkpoint is a message rather than a lock taken from the caller's thread
/// because the writer thread is the only thing that may touch the journal, the
/// open group, or the shard's publication path. Sending it here is also what
/// makes "at a group boundary" structural: the loop publishes any open group
/// before it runs one, so a checkpoint cannot advance the committed sequence
/// past frames that are still unfenced.
#[allow(
    clippy::large_enum_variant,
    reason = "Submit is the variant every transaction sends; boxing it to match a \
              checkpoint's size would add an allocation to each submission"
)]
enum Command {
    Submit(Submission),
    Checkpoint(Sender<Result<Option<Arc<RetainedGeneration>>, StoreError>>),
}

impl StoreEngine {
    /// Open or initialize a store root.
    ///
    /// Handles plan §5.2's four startup states explicitly and in order, with
    /// no inference: absent-or-empty initializes; a valid `FORMAT` opens
    /// through production recovery; a recognized non-empty legacy layout
    /// without `FORMAT` is refused with the exact `migrate-store` command; and
    /// every other non-empty unrecognized layout is refused without
    /// modification. It never infers legacy state merely from a missing
    /// marker.
    ///
    /// If initialization was interrupted, the engine recognizes the marker it
    /// installed and resumes under the root lock. See `classify_root` for
    /// the read-only checks that precede any writes.
    ///
    /// Recovery runs through **one** [`RecoverySession`] for every shard, and
    /// that session then moves into the engine. `LOCK` is root-wide: taking
    /// and dropping one lock per shard would leave a window between two shard
    /// recoveries, and another between the last recovery and readiness, in
    /// which a second process could enter and invalidate the root this one is
    /// about to publish.
    pub fn open(options: StoreOptions) -> Result<Self, StoreError> {
        // Configuration is validated first: an invalid configuration must fail
        // startup regardless of what is on disk, and validating after touching
        // the root would make the refusal depend on the root's state.
        options.validate()?;

        // Hoisted above every root access on purpose. This used to run after
        // the `FORMAT` probe, which was harmless while state 1 refused — but
        // now that an absent root is *initialized*, a signerless configuration
        // reaching this point would have already created a tree, written
        // `FORMAT`, and fsynced the parent before failing. A configuration
        // error must not be able to leave a root behind.
        let signer = options.signer.clone().ok_or_else(|| {
            StoreError::InvalidConfiguration(
                "a CommitEvidenceSigner must be registered by instance composition before the \
                 engine can sequence a transaction"
                    .into(),
            )
        })?;

        let layout = RootLayout::new(&options.root);
        #[cfg_attr(not(test), allow(unused_variables))]
        let initialization = match classify_root(&layout)? {
            // Both reach the same code because they are the same state: a root
            // that has never finished initializing. The second one only carries
            // residue this code path wrote, and `initialize_root_state_1`
            // re-decides which it is under the lock before it writes anything.
            RootStartupState::AbsentOrEmpty | RootStartupState::InterruptedInitialization => {
                Some(initialize_root_state_1(&layout, &options)?)
            }
            RootStartupState::Formatted => None,
            // Only a recognized legacy root gets the migration diagnostic.
            RootStartupState::LegacyInstance => return Err(legacy_layout_refusal(&options.root)),
            RootStartupState::UnrecognizedLayout => {
                return Err(unrecognized_layout_refusal(&options.root))
            }
        };

        let session = RecoverySession::open(&options.root)?;
        if session.shard_count() != options.shard_count {
            // Scope 2.5: the topology is frozen into FORMAT for the life of
            // the root. A silent reroute would move repositories between
            // shards, and per-repository sequence ownership is only sound
            // while a repository's shard assignment never moves.
            return Err(StoreError::FormatMismatch(format!(
                "root was initialized with {} shards but this process is configured for {}",
                session.shard_count(),
                options.shard_count
            )));
        }

        // The single `ProjectionStaging` for this root, built here and nowhere
        // else. It is constructed *after* the session has taken `LOCK` and
        // *before* any shard is recovered, because it is recovery's projection
        // resolver: a committed staged-install frame cannot become ready
        // without it, and a resolver constructed after recovery would be a
        // resolver recovery never had. It then lives in `EngineShared` for
        // exactly as long as the session does.
        //
        // The session is wrapped first because staging *keeps* the lease
        // rather than being shown it: a caller may hold staging, a stage
        // session, or an adoption pin after this engine is gone, and each can
        // still write under the root. Sharing the lease is what makes the lock
        // outlive every writer rather than every *shard* writer.
        let session = Arc::new(session);
        let staging_durability = Arc::new(DurabilityCounters::default());
        let staging = ProjectionStaging::open(
            Arc::clone(&session),
            options.clone(),
            Arc::clone(&staging_durability),
        )?;

        // The configuration borrows `staging`, and that borrow ends with this
        // block, before anything below moves or shares it.
        let recovered = {
            let config = RecoveryConfig::from_store_options(&options)
                .with_projection_recovery_resolver(staging.as_ref());
            let mut recovered = Vec::with_capacity(session.shard_count() as usize);
            for shard in 0..session.shard_count() {
                recovered.push(session.recover_shard(shard, &config)?);
            }
            recovered
        };

        // Scope 3.8 step 12. Readiness is a computed field of each shard's
        // report; a shard that is not ready is not a shard this engine may
        // publish a root from.
        for shard in &recovered {
            if !shard.report.ready {
                return Err(StoreError::RecoveryRequired);
            }
        }

        let root = initial_committed_root(&recovered)?;
        let shared = Arc::new(EngineShared {
            shard_count: session.shard_count(),
            root_uuid: session.root_uuid(),
            signer,
            committed: ArcSwap::from(Arc::new(root)),
            status: ArcSwap::from(Arc::new(OperationStatusRoot::new(
                options.max_status_entries,
            ))),
            status_metrics: OperationStatusMetrics::default(),
            options,
            staging,
            _session: session,
            reclaimed_run_names: recovered
                .iter()
                .flat_map(|shard| {
                    let shard_index = shard.report.shard_index;
                    shard
                        .report
                        .reclaimed_index_runs
                        .iter()
                        .filter_map(move |path| {
                            path.file_name()
                                .and_then(|name| name.to_str())
                                .map(|name| (shard_index, name.to_string()))
                        })
                })
                .collect(),
            #[cfg(test)]
            initialization,
            #[cfg(any(test, feature = "store-internals"))]
            recovery_reports: recovered.iter().map(|shard| shard.report.clone()).collect(),
            #[cfg(test)]
            root_cas_retries: std::sync::atomic::AtomicU64::new(0),
        });

        let mut shards = Vec::with_capacity(recovered.len());
        for shard in recovered {
            shards.push(spawn_shard_writer(Arc::clone(&shared), shard)?);
        }

        Ok(Self { shared, shards })
    }

    /// The one [`ProjectionStaging`] for this root.
    ///
    /// Staging is reached *through* the engine rather than constructed beside
    /// it because its ceilings are root-global and its constructor demands
    /// proof of the root lock, which this engine holds. A caller that opened
    /// its own would be a second accountant for one root — see the note on
    /// [`EngineShared::staging`].
    ///
    /// **Borrowing here guarantees nothing about lifetimes**, and an earlier
    /// version of this comment claimed it did. The returned reference cannot
    /// escape, but an `Arc::clone` of it can, and so can a
    /// `ProjectionStageSession` or an adoption pin — both of which own a clone.
    /// Any of them can still write under the root after this engine is gone.
    /// What actually holds is ownership: [`ProjectionStaging`] retains a clone
    /// of the `RecoverySession` lease, so `LOCK` is released when the last of
    /// them is dropped rather than when the engine is.
    ///
    /// This is the production path, not a test hook. Staging a projection and
    /// adopting it are two halves of one flow — `begin`/`put_chunk`/`seal`
    /// here, then [`ValidatedTransactionBuilder::adopt_projection`] and
    /// [`Self::submit`] — and the descriptor and pin that join them are only
    /// issued by this object.
    pub fn staging(&self) -> &Arc<ProjectionStaging> {
        &self.shared.staging
    }

    /// Acquire exactly one committed root and derive a repository view from
    /// it. Readers never observe an index entry newer than their captured
    /// root (plan §5.3).
    pub fn snapshot(&self, repo: NamespaceId) -> Result<RepoSnapshot, StoreError> {
        // `load_full` and not `load`: the snapshot outlives this call, so it
        // must own the generation it read rather than borrow the slot. That
        // ownership is the whole retention guarantee -- see the note on
        // `RepoSnapshot`.
        //
        // One load, so the snapshot is a single point in the publication
        // order. Resolving the repository from a second load could pair one
        // generation's `RepoState` with another's index.
        RepoSnapshot::capture(
            self.shared.committed.load_full(),
            repo,
            StoreOptions::shard_of(&repo, self.shared.shard_count),
        )
    }

    /// Submit a validated transaction for sequencing, group append, fence, and
    /// publication.
    ///
    /// Returns only after the durable sequence is fenced and the committed
    /// root published. A success response means every reachable object and ref
    /// in the receipt survives immediate power loss (plan §4 transaction
    /// invariant 3).
    pub async fn submit(&self, txn: ValidatedTransaction) -> Result<CommitReceipt, StoreError> {
        let shard = StoreOptions::shard_of(&txn.namespace, self.shared.shard_count);
        let handle = self
            .shards
            .get(shard as usize)
            .ok_or_else(|| StoreError::Corruption(format!("shard {shard} has no writer")))?;
        let sender = handle.submissions.as_ref().ok_or(StoreError::NotReady)?;

        let completion = SharedCompletion::new();
        let waiter = completion.subscribe();
        let submission = Command::Submit(Submission {
            transaction: txn,
            completion,
        });
        // The queue bound is backpressure, not a wait. Blocking the caller's
        // task inside a crate that starts no runtime would hand the store a
        // scheduling decision that belongs to its embedder (plan §7).
        match sender.try_send(submission) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return Err(StoreError::Overloaded {
                    limit: "shard_submission_queue",
                    retry_after_micros: self
                        .shared
                        .options
                        .max_group_idle
                        .as_micros()
                        .try_into()
                        .unwrap_or(u64::MAX),
                })
            }
            // The writer thread is gone, which in this slice means the process
            // is shutting down or the thread panicked inside the poison
            // window. Either way nothing further can be appended.
            Err(TrySendError::Disconnected(_)) => return Err(StoreError::NotReady),
        }

        let receipt = waiter.await?;

        // Scope 6.3 step 10. A failure here is not a failure of the
        // transaction: the fence succeeded and the root published, so the
        // receipt stays queryable through `transaction_status` whatever this
        // returns. The failpoint is evaluated only on the success path,
        // because it names the moment a receipt is handed back and a request
        // that already failed has no receipt to lose.
        match failpoints::hit(Failpoint::BeforeResponse) {
            FailpointAction::Continue => Ok(receipt),
            FailpointAction::Fail => Err(StoreError::Io(Arc::new(std::io::Error::other(
                "failpoint BeforeResponse: the response was lost after publication; the \
                 transaction is committed and its receipt remains queryable",
            )))),
            FailpointAction::Panic => {
                panic!("failpoint BeforeResponse panicked the responding task")
            }
            FailpointAction::HardExit => {
                unreachable!("HardExit calls _exit(3) inside failpoints::hit and never returns")
            }
        }
    }

    /// Linearizable status lookup across the two roots.
    ///
    /// Plan §5.1: load committed root A and return any receipt or expired
    /// tombstone; otherwise load the status root and return any pending or
    /// resolving entry; if no status entry exists, load committed root B,
    /// return any terminal entry found there, and otherwise `Unknown`. The
    /// mandatory B read closes the old-committed/new-empty-status race without
    /// requiring A and B to share a generation.
    ///
    /// The three loads are `Acquire` (`ArcSwap::load`), and the writer publishes
    /// the committed root before it removes a status entry. So a reader that
    /// observes the status root *without* an entry has synchronized with the
    /// store that removed it, and therefore cannot then read a committed root
    /// older than the publication that preceded that removal. That is what
    /// makes the B read a proof rather than a retry.
    ///
    /// Time-based promotion of a retained receipt to `Expired` and then to
    /// `Unknown` (`oracle::retained_terminal_status`) is B1 deliverable 7; this
    /// read reports the terminal row the root actually holds.
    pub fn transaction_status(
        &self,
        repo: NamespaceId,
        operation: OperationId,
    ) -> Result<TransactionStatus, StoreError> {
        let key = OperationKey::new(repo, operation);
        Ok(two_root_status_read(
            self.shared.committed.load().terminal_status(&key).cloned(),
            self.shared.status.load().get(&key).copied(),
            // Evaluated eagerly and deliberately: the B load must happen after
            // the status load in program order, and a lazily evaluated
            // argument would let a future refactor skip it.
            self.shared.committed.load().terminal_status(&key).cloned(),
        ))
    }

    /// Force a checkpoint and hold a lease on the resulting generation.
    ///
    /// Every shard, in order, each on its own writer thread at a group
    /// boundary. Shards with nothing committed are skipped rather than
    /// checkpointed at sequence 0 — "no committed sequence" and "committed
    /// through the first frame" are different facts about a shard, and a
    /// checkpoint file is a claim about frames.
    ///
    /// Blocking, because the frozen signature is synchronous and because a
    /// checkpoint is an operator action rather than a request path. A shard
    /// that fails stops the operation: the shards that already checkpointed
    /// keep their durable state, which is sound but partial, and reporting the
    /// error is the only honest thing to do with it.
    pub fn checkpoint(&self) -> Result<CheckpointLease, StoreError> {
        let mut generations = Vec::with_capacity(self.shards.len());
        for handle in &self.shards {
            let sender = handle.submissions.as_ref().ok_or(StoreError::NotReady)?;
            let (reply, answer) = crossbeam_channel::bounded(1);
            sender
                .send(Command::Checkpoint(reply))
                .map_err(|_| StoreError::NotReady)?;
            match answer.recv() {
                Ok(Ok(Some(generation))) => generations.push(generation),
                Ok(Ok(None)) => {}
                Ok(Err(error)) => return Err(error),
                // The writer thread died holding this request. Whatever it did
                // before that is recorded on disk; this process cannot say what.
                Err(_) => return Err(StoreError::NotReady),
            }
        }
        Ok(CheckpointLease { generations })
    }

    /// Durability counters for one shard, so "one fence per group" and "no
    /// per-object fsync" are assertions against observed syscalls rather than
    /// claims about this file (scope 2.3, charter item 7).
    ///
    /// Returns a **snapshot**, never the live `Arc<DurabilityCounters>`. The
    /// counter object is a set of mutable atomics: handing it out would let a
    /// consumer — including the harness whose whole job is to measure this
    /// store — add to the very numbers it reports, and a durability claim that
    /// its own auditor can write to is not evidence. `None` names a shard index
    /// this engine has no writer for, which is a caller error rather than a
    /// zeroed reading.
    pub fn durability_counters(&self, shard: u16) -> Option<DurabilityCounterSnapshot> {
        self.shards
            .get(shard as usize)
            .map(|handle| handle.counters.snapshot())
    }

    /// Status-root occupancy and refusal counts, root-wide.
    ///
    /// Read-only for the same reason as [`StoreEngine::durability_counters`].
    /// Occupancy is the size of the status root as of the last successful CAS
    /// by any writer, and `rejections` counts operations refused by the
    /// decision-9.8 capacity bound.
    pub fn operation_status_metrics(&self) -> OperationStatusMetricSnapshot {
        self.shared.status_metrics.snapshot()
    }

    /// What recovery concluded about each shard when this engine opened, in
    /// shard order.
    ///
    /// The adopted sequences in particular: a harness that wants to know
    /// whether a reopen adopted a frame twice or skipped one has to ask the
    /// recovery that did the adopting. Receipts a live sequencer handed out
    /// are contiguous by construction and say nothing about it.
    ///
    /// Behind `store-internals`, as the crash driver's reading of the same
    /// report is. The default build drops the reports once it has acted on
    /// them.
    #[cfg(any(test, feature = "store-internals"))]
    pub fn recovery_reports(&self) -> &[crate::recovery::ShardRecoveryReport] {
        &self.shared.recovery_reports
    }

    /// What index maintenance has done and what it still owes, root-wide.
    ///
    /// Both fields come from **one** captured `CommittedRoot`. Reading them from
    /// two loads would let a caller see a run count from one publication beside a
    /// backlog from another — and the pair is only meaningful together, because
    /// the whole claim of a seal is that runs went up as the backlog went down.
    /// Two loads could show both rising, which never happens in any single root.
    ///
    /// A snapshot of immutable counts, not a counter handle, for the reason
    /// [`StoreEngine::durability_counters`] gives: the harness that reports these
    /// numbers must not be able to write to them.
    pub fn index_maintenance(&self) -> IndexMaintenanceSnapshot {
        let root = self.shared.committed.load();
        IndexMaintenanceSnapshot {
            sealed_runs: root.index().sealed_run_count() as u64,
            unsealed_delta_layers: root.index().delta_layer_count() as u64,
        }
    }

    /// How many sealed segments each shard's current manifest names, in shard
    /// order: what `StoreOptions::max_retained_segments` is a ceiling on. A
    /// shard whose count has reached it is full.
    pub fn retained_segments(&self) -> Vec<u64> {
        let root = self.shared.committed.load();
        (0..self.shared.shard_count)
            .map(|shard| retained_segments_of(&root, shard).unwrap_or(0))
            .collect()
    }
}

/// The segments the newest manifest generation `root` retains for `shard`
/// names, or `None` if it retains none for that shard.
fn retained_segments_of(root: &CommittedRoot, shard: u16) -> Option<u64> {
    root.retained_generations()
        .iter()
        .filter(|(id, _)| id.shard_index == shard)
        .max_by_key(|(id, _)| id.manifest_generation)
        .map(|(_, generation)| generation.segments.len() as u64)
}

/// Sealed runs and unsealed backlog, as of one committed root.
///
/// `unsealed_delta_layers` is the count of delta layers no sealed run covers
/// yet — the backlog a seal removes. Zero after a seal that covered everything
/// published; nonzero whenever groups have committed since.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IndexMaintenanceSnapshot {
    pub sealed_runs: u64,
    pub unsealed_delta_layers: u64,
}

// ===========================================================================
// Index-run compaction: merge sealed runs so the open-run count stays under
// the ceilings recovery enforces
// ===========================================================================

/// How many merged runs one compaction pass may install.
///
/// Between installing a merged run and installing the manifest that retires
/// its sources, the durable manifest names both — and a crash there reopens
/// through recovery's own `max_open_index_runs` check. The trigger in
/// `seal_index` fires while at least this many rows of headroom remain, and
/// the per-pass budget never exceeds the headroom actually left, so no
/// intermediate manifest this pass writes can exceed what recovery accepts.
const COMPACTION_INSTALL_RESERVE: u64 = 2;

/// One manifest row a compaction pass may retire: the row as the retirement
/// manifest must name it, and the pinned run the root answers from.
struct CompactionSource {
    row_generation: u64,
    filename: String,
    run: Arc<IndexRun>,
}

/// A set of adjacent sources whose merge the encoder accepted.
struct CandidateGroup {
    /// Newest-first, the order `sealed_runs_newest_first` answers in.
    sources: Vec<CompactionSource>,
    merged: IndexDelta,
}

/// What one compaction pass will do, fully decided before anything durable.
struct PlannedCompaction {
    /// Oldest-first with ascending generations, the order they install in —
    /// which makes manifest order agree with precedence order.
    installs: Vec<PlannedRunInstall>,
    /// Every source row the retirement manifest drops.
    retired: Vec<CompactionSource>,
    /// The generation of the manifest that retires the sources.
    retire_generation: u64,
}

struct PlannedRunInstall {
    generation: u64,
    bytes: Vec<u8>,
}

/// Merge sealed runs, newest first, into one delta that answers exactly what
/// the source stack answered.
///
/// First-hit-wins mirrors `LayeredObjectIndex::lookup`: for a key several
/// sources carry, the newest source's location survives, which is the answer
/// the stack gave. The delta's ceilings are relaxed for the reason
/// `seal_index` gives — every entry here was admitted against the configured
/// ceilings when its run was.
///
/// A merge that crosses the projection generation band is refused, not
/// resolved. Journal runs are manifest rows this writer owns; band runs are
/// staging-owned artifacts recovery re-derives from committed adoption
/// frames, so a run answering for both would put staging's entries under a
/// manifest row whose lifecycle cannot retire them. The check is per entry
/// rather than per run so a run that somehow mixes domains is refused too.
fn merge_index_runs_newest_wins(sources: &[Arc<IndexRun>]) -> Result<IndexDelta, StoreError> {
    let mut merged = IndexDelta::new(u64::MAX, u64::MAX);
    let mut in_band: Option<bool> = None;
    for run in sources {
        for (key, location) in run.entries() {
            let band =
                location.segment_generation & crate::staging::PROJECTION_GENERATION_BAND != 0;
            if *in_band.get_or_insert(band) != band {
                return Err(StoreError::Corruption(format!(
                    "merging index run {} would cross the projection generation band; runs \
                     merge only within their own domain",
                    run.generation()
                )));
            }
            if merged.get(&key).is_none() {
                merged.insert(key, location)?;
            }
        }
    }
    Ok(merged)
}

/// Split a newest-first candidate list into groups the encoder can seal.
///
/// The run format packs each entry's segment generation and shard sequence as
/// deltas from per-section bases, so a merge spanning too much history fails
/// `IndexRunBuilder::build` with a span limit. Rather than duplicating those
/// width rules here, the encoder itself is the authority: each group is the
/// **largest newest-prefix** a probe encode accepts, then the remainder is
/// partitioned the same way. Prefixes, not midpoints — splitting an
/// over-span list down the middle stranded a mergeable newest pair behind an
/// arbitrary cut. A run left alone is returned as a group of one — it
/// installs nothing, but the selection needs to see it, because an
/// unmergeable run standing between groups is a precedence boundary installs
/// may not cross. The probe generation never reaches a device, so any
/// in-range value validates the same bytes the install will re-encode.
fn span_partitioned_groups(
    root_uuid: [u8; 16],
    probe_generation: u64,
    candidates: &[CompactionSource],
) -> Result<Vec<CandidateGroup>, StoreError> {
    let merged_prefix = |prefix: &[CompactionSource]| -> Result<IndexDelta, StoreError> {
        let runs: Vec<Arc<IndexRun>> = prefix
            .iter()
            .map(|source| Arc::clone(&source.run))
            .collect();
        merge_index_runs_newest_wins(&runs)
    };
    let fits = |merged: &IndexDelta| -> Result<bool, StoreError> {
        if merged.is_empty() {
            return Ok(true);
        }
        match IndexRunBuilder::new(root_uuid, probe_generation, probe_generation).build(merged) {
            Ok(_) => Ok(true),
            Err(StoreError::LimitExceeded {
                limit: "index_run_segment_generation_span" | "index_run_shard_sequence_span",
                ..
            }) => Ok(false),
            Err(error) => Err(error),
        }
    };

    let mut groups = Vec::new();
    let mut rest = candidates;
    while !rest.is_empty() {
        // Binary search over the prefix length. Extending a prefix only adds
        // entries, and added entries only widen a section's spans, so "fits"
        // is monotone in the length; a prefix of one always fits, because
        // that run encoded once already.
        let mut fits_len = 1;
        let mut too_long = rest.len() + 1;
        while fits_len + 1 < too_long {
            let probe = fits_len + (too_long - fits_len) / 2;
            if fits(&merged_prefix(&rest[..probe])?)? {
                fits_len = probe;
            } else {
                too_long = probe;
            }
        }
        groups.push(CandidateGroup {
            sources: rest[..fits_len]
                .iter()
                .map(|source| CompactionSource {
                    row_generation: source.row_generation,
                    filename: source.filename.clone(),
                    run: Arc::clone(&source.run),
                })
                .collect(),
            merged: merged_prefix(&rest[..fits_len])?,
        });
        rest = &rest[fits_len..];
    }
    Ok(groups)
}

/// Choose which groups a pass takes, newest first, never promoting a merge
/// above rows it did not merge.
///
/// A merged run installs at the highest manifest generation, so it answers
/// above every remaining row. That is sound exactly when everything newer
/// than its sources merged too — so the first group that stays behind,
/// whether a lone unmergeable run or a merge past the install budget, closes
/// installation for everything older this pass. Groups that merge to empty
/// are exempt on both sides of that line: they install nothing and retire
/// rows with no entries, which no precedence order can observe.
fn select_compaction_groups(groups: Vec<CandidateGroup>, budget: u64) -> Vec<CandidateGroup> {
    let mut installable = budget;
    let mut blocked = false;
    let mut selected = Vec::new();
    for group in groups {
        if group.merged.is_empty() {
            selected.push(group);
            continue;
        }
        if group.sources.len() < 2 || blocked || installable == 0 {
            blocked = true;
            continue;
        }
        installable -= 1;
        selected.push(group);
    }
    selected
}

/// Plan §5.1's two-root read, written once so both the engine and its test can
/// only ever agree with `oracle::two_root_status_read`.
fn two_root_status_read(
    committed_a: Option<TerminalStatusEntry>,
    status: Option<StatusEntry>,
    committed_b: Option<TerminalStatusEntry>,
) -> TransactionStatus {
    if let Some(entry) = committed_a {
        return entry.transaction_status();
    }
    if let Some(entry) = status {
        return entry.transaction_status();
    }
    match committed_b {
        Some(entry) => entry.transaction_status(),
        None => TransactionStatus::Unknown,
    }
}

impl Drop for StoreEngine {
    fn drop(&mut self) {
        // Close every channel first, then join. A shard thread publishes its
        // open group on disconnect, so a transaction already accepted by a
        // writer is fenced and published before this returns rather than
        // abandoned with its waiter attached.
        for shard in &mut self.shards {
            shard.submissions = None;
        }
        for shard in &mut self.shards {
            if let Some(thread) = shard.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

// ===========================================================================
// Startup: classifying the root (plan §5.2, scope 3.1)
// ===========================================================================

/// Which of plan §5.2's startup states a root is in, decided by reading and
/// nothing else.
///
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootStartupState {
    /// §5.2 state 1. The path does not exist, or it is a directory holding
    /// nothing that this store did not create before it had decided anything.
    AbsentOrEmpty,
    /// §5.2 state 2. A `FORMAT` entry exists. Whether it *validates* is
    /// deliberately not decided here; see [`classify_root`].
    Formatted,
    /// §5.2 state 1, interrupted. The root carries this store's own
    /// initialization marker and nothing outside the skeleton that
    /// [`segment::initialize_root`] builds, so it is a root that started
    /// initializing and never finished.
    ///
    /// Not a fifth plan state: it is state 1 observed part-way through, and it
    /// resolves to the same action state 1 takes. It exists as its own variant
    /// because the *evidence* is different — an empty root proves nothing has
    /// been written, this one proves that what was written was written by this
    /// code path — and because charter item 6 requires the condition that
    /// authorizes a write to be named rather than folded into a neighbour.
    InterruptedInitialization,
    /// §5.2 state 3. Non-empty, no `FORMAT`, and carrying the legacy instance
    /// signature: at least one `<64-hex>/.levcs/` entry.
    ///
    /// Recognized rather than inferred. A missing `FORMAT` is not evidence of a
    /// legacy instance — it is evidence of nothing at all, and most roots that
    /// lack one are state 4. The signature is what distinguishes an operator
    /// holding real data that a migration can read from an operator holding a
    /// directory this store must not touch, and the two get different answers
    /// because they need different actions.
    LegacyInstance,
    /// §5.2 state 4. Non-empty, no `FORMAT`, and no legacy signature.
    UnrecognizedLayout,
}

/// §5.2 state 3: a legacy instance, refused with the command that migrates it.
///
/// The command is the whole value of distinguishing this state. An operator
/// holding real data needs the next step, and `UnrecognizedLayout` — which is
/// the honest answer for a directory this store cannot read — would tell them
/// "refusing to modify" and leave them to work out that a migration exists.
///
/// `--destination` is left as a placeholder because only the operator knows
/// where the v2 root should go, and inventing one would produce a command that
/// runs and writes somewhere nobody chose.
fn legacy_layout_refusal(root: &Path) -> StoreError {
    StoreError::LegacyLayout {
        migrate_command: format!(
            "levcs-instance migrate-store --source {} --destination <dest>",
            root.display()
        ),
    }
}

/// §5.2 state 4: non-empty, unreadable, and left exactly as found.
///
/// The message says what was observed and not what the operator should do,
/// because this store does not know: the directory might be another
/// application's, a partially copied backup, or a root whose `FORMAT` was
/// deleted. Suggesting a migration for any of those would be a guess that
/// costs data if taken.
fn unrecognized_layout_refusal(root: &Path) -> StoreError {
    StoreError::UnrecognizedLayout(format!(
        "{} is not empty, carries no FORMAT, and does not match the legacy instance layout; \
         it has not been modified",
        root.display()
    ))
}

/// The legacy instance signature: `<64-hex>/.levcs/`.
///
/// Read-only and deliberately shallow. It reads the root's entries and, for
/// each one whose name is 64 hexadecimal characters, asks whether it holds a
/// `.levcs` directory. It opens no file, follows no symlink into a decision,
/// and creates nothing — a probe that wrote so much as a directory would
/// destroy the byte-identity guarantee state 4 exists to make, and it would
/// destroy it *before* the refusal that promises it.
///
/// One matching entry is enough. The scope says "≥1 entry of the form
/// `<64-hex>/.levcs/`", and requiring more would refuse a legacy root holding
/// exactly one repository — which is both a real shape and the one an operator
/// is most likely to be migrating first.
fn has_legacy_instance_signature(root: &Path) -> Result<bool, StoreError> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(StoreError::from(error)),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.len() != 64 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        // `file_type` on the entry, not a `metadata` call that follows links:
        // a symlink named like a repository is not a repository, and resolving
        // it would let a link outside the root decide what this root is.
        if !entry.file_type()?.is_dir() {
            continue;
        }
        // `symlink_metadata` and not `is_dir`, for the same reason as the entry
        // type above and with a sharper consequence. `Path::is_dir` follows
        // links, so a `.levcs` symlink pointing at any directory anywhere would
        // satisfy it — and the signature this function reports is a claim about
        // what is *in this root*, not about what a link in it can reach. A root
        // that borrowed the shape from somewhere else would be answered with a
        // migration command for repositories it does not hold.
        //
        // A missing `.levcs` is an ordinary answer here, not an error: the
        // entry simply is not a repository.
        match std::fs::symlink_metadata(entry.path().join(".levcs")) {
            Ok(metadata) if metadata.file_type().is_dir() => return Ok(true),
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(StoreError::from(error)),
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// The initialization marker (plan §5.2 state 1, crash-resume)
// ---------------------------------------------------------------------------

/// The name of the marker that says "this root is mid-initialization".
///
/// Computed from `layout.root` here rather than added to [`RootLayout`],
/// because `RootLayout` is A1's frozen surface. Giving the name one definition
/// there is filed as an interface request; until it moves, this is the only
/// place in the crate that spells it.
const INITIALIZING_NAME: &str = "INITIALIZING";

/// The staging name the marker is installed from, so the marker itself is
/// never observed torn.
const INITIALIZING_TMP_NAME: &str = "INITIALIZING.tmp";

/// First bytes of the marker. The whole point of the classification is that
/// this cannot be produced by accident: a directory that merely *looks* like an
/// abandoned root has no reason to contain a file whose first sixteen bytes are
/// this string.
const INITIALIZING_MAGIC: &[u8; 16] = b"levcs-store-init";

/// 16 magic + 1 version + 2 shard_count + 8 created_at_micros.
const INITIALIZING_MARKER_LEN: usize = 27;

/// The exact bytes of the marker for one initialization attempt.
///
/// `shard_count` and `created_at_micros` are **evidence, not input**. A resume
/// restarts from the configuration the resuming process was given, not from the
/// one recorded here — the interrupted attempt published nothing, so it has no
/// claim on the topology. They are recorded so that an operator looking at
/// residue can see what the interrupted attempt intended, which is the one
/// question the file's existence alone cannot answer.
fn initializing_marker_bytes(shard_count: u16, created_at_micros: i64) -> [u8; 27] {
    let mut bytes = [0u8; INITIALIZING_MARKER_LEN];
    bytes[..16].copy_from_slice(INITIALIZING_MAGIC);
    bytes[16] = 1;
    bytes[17..19].copy_from_slice(&shard_count.to_le_bytes());
    bytes[19..27].copy_from_slice(&created_at_micros.to_le_bytes());
    bytes
}

/// Open `path` if and only if it is a **regular file holding exactly this code
/// path's marker**, and return the open descriptor so a caller that then wants
/// to act on those bytes acts on the object it validated rather than on the
/// name a second time.
///
/// Four conditions, all necessary, none inferred from the name:
///
/// 1. **Regular file, not a symlink** — [`crate::sys::open_regular_nofollow`]
///    opens with `O_NOFOLLOW` and checks the type through `fstat` on the
///    descriptor it got. A symlink here is not "our marker whose bytes live
///    elsewhere", it is somebody else's name, and following it would let a link
///    planted in the root decide what this process reads and (see
///    [`install_initializing_marker`]) writes.
/// 2. **Exactly [`INITIALIZING_MARKER_LEN`] bytes** — one byte more is read
///    than the marker occupies, so a longer file is rejected by the same
///    comparison that rejects a shorter one.
/// 3. **[`INITIALIZING_MAGIC`]**, which nothing else in this crate and nothing
///    in a legacy layout writes.
/// 4. **A version this build knows.**
///
/// `Ok(None)` for every failure, including absence: the caller has already seen
/// the name in a `read_dir` that may be a moment stale, and a marker that
/// vanished between the scan and this read is a root with no marker. Every one
/// of these answers means the same thing to every caller — *these are not our
/// bytes* — so they are one variant rather than a distinction no caller acts
/// on.
fn open_exact_marker(path: &std::path::Path) -> Result<Option<std::fs::File>, StoreError> {
    let file = match crate::sys::open_regular_nofollow(path)? {
        Some(file) => file,
        None => return Ok(None),
    };
    // One byte more than the marker, so a longer file is rejected by the same
    // length comparison that rejects a shorter one.
    let mut bytes = [0u8; INITIALIZING_MARKER_LEN + 1];
    let read = crate::sys::pread(&file, 0, &mut bytes)?;
    if read == INITIALIZING_MARKER_LEN && &bytes[..16] == INITIALIZING_MAGIC && bytes[16] == 1 {
        Ok(Some(file))
    } else {
        Ok(None)
    }
}

/// Whether `<root>/INITIALIZING` is this code path's marker.
///
/// Judged on content and file type, never on the name alone. A file of any
/// other length, with any other first sixteen bytes, or that is not a regular
/// file at all, is somebody else's and is treated as unrecognized content — the
/// direction that wastes an operator's time rather than the one that destroys
/// their data.
fn initializing_marker_is_ours(layout: &RootLayout) -> Result<bool, StoreError> {
    Ok(open_exact_marker(&layout.root.join(INITIALIZING_NAME))?.is_some())
}

/// Decide the startup state of `layout.root` **without creating, modifying, or
/// removing anything**.
///
/// One `read_dir` and a name comparison. No `create_dir_all`, no `File::open`
/// with `create`, no lock — a probe that creates a directory has already
/// broken state 4's byte-identity guarantee before the refusal it exists to
/// support is even reached, and there would be no test that could tell.
///
/// # The names this function has to rule on
///
/// - **`FORMAT` present.** State 2, on the strength of the *name* alone. A
///   `FORMAT` that fails to decode is still `FORMAT`: it is not evidence of an
///   empty root, and treating it as one would let a corrupt marker authorize
///   `initialize_root` to build a fresh tree over a populated one. Validation
///   is [`segment::read_format`]'s job inside [`RecoverySession::open`], where
///   failing is a refusal and never a rebuild.
/// - **`LOCK`, present as a regular file.** Ignored. It is not store data and
///   it is not evidence that anything has been decided: `LOCK` is a zero-length
///   file that [`segment::lock_root`] creates if absent, as a side
///   effect of *asking* whether the root is busy, so any process that merely
///   probed the root leaves one. Treating it as state 4 would permanently wedge
///   a root that has no bytes to lose.
/// - **`INITIALIZING.tmp`, present as a regular file holding exactly the
///   marker.** Ignored, on the same reasoning and on nothing weaker. It is the
///   staging name the marker below is installed from, and it normally exists
///   only between a fenced write and the `rename_noreplace` that consumes it.
/// - **`INITIALIZING` present as a regular file, and every other entry inside
///   the initialization skeleton.**
///   [`RootStartupState::InterruptedInitialization`] — see below.
/// - **Anything else.** State 3 or 4, refused without modification. Including
///   `FORMAT.tmp` on its own: it is residue this code path writes, but by
///   itself it is residue from *after* the marker was installed and then
///   removed, which cannot happen — a `FORMAT.tmp` with no marker beside it is
///   somebody else's file.
///
/// # Why a name is never enough, and why the *type* of every entry is checked
///
/// Contract review finding P1 (2026-07-29). This function used to ignore
/// `INITIALIZING.tmp` **whatever it was**, on the argument that the name can
/// only be this code path's residue by construction — and
/// [`build_root_under_lock`] then opened it with `create` + `truncate`. The
/// argument is not available here, twice over. It is the very claim the
/// classification is running in order to establish, and before the store owns
/// the root it has no standing to assume anything about what is in it. An
/// operator's regular file of that name in an otherwise-empty configured root
/// was destroyed silently; a **symlink** of that name was followed, so the
/// truncation landed on a file outside the root entirely, and the link was then
/// renamed away and unlinked so the evidence went with it.
///
/// So every entry is judged by `DirEntry::file_type`, which reports the type of
/// the directory entry itself and never of a symlink's target, and the two
/// names whose contents can authorize anything are additionally opened with
/// `O_NOFOLLOW` and validated ([`open_exact_marker`]). A symlink at `LOCK`,
/// `INITIALIZING`, `INITIALIZING.tmp`, or `FORMAT.tmp`, and a directory or fifo
/// at any of them, is a foreign entry and disqualifies the root. `FORMAT` is
/// still decided on its name alone, which stays safe for the opposite reason:
/// nothing on the state-2 path ever creates or truncates it — `initialize_root`
/// installs it only by `rename_noreplace`, which refuses an occupied name
/// including a symlink — so the worst a planted `FORMAT` can do is be read and
/// fail to decode, which is a refusal.
///
/// # The cost of this, stated rather than discovered
///
/// A torn or partially written `INITIALIZING.tmp` — a crash between its
/// creation and its fence — is now **refused** rather than overwritten, and
/// that refusal is permanent until an operator removes the file. That is the
/// intended trade and it is the same asymmetry the rest of this classification
/// is built on: refusing a resumable root costs an operator time, and
/// overwriting a real file costs them data. There is no test that can tell a
/// torn marker of ours from a stranger's truncated file, because there is no
/// difference between them on disk.
///
/// # Why an interrupted initialization is recognized, and how it cannot be
/// confused with a root that merely looks abandoned
///
/// [`segment::initialize_root`] creates `quarantine/`, `staging/`, `shards/`
/// and the per-shard tree *before* it installs `FORMAT`. A crash anywhere in
/// that window used to leave a non-empty root with no `FORMAT`, which this
/// function classified as states 3/4 and `open` refused — permanently, with a
/// message about legacy layouts and migration, for a root that had never held
/// a byte of anyone's data. That is why [`initialize_root_state_1`] installs
/// `INITIALIZING` as its first durable act and removes it as its last.
///
/// Two independent conditions must both hold before this returns
/// `InterruptedInitialization`, and each alone is enough to exclude a genuine
/// unrecognized layout:
///
/// 1. **`INITIALIZING` decodes as this code path's marker** — a regular file of
///    exactly [`INITIALIZING_MARKER_LEN`] bytes, opened `O_NOFOLLOW`, opening
///    with [`INITIALIZING_MAGIC`] and a version this build knows. Nothing else
///    in this crate, and nothing in a legacy layout, writes that file. A
///    human's note that happens to be named `INITIALIZING` fails on content.
/// 2. **Every entry in the root is inside the initialization skeleton, with the
///    type this store creates it as** — `LOCK`, `INITIALIZING`,
///    `INITIALIZING.tmp` and `FORMAT.tmp` as regular files, `quarantine`,
///    `staging` and `shards` as directories, and nothing else. A single foreign
///    name — a legacy `<64-hex>/` repository directory, a `notes.txt`, anything
///    an operator put there — disqualifies the root however convincing the
///    marker is, and so does a right name of the wrong type.
///
/// So mistaking a real root for an abandoned one requires an operator to have
/// placed a byte-exact copy of this marker into a directory that otherwise
/// contains only names this store invented. The asymmetry is deliberate: the
/// failure this can produce is a refusal that wastes time, and the failure it
/// cannot produce is initializing over somebody's data.
///
/// The ordering makes the converse hole impossible too. The marker is fenced,
/// and the root directory fsynced, *before* the first directory of the tree is
/// created — so a durable partial tree always has a durable marker beside it,
/// and there is no crash point that leaves tree residue this function would
/// refuse.
///
/// A missing directory and an empty directory are the same state and are
/// deliberately not distinguished. That is now true because
/// [`initialize_root_state_1`] fences every directory entry it creates on the
/// way down to the root, not because `initialize_root` fsyncs `root.parent()`:
/// that parent fsync covers exactly one link, and a root reached through
/// several newly created ancestors has several.
fn classify_root(layout: &RootLayout) -> Result<RootStartupState, StoreError> {
    let entries = match std::fs::read_dir(&layout.root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RootStartupState::AbsentOrEmpty)
        }
        // Every other failure — `ENOTDIR` because the configured root is a
        // regular file, `EACCES`, `ELOOP` — is reported as itself. A root this
        // process cannot read is not a root it may conclude is empty, and the
        // refusal has modified nothing.
        Err(error) => return Err(StoreError::from(error)),
    };

    let mut has_format = false;
    let mut has_marker = false;
    // Anything that is neither `FORMAT` nor an ignorable probe artifact.
    // Non-empty in the sense states 3 and 4 mean it.
    let mut has_content = false;
    // Anything outside the closed set of names an initialization can leave.
    let mut has_foreign = false;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        // `DirEntry::file_type` is the type of the entry itself: it is `lstat`,
        // never `stat`, so a symlink reports as a symlink and this loop cannot
        // be made to describe an object outside the root.
        let kind = entry.file_type()?;

        if name == std::ffi::OsStr::new("FORMAT") {
            has_format = true;
            continue;
        }
        // Probe residue, ignorable only in the exact shape the probe leaves.
        if name == std::ffi::OsStr::new("LOCK") {
            if kind.is_file() {
                continue;
            }
            has_content = true;
            has_foreign = true;
            continue;
        }
        // The staging name, ignorable only when it is a regular file carrying
        // this code path's marker byte for byte. Anything else at that name —
        // a symlink, a directory, a stranger's file, a torn write — is foreign,
        // because the alternative is deciding it is ours and then writing
        // through it.
        if name == std::ffi::OsStr::new(INITIALIZING_TMP_NAME) {
            if kind.is_file()
                && open_exact_marker(&layout.root.join(INITIALIZING_TMP_NAME))?.is_some()
            {
                continue;
            }
            has_content = true;
            has_foreign = true;
            continue;
        }
        has_content = true;
        if name == std::ffi::OsStr::new(INITIALIZING_NAME) {
            // Content is checked below, once, and only if nothing foreign was
            // found; the type is checked here because a non-regular entry at
            // this name is foreign whatever it would have read as.
            if kind.is_file() {
                has_marker = true;
            } else {
                has_foreign = true;
            }
            continue;
        }
        // The rest of what `segment::initialize_root` creates directly in the
        // root, each with the type it creates it as. Named exhaustively rather
        // than pattern-matched: a name this list does not contain must
        // disqualify the root, and a wildcard here is the one edit that would
        // silently stop it doing so. The type is part of the name's meaning —
        // a symlink called `FORMAT.tmp` is not residue, it is an instruction to
        // write outside the root. `segment::write_fenced` refuses one directly
        // now as well; this list is why the root is disqualified rather than
        // initialized-then-refused, which is a different and better answer.
        if !matches!(
            (name.to_str(), kind.is_file(), kind.is_dir()),
            (Some("FORMAT.tmp"), true, _)
                | (Some("quarantine"), _, true)
                | (Some("staging"), _, true)
                | (Some("shards"), _, true)
        ) {
            has_foreign = true;
        }
    }

    // Order is plan §5.2's order. `FORMAT` wins over everything below it
    // because state 2 is decided before any other state; the interrupted shape
    // is decided next because it is state 1 and its evidence is positive; and
    // "empty" is evaluated against the same scan rather than a second one, so
    // no interleaved writer can make the two disagree.
    if has_format {
        return Ok(RootStartupState::Formatted);
    }
    if has_marker && !has_foreign && initializing_marker_is_ours(layout)? {
        return Ok(RootStartupState::InterruptedInitialization);
    }
    if !has_content {
        return Ok(RootStartupState::AbsentOrEmpty);
    }
    // Last, and only for a root already known to be non-empty and unformatted.
    // Running the recognizer earlier would read repository-shaped names in a
    // root that turns out to be state 1 or 2, which is work no state needs and
    // an answer no state uses.
    Ok(if has_legacy_instance_signature(&layout.root)? {
        RootStartupState::LegacyInstance
    } else {
        RootStartupState::UnrecognizedLayout
    })
}

/// Plan §5.2 startup state 1: build the v2 tree under the root lock.
///
/// # Why the lock, and why it is taken here rather than inherited
///
/// Initializing a root is a mutation, and two processes configured for the
/// same absent path will otherwise both classify it `AbsentOrEmpty` and both
/// run [`segment::initialize_root`]. The loser's `rename_noreplace` of
/// `FORMAT` would fail, but only after it had already created a shard tree and
/// fsynced it into a root the winner had begun to consider its own. So the
/// classification is repeated **under the lock**, and it is the second answer
/// that authorizes the write. That is the whole race: `FORMAT` is installed by
/// a no-replace rename as the last durable act of initialization, so if the
/// second classification still says `AbsentOrEmpty` while this process holds
/// `LOCK`, no other process can be mid-initialization.
///
/// The lock is a [`segment::RootLock`] and is released by dropping it, which
/// issues an explicit `LOCK_UN` rather than relying on a descriptor close a
/// concurrently forked child can extend (commit `e050b6d`).
///
/// The same rule governs the resume path. Finding an `INITIALIZING` marker
/// before the lock authorizes nothing: another process may be building that
/// tree *right now*, in which case this one is refused `AlreadyLocked` and never
/// reaches the second classification. It is the classification taken **while
/// holding `LOCK`** that authorizes finishing someone else's interrupted
/// initialization, and by then the only process that could have been mid-build
/// has released the lock and is gone.
///
/// # Why the lock is then released and immediately retaken
///
/// [`RecoverySession::open`] takes `LOCK` itself, and there is no constructor
/// that adopts an already-held one — adding it is a change to A2's frozen
/// surface and is filed as an interface request, not made here. The gap is
/// safe but it is a real gap and worth stating exactly: an initialized root is
/// complete and durable the moment this returns, so a second process entering
/// the window can only take state 2, and if it does, this process's
/// `RecoverySession::open` is refused `AlreadyLocked` — the correct answer for
/// a root another process owns, not a corruption. What the window cannot
/// produce is two initializations, because the second process no longer
/// classifies the root as empty.
fn initialize_root_state_1(
    layout: &RootLayout,
    options: &StoreOptions,
) -> Result<DurabilityCounterSnapshot, StoreError> {
    let counters = DurabilityCounters::default();

    // `LOCK` lives inside the root, so the directory has to exist before it
    // can be locked. This is the one write that precedes the lock, and it is
    // the write state 1 is defined to perform: creating the path is
    // idempotent, two racing processes both succeed, and neither has yet
    // written a byte either could lose. It is reached only after the read-only
    // classification said the root has never been initialized, so it never runs
    // against states 2, 3, or 4.
    create_and_fence_root_path(&layout.root, &counters)?;
    let lock = segment::lock_root(layout)?;

    match classify_root(layout)? {
        // Both are state 1. The second says the marker is already on disk, so
        // `build_root_under_lock` re-fences the name it finds instead of
        // installing a second one.
        RootStartupState::AbsentOrEmpty => {
            build_root_under_lock(layout, options, false, &counters)?
        }
        RootStartupState::InterruptedInitialization => {
            build_root_under_lock(layout, options, true, &counters)?
        }
        // Another process initialized this root between the first
        // classification and this lock. Its tree is complete and fsynced, so
        // there is nothing to do and nothing to repair; the caller falls
        // straight through to state 2.
        RootStartupState::Formatted => {}
        // Non-empty with no `FORMAT` and no marker, discovered only under the
        // lock. The refusal is the same one state 3/4 gets, and this path has
        // written nothing but the directories it was told were absent.
        // Discovered only under the lock: the root became non-empty between
        // classification and here. The answer is the same as the first pass
        // gives, because the condition is the same one.
        RootStartupState::LegacyInstance => return Err(legacy_layout_refusal(&layout.root)),
        RootStartupState::UnrecognizedLayout => {
            return Err(unrecognized_layout_refusal(&layout.root))
        }
    }

    drop(lock);
    Ok(counters.snapshot())
}

/// Create every missing directory on the way to `root`, and fence each new
/// directory entry — deepest first.
///
/// # Why this is not `create_dir_all` followed by `initialize_root`
///
/// `create_dir_all` creates *every* missing ancestor, and
/// [`segment::initialize_root`] fences exactly one link: `root.parent()`. So a
/// configured root of `.../not/yet/a-root` under an existing directory left the
/// entries naming `not` and `yet` unfenced, while `open` returned success. A
/// power loss could then take an ancestor and the whole initialized root with
/// it — a store that reported itself initialized, reachable only through
/// directory entries no one had made durable.
///
/// # Why fencing rather than refusing an absent parent
///
/// Refusing would have been less code and is genuinely safe. It was rejected
/// because it moves a durability defect onto the operator as a configuration
/// restriction: a root path under a per-instance directory the store is
/// expected to create is the ordinary deployment shape, and `StoreEngine::open`
/// already promises to build an absent root. "Absent" would then have had to
/// mean "absent by exactly one component", which is a rule nothing on disk
/// explains and which every caller would have to learn by being refused.
///
/// # The ordering, which is the whole content of the fix
///
/// Only the directories *this call* creates are fenced, and a directory entry
/// lives in the parent that names it — so fencing directory `D` is fsyncing
/// `parent(D)`. They are fenced deepest first: a child's entry must be durable
/// before the entry naming its parent, because the reverse order can leave a
/// crash image in which a fenced parent names a child that was never fenced.
/// For `base/a/b/c` with `base` already present, that is fsync(`b`), fsync(`a`),
/// fsync(`base`) — one fsync per created directory.
///
/// `c`'s own contents are not this function's concern: it is empty here, and
/// [`segment::initialize_root`] fsyncs the root itself once it has built the
/// tree inside it.
///
/// Routed through `sys::fsync_dir` because that module is the crate's sole
/// durability funnel; a raw `File::open(..).sync_all()` here would be invisible
/// to the counters that make this fix testable at all.
fn create_and_fence_root_path(
    root: &std::path::Path,
    counters: &DurabilityCounters,
) -> Result<(), StoreError> {
    // Deepest first. `try_exists` rather than `exists` so that a path this
    // process cannot stat is an error instead of silently "missing" — creating
    // over an `EACCES` would be a refusal turned into a mutation.
    let mut missing: Vec<&std::path::Path> = Vec::new();
    let mut cursor = Some(root);
    while let Some(path) = cursor {
        if path.try_exists()? {
            break;
        }
        missing.push(path);
        cursor = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
    }
    if missing.is_empty() {
        return Ok(());
    }

    // Shallowest first: a directory cannot be created before the one that names
    // it. `create_dir` rather than `create_dir_all` so that what this call
    // created is exactly what it fences — `create_dir_all` would silently
    // absorb an ancestor another process created in the same instant and leave
    // this one believing it had made the link.
    for path in missing.iter().rev() {
        match crate::sys::create_dir(path) {
            Ok(()) => {}
            // A racing initializer of the same path got there first. Its own
            // fence covers the link either way, and fencing it twice is
            // harmless; refusing here would make two correct processes fight.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(StoreError::from(error)),
        }
    }

    for path in &missing {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        crate::sys::fsync_dir(parent, counters)?;
    }
    Ok(())
}

/// Install the initialization marker, build the tree, and remove the marker.
///
/// The order is the contract [`classify_root`] reads back:
///
/// 1. `INITIALIZING.tmp` is created with `O_EXCL`, written and fenced
///    ([`install_initializing_marker`]), renamed onto `INITIALIZING` with
///    `rename_noreplace`, and the root directory fsynced. The marker is
///    therefore never observable torn under its installed name, and it is
///    durable **before** any part of the tree exists.
/// 2. [`segment::initialize_root`] builds the tree and installs `FORMAT`.
/// 3. The marker is unlinked and the removal fenced.
///
/// A crash in step 1 leaves at most `LOCK` and `INITIALIZING.tmp`. A *whole*
/// `INITIALIZING.tmp` classifies as an empty root and is adopted by the next
/// attempt; a torn one is refused, which is the trade
/// [`install_initializing_marker`] states. A crash in step 2 leaves the marker and a partial
/// skeleton, which classify as `InterruptedInitialization` and land back here.
/// A crash in step 3 leaves a complete, valid root, which classifies as state 2
/// — the marker is then inert litter that `FORMAT` outranks, and removing it on
/// a state-2 open is rejected precisely because it would make reopening a
/// formatted root a mutation.
///
/// `resuming` says the marker is already there. It is passed rather than
/// re-derived because `rename_noreplace` onto an existing `INITIALIZING` would
/// fail, and because re-deciding it here would be a third classification that
/// could disagree with the one taken under the lock.
///
/// A resume restarts the build from the *current* configuration rather than the
/// one the marker records: the interrupted attempt published no `FORMAT`, so it
/// froze no topology and has no claim on this one. If the two disagree on
/// `shard_count`, the surplus shard directories from the wider attempt are left
/// behind — empty, referenced by no `FORMAT`, and read by nothing, since every
/// consumer iterates `0..FORMAT.shard_count`.
fn build_root_under_lock(
    layout: &RootLayout,
    options: &StoreOptions,
    resuming: bool,
    counters: &DurabilityCounters,
) -> Result<(), StoreError> {
    let marker = layout.root.join(INITIALIZING_NAME);
    if resuming {
        // The marker exists but its *name* may not be durable: the crash could
        // have landed between the rename and the fsync below. Fencing it again
        // before touching the tree is what keeps "a durable partial tree always
        // has a durable marker beside it" true across a second interruption.
        crate::sys::fsync_dir(&layout.root, counters)?;
    } else {
        let tmp = layout.root.join(INITIALIZING_TMP_NAME);
        let bytes = initializing_marker_bytes(options.shard_count, now_micros());
        install_initializing_marker(&tmp, &bytes, counters)?;
        crate::sys::rename_noreplace(&tmp, &marker)?;
        crate::sys::fsync_dir(&layout.root, counters)?;
    }

    segment::initialize_root(
        layout,
        options.shard_count,
        fresh_root_uuid(),
        now_micros(),
        counters,
    )?;

    // Last, and after `FORMAT` is durable. Removing it earlier would open a
    // window in which the tree exists, `FORMAT` does not, and nothing says the
    // residue is ours — which is the exact defect this marker was added to
    // close.
    crate::sys::unlink(&marker)?;
    crate::sys::fsync_dir(&layout.root, counters)?;
    Ok(())
}

/// Put the marker's bytes at the staging name and fence them, **without ever
/// writing through a name this process has not established is its own**. The
/// name is not durable when this returns; the caller renames and fsyncs the
/// directory.
///
/// # The two branches, and why neither of them can truncate
///
/// The ordinary case creates the name: [`crate::sys::create_new_nofollow`] is
/// `O_CREAT | O_EXCL | O_NOFOLLOW`, so it either brings a brand-new regular
/// file into existence in *this* directory or reports that the name is taken.
/// `O_CREAT | O_EXCL` is specified to fail on a symlink whether or not the link
/// resolves, so there is no arrangement of the root that can redirect this
/// write.
///
/// The name being taken is the interesting case, and this is where contract
/// review finding P1 was. What used to happen was `create` + `truncate`: an
/// operator's file at that name was destroyed, and a *symlink* at that name was
/// followed so the destruction landed on a file outside the root, after which
/// the link was renamed and unlinked and the evidence went with it. What
/// happens now is that the occupant is validated by [`open_exact_marker`] —
/// regular file, exact length, exact magic, known version — and only *then*
/// adopted, in place, by fencing the bytes that are already there. Adoption
/// writes nothing: the file already holds exactly what this call was about to
/// write, so the fence is the whole remaining act.
///
/// Adopting the occupant's bytes rather than replacing them also keeps the
/// resume rule consistent. `shard_count` and `created_at_micros` in the marker
/// are evidence of the interrupted attempt, not input to this one
/// ([`initializing_marker_bytes`]), and the resume-from-`INITIALIZING` path
/// already carries the earlier attempt's bytes forward untouched. This does the
/// same thing one step earlier.
///
/// # What is refused, and what that costs
///
/// Everything else at that name: a stranger's file, a symlink, a directory, and
/// a **torn or partially written marker** — a crash between the create and the
/// fence. The torn case is the one that costs something real: a root that was
/// previously resumable now needs an operator to remove one file before it will
/// initialize. That is the intended trade, and it is not close. Refusing a
/// resumable root costs an operator time; overwriting a real file costs them
/// their data. And nothing on disk distinguishes our torn 12-byte marker from a
/// stranger's truncated 12-byte file, so a rule that recovers the first
/// necessarily destroys the second.
///
/// # Standing disclosure
///
/// This began as a second copy of `segment::write_fenced`, which is private to
/// A1's file, and the duplication was filed as an interface request. Neither can
/// follow a symlink any more — contract review 2026-07-29-B routed
/// `write_fenced` through the same funnel — so what remains is a real difference
/// in refusal rule rather than in safety: this one refuses an existing regular
/// file, because a marker that already exists is somebody's data and adopting it
/// would be a decision about content; `write_fenced` adopts and empties one,
/// because a `.tmp` name is residue from an interrupted attempt at that exact
/// write and reusing it is how the retry works. Both are correct for their name.
/// Any hoisting therefore has to keep two rules, not pick one.
fn install_initializing_marker(
    tmp: &std::path::Path,
    bytes: &[u8],
    counters: &DurabilityCounters,
) -> Result<(), StoreError> {
    match crate::sys::create_new_nofollow(tmp)? {
        Some(mut file) => {
            crate::sys::write_vectored_all(&mut file, &[std::io::IoSlice::new(bytes)], counters)?;
            crate::sys::fdatasync(&file, counters)?;
            Ok(())
        }
        // Reachable in normal operation when a previous attempt crashed between
        // the create and the rename, and reachable adversarially at any time,
        // since the classification that ran a moment ago under `LOCK` is a
        // statement about the past. Both are handled by looking, not by
        // assuming.
        None => match open_exact_marker(tmp)? {
            Some(file) => {
                crate::sys::fdatasync(&file, counters)?;
                Ok(())
            }
            None => Err(StoreError::UnrecognizedLayout(format!(
                "{}: the initialization staging name is occupied by something that is not this \
                 store's marker — a foreign file, a symlink, a directory, or a torn marker from \
                 an interrupted attempt. Refusing to write through it; nothing has been modified. \
                 Remove that entry to let the root initialize",
                tmp.display()
            ))),
        },
    }
}

/// A fresh `root_uuid` for a root being initialized.
///
/// `FORMAT.root_uuid` binds every `CURRENT`, manifest, journal, segment, index
/// run, and checkpoint in the root (scope 3.1), and its whole job is to make a
/// file copied in from another instance detectable. So it must not be a
/// function of anything two roots can share — the path in particular, since a
/// root deleted and recreated at the same path is exactly the case this is
/// meant to catch.
///
/// **Duplication, disclosed rather than hidden:** `drive.rs` has a private
/// `fresh_id` doing the same thing for journal and root identifiers. This is a
/// second implementation of "derive 16 bytes with enough entropy to be unique
/// per process and per call", and it is here because `drive.rs` is A1's file
/// and is `#[cfg(feature = "store-internals")]`, so neither borrowing it nor
/// editing it is available to this deliverable. Hoisting one into `sys` is
/// filed as an interface request.
fn fresh_root_uuid() -> [u8; 16] {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let stack = 0u8;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"levcs-store-root-uuid/v1\0");
    hasher.update(&now_micros().to_le_bytes());
    hasher.update(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&(&stack as *const u8 as usize).to_le_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    id
}

// ===========================================================================
// Startup: the recovered state becomes the first committed root
// ===========================================================================

fn initial_committed_root(shards: &[RecoveredShard]) -> Result<CommittedRoot, StoreError> {
    let mut repositories = RepoMap::new();
    let mut terminal_statuses = TerminalStatusMap::new();
    let mut shard_committed_sequences = ShardSequenceMap::new();
    let mut retained_generations = GenerationMap::new();
    let mut delta_layers_newest_first = Vector::new();
    let mut sealed_runs_newest_first = Vector::new();

    for shard in shards {
        for (namespace, record) in shard.catalog.iter() {
            repositories.insert(
                *namespace,
                Arc::new(repo_state_from_recovery(record, &shard.refs)?),
            );
        }
        for receipt in &shard.receipts {
            terminal_statuses.insert(
                OperationKey::new(receipt.namespace, receipt.operation_id),
                TerminalStatusEntry::Committed(retained_receipt(receipt)?),
            );
        }
        if let Some(sequence) = shard.committed_shard_sequence {
            shard_committed_sequences.insert(shard.shard_index, sequence);
        }
        // The generation, not its name: recovery opened these artifacts, and
        // handing over a path instead of the live reference would leave a
        // window in which nothing holds them and reclamation is legal.
        retained_generations.insert(
            shard.retained_generation.id,
            Arc::clone(&shard.retained_generation),
        );
        for layer in shard.index.delta_layers() {
            delta_layers_newest_first.push_back(layer.clone());
        }
        for run in shard.index.sealed_runs() {
            sealed_runs_newest_first.push_back(Arc::clone(run));
        }
    }

    Ok(CommittedRoot::new(
        repositories,
        LayeredObjectIndex::new(delta_layers_newest_first, sealed_runs_newest_first),
        terminal_statuses,
        shard_committed_sequences,
        retained_generations,
    ))
}

fn repo_state_from_recovery(
    record: &NamespaceRecord,
    refs: &[RefRecord],
) -> Result<RepoState, StoreError> {
    let mut typed_refs = TypedRefMap::new();
    for reference in refs.iter().filter(|r| r.namespace == record.namespace) {
        // Contract review 2026-07-28-A item 4: the ref-kind table is stated
        // once, in `checkpoint.rs`, in each direction. This file used to carry
        // a third copy that agreed with it today.
        typed_refs.insert(reference.target()?, reference.target);
    }
    Ok(RepoState {
        repo_sequence: record.repo_sequence,
        current_authority: record.current_authority,
        genesis_authority: record.genesis_authority,
        refs: typed_refs,
        lifecycle: record.lifecycle,
        storage_mode: record.storage_mode,
        previous_event_digest: record.previous_event_digest,
    })
}

fn retained_receipt(record: &ReceiptRecord) -> Result<RetainedReceipt, StoreError> {
    // Recovery step 10 has already promoted every row, so `None` here means a
    // receipt reached the root without passing through the promotion that
    // decides its retention. That is a store-consistency failure, not a value
    // to substitute.
    let first_visible_at_micros = record.first_receipt_visibility_micros.ok_or_else(|| {
        StoreError::Corruption(format!(
            "recovered receipt for operation {} has no first-visibility instant",
            record.operation_id.to_hex()
        ))
    })?;
    Ok(RetainedReceipt {
        operation_digest: record.operation_digest,
        receipt: CommitReceipt {
            operation_id: record.operation_id,
            repo_sequence: record.repo_sequence,
            current_authority: record.current_authority,
            refs: record.refs.clone(),
            objects_new: record.objects_new,
        },
        shard_sequence: record.shard_sequence,
        retry_until_micros: record.retry_until_micros,
        first_visible_at_micros,
        receipt_visible_until_micros: record.receipt_visible_until_micros,
    })
}

fn spawn_shard_writer(
    shared: Arc<EngineShared>,
    recovered: RecoveredShard,
) -> Result<ShardHandle, StoreError> {
    let shard_index = recovered.shard_index;
    let tail = recovered.tail.as_ref().ok_or_else(|| {
        StoreError::Corruption(format!(
            "shard {shard_index} reported ready with no active journal"
        ))
    })?;
    let counters = Arc::new(DurabilityCounters::default());
    let (journal, _scan) = Journal::open(&tail.path, &shared.root_uuid, Arc::clone(&counters))?;

    // The journal recovery installed is empty, so its next sequence is the one
    // after the committed tail. Checking rather than assuming: a mismatch here
    // would silently append into a sequence range recovery already adopted.
    let expected_next = recovered
        .committed_shard_sequence
        .map(|sequence| sequence.saturating_add(1))
        .unwrap_or(0);
    if journal.next_shard_sequence() != expected_next {
        return Err(StoreError::Corruption(format!(
            "shard {shard_index} recovered through sequence {expected_next} but its active \
             journal resumes at {}",
            journal.next_shard_sequence()
        )));
    }

    // Two corrections to replay accounting that are deliberately *not* the same
    // idea, however similar they look here.
    //
    // `run_entry_baseline` cancels **duplicate representation**; it is not a
    // claim that these particular runs lie below the checkpoint horizon.
    // Recovery both retains every run it finds and rebuilds every replayed frame
    // into the delta, so a frame a retained run already covers is counted twice.
    // Subtracting the run total *as it stood at open* removes one copy, and it
    // has to stay that open-time total: a later seal moves entries out of the
    // backlog and into runs above this fixed baseline, leaving the sum
    // unchanged. Restricting the subtraction to runs below the horizon would
    // double-count every post-checkpoint entry instead.
    //
    // `checkpoint_namespaces` really is a horizon claim, because namespaces have
    // no backlog term to cancel against. It must therefore come from the
    // checkpoint's own catalog rather than from `recovered.catalog`, which also
    // carries every namespace replay just rebuilt — and will rebuild again.
    //
    // Without a checkpoint both terms are zero, so a run's entries are counted
    // once in the run and once in the replayed backlog. That over-states the
    // pressure and can only refuse early, never admit work a reopen cannot
    // rebuild, so it stays as it is rather than widening this change.
    let (run_entry_baseline, checkpoint_namespaces) =
        if recovered.report.checkpoint_sequence.is_some() {
            (
                recovered
                    .retained_generation
                    .index_runs
                    .iter()
                    .map(|retained| retained.run().entry_count())
                    .sum::<u64>(),
                recovered.checkpoint_namespaces,
            )
        } else {
            (0, 0)
        };

    let mut repositories = BTreeMap::new();
    for (namespace, record) in recovered.catalog.iter() {
        repositories.insert(
            *namespace,
            repo_state_from_recovery(record, &recovered.refs)?,
        );
    }

    let writer = ShardWriter {
        builder: GroupBuilder::from_options(&shared.options),
        pending: Vec::new(),
        waiters: Vec::new(),
        group_base: BTreeMap::new(),
        in_flight_reservation: None,
        repositories,
        tail_generation: tail.logical_generation,
        rotation_wanted: false,
        durable_answer: None,
        attached_to: None,
        run_entry_baseline,
        checkpoint_namespaces,
        journal,
        shard_index,
        poison: None,
        shared,
    };

    let (submissions, receiver) = crossbeam_channel::bounded(submission_queue_depth(&writer));
    let thread = std::thread::Builder::new()
        .name(format!("levcs-store-shard-{shard_index}"))
        .spawn(move || run_shard_writer(writer, receiver))?;

    Ok(ShardHandle {
        submissions: Some(submissions),
        thread: Some(thread),
        counters,
    })
}

/// Two maximal groups' worth of queue.
///
/// One would make every group boundary a backpressure event even when the
/// device is keeping up; unbounded would replace a typed `Overloaded` refusal
/// with unbounded memory, which decision 9.8 rules out for the status root for
/// the same reason.
fn submission_queue_depth(writer: &ShardWriter) -> usize {
    (writer.shared.options.max_group_transactions as usize).saturating_mul(2)
}

// ===========================================================================
// The shard writer
// ===========================================================================

/// One shard's sequencer and journal writer.
///
/// Everything in here is owned by exactly one thread. `repo_sequence`, the
/// per-repository event chain, and `shard_sequence` are assigned with no
/// cross-shard coordination, which is sound only because a repository's shard
/// assignment never moves (scope 2.5).
struct ShardWriter {
    shared: Arc<EngineShared>,
    shard_index: u16,
    journal: Journal,
    builder: GroupBuilder,
    /// Parallel to the frames held by `builder`, in the same order.
    pending: Vec<Prepared>,
    /// Every caller this thread owes an outcome to, oldest first.
    ///
    /// Deliberately *not* stored inside [`Prepared`]. A panic anywhere in the
    /// sequencer or the publication window unwinds this thread, and a
    /// completion that unwound with the frame it belonged to is a request that
    /// never resolves — indistinguishable from a store that hung. Keeping the
    /// waiters on the writer means the panic handler can still reach them, and
    /// each one carries the publication phase it is actually in so that the
    /// handler resolves it as that phase rather than as the worst one.
    waiters: Vec<Waiter>,
    /// Speculative state: every earlier accepted transaction in the pending
    /// group is already applied here, which is what scope 6.3 step 1 requires
    /// the precondition checks to see.
    repositories: BTreeMap<NamespaceId, RepoState>,
    /// The repository state each namespace held *before* the open group
    /// touched it, so the whole group can be re-derived from a clean base when
    /// a member is dropped by the pre-mark deadline recheck.
    ///
    /// `None` records "this namespace did not exist yet", which is a different
    /// fact from "it existed with default state" and is the difference between
    /// restoring a repository and inventing one.
    group_base: BTreeMap<NamespaceId, Option<RepoState>>,
    /// The status-root reservation held by a transaction that is inside
    /// `prepare` and has not yet joined `pending`.
    ///
    /// Scope 6.3 steps 1-3 are pre-append and definitively absent on failure,
    /// including on a panic. Without this, a panic between `reserve` and the
    /// push into `pending` leaves a `Pending` entry that nothing owns and that
    /// no recovery resolves, because recovery only ever sees what reached the
    /// device — and nothing did.
    in_flight_reservation: Option<OperationKey>,
    /// Logical index generation of the active journal, so an index location
    /// built here resolves to the same pinned file after a reopen.
    tail_generation: u64,
    /// Set by `prepare` when this submission's operation ID is already in
    /// flight under the same stable digest. Names the leader whose waiter the
    /// follower's completion is moved onto.
    attached_to: Option<OperationKey>,
    /// Set by `prepare` when the operation already committed and the caller is
    /// retrying. Carries the durable receipt out to `accept`, which completes
    /// the waiter with it -- a retry is answered, not refused.
    durable_answer: Option<CommitReceipt>,
    /// Set by `sequence_into_frame` when the forming group no longer fits the
    /// active journal, and consumed by `accept`. A flag rather than an error
    /// variant because the condition is not a refusal — nothing is wrong with
    /// the transaction, and the answer is to seal and continue.
    rotation_wanted: bool,
    /// Sealed-run entries that some other term of the replay ceiling already
    /// accounts for — a **duplicate-representation baseline**, not a horizon.
    ///
    /// Recovery retains every run it finds *and* rebuilds every replayed frame
    /// into the delta, so frames a retained run covers arrive in the ceiling
    /// twice. This cancels one copy. It is the run total as of the moment it was
    /// set, and it stays fixed while the shard runs: a seal moves entries from
    /// the backlog into runs *above* it, which is exactly why the total does not
    /// move. It says nothing about which side of the checkpoint those runs sit
    /// on, and must not be narrowed to the ones below it.
    run_entry_baseline: u64,
    /// Namespaces the newest checkpoint's own catalog carries, and therefore the
    /// ones a reopen does not rebuild by replaying.
    ///
    /// This one *is* a horizon claim: namespaces have no backlog term to cancel
    /// against, so it must count the checkpoint's catalog rather than the live
    /// or fully replayed one, which also holds namespaces created above the
    /// horizon that every replay rebuilds.
    checkpoint_namespaces: u64,
    poison: Option<StoreError>,
}

/// One shard's unsealed index backlog, summed from one captured root.
#[derive(Copy, Clone, Debug, Default)]
struct UnsealedBacklog {
    layers: usize,
    entries: u64,
    encoded_bytes: u64,
    /// The highest shard sequence any of those layers covers, which is what a
    /// seal built from them may claim to cover.
    through_shard_sequence: u64,
}

/// Which of scope 6.3's phases a caller is actually in.
///
/// The fate of a request on an abnormal exit is a function of this and nothing
/// else. Treating every panic as a publication panic is what lets a transaction
/// that never reached step 4 be reported as possibly durable, and a transaction
/// that is already committed be reported as poisoned.
enum WaiterPhase {
    /// Steps 1-3. Nothing is appended and nothing can be; a failure here is
    /// definitively absent and releases the reservation.
    PreAppend,
    /// Steps 4-8, the poison window. A failure here leaves the operation
    /// `Resolving` and the shard read-only until recovery.
    Publishing,
    /// Steps 9-10. The fence succeeded and the root published, so the only
    /// honest outcome is the receipt. Scope 6.3: failure here is not a failure.
    Committed(CommitReceipt),
}

struct Waiter {
    completion: SharedCompletion,
    phase: WaiterPhase,
    /// The status-root reservation this waiter owns while it is `PreAppend`.
    /// Taken over by step 8 once the group publishes.
    reservation: Option<OperationKey>,
    /// Callers that submitted the same operation ID with the same stable digest
    /// while this one was in flight. They appended nothing and hold no
    /// reservation; they exist only to be told what this waiter is told.
    ///
    /// Kept on the waiter rather than in a side table keyed by operation, so
    /// that a follower cannot outlive the request it is following: every path
    /// that resolves a waiter drops it, and the followers go with it whether
    /// they were answered by a receipt, an error, a poison, or an unwind.
    followers: Vec<SharedCompletion>,
}

impl Waiter {
    fn new(completion: SharedCompletion) -> Self {
        Self {
            completion,
            phase: WaiterPhase::PreAppend,
            reservation: None,
            followers: Vec::new(),
        }
    }

    /// Answer this request and everyone coalesced onto it, with one outcome.
    ///
    /// The single place a waiter is completed. There are eight sites that
    /// resolve one -- commit, pre-append refusal, poison drain, deadline drop,
    /// panic unwind, and the durable-retry answer among them -- and a follower
    /// that any one of them forgot would hang forever with no error and no
    /// receipt, which is the failure mode hardest to notice and hardest to
    /// diagnose. Routing all of them through here makes "a follower is answered
    /// exactly when its leader is" true by construction.
    fn resolve(self, outcome: Result<CommitReceipt, StoreError>) {
        for follower in &self.followers {
            follower.complete(outcome.clone());
        }
        self.completion.complete(outcome);
    }
}

/// One sequenced transaction, complete except for where its frame landed.
struct Prepared {
    key: OperationKey,
    operation_digest: ObjectId,
    retry_until_micros: i64,
    first_visible_at_micros: i64,
    shard_sequence: u64,
    /// The repository state *after* this transaction.
    repo_state: Arc<RepoState>,
    objects: Vec<(ObjectId, u8)>,
    receipt: CommitReceipt,
    /// This member's adoption pin, if it adopts a projection.
    ///
    /// Beside the `Arc` and not inside it: see [`AdoptionSlot`]. It is attached
    /// to whichever `Prepared` actually joins `pending` — the group-full path
    /// prepares twice, and a pin attached to the discarded first attempt would
    /// settle when that attempt dropped, while the transaction it belongs to
    /// went on to append.
    adoption: Option<AdoptionSlot>,
    /// Retained so the whole group can be re-sequenced, re-chained, and
    /// re-signed when the pre-mark deadline recheck drops a member.
    ///
    /// Signing covers `SignedCommittedTransactionV1::signing_digest`, which
    /// commits to the chained `previous_event_digest`; dropping a member
    /// therefore invalidates every signature after it. Keeping only the derived
    /// frame would make a partial repair the only available repair, and a
    /// partial repair is a durable, correctly fenced frame carrying a signature
    /// that verifies against nothing.
    transaction: Arc<ValidatedTransaction>,
}

fn run_shard_writer(mut writer: ShardWriter, submissions: Receiver<Command>) {
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        loop {
            // The idle bound is a receive deadline, not a timer thread: an
            // open group closes on time even when nothing else arrives, and a
            // shard with no open group blocks instead of spinning.
            let message = match writer.builder.time_to_close() {
                Some(remaining) => submissions.recv_timeout(remaining),
                None => submissions
                    .recv()
                    .map_err(|_| RecvTimeoutError::Disconnected),
            };
            match message {
                Ok(Command::Submit(submission)) => writer.accept(submission),
                // The group boundary. Publishing first is not tidiness: the
                // checkpoint is about to declare a committed prefix durable,
                // and an open group holds sequenced frames that are not fenced
                // yet. A reply the caller can no longer receive is dropped, and
                // the checkpoint still stands — it is durable state, not a
                // response.
                Ok(Command::Checkpoint(reply)) => {
                    writer.publish_open_group();
                    let outcome = writer.checkpoint();
                    let _ = reply.send(outcome);
                }
                Err(RecvTimeoutError::Timeout) => writer.publish_open_group(),
                Err(RecvTimeoutError::Disconnected) => {
                    // A transaction already accepted is already sequenced.
                    // Closing the engine publishes it rather than dropping it
                    // with its waiter attached.
                    writer.publish_open_group();
                    break;
                }
            }
        }
    }));

    if let Err(payload) = unwound {
        // A writer-thread panic still resolves every caller this thread owes an
        // outcome to — a completion that unwound with its frame is a request
        // that never resolves. What each caller is told is decided by the phase
        // it was in, not by where the catch happens to be: this boundary sees
        // pre-append requests and published-but-unwoken requests as well as the
        // poison window, and reporting all three as `ShardPoisoned` would claim
        // that a transaction which never reached step 4 might be durable.
        let poison =
            writer.poison_error("the writer thread panicked inside the publication window".into());
        let mut poisoned_any = false;
        for waiter in std::mem::take(&mut writer.waiters) {
            match waiter.phase {
                WaiterPhase::PreAppend => {
                    if let Some(key) = waiter.reservation {
                        writer.release_reservation(&key);
                    }
                    waiter.resolve(Err(pre_append_panic_error()));
                }
                WaiterPhase::Publishing => {
                    poisoned_any = true;
                    waiter.resolve(Err(poison.clone()));
                }
                WaiterPhase::Committed(ref receipt) => {
                    let receipt = receipt.clone();
                    waiter.resolve(Ok(receipt));
                }
            }
        }
        if let Some(key) = writer.in_flight_reservation.take() {
            // A panic strictly inside `prepare`, before the transaction had a
            // waiter phase to be in.
            writer.release_reservation(&key);
        }
        if poisoned_any {
            writer.poison.get_or_insert(poison);
        }
        std::panic::resume_unwind(payload);
    }
}

/// The outcome of a panic in scope 6.3 steps 1-3.
///
/// Definitive, not poisoning: no sequence was consumed, no byte was written,
/// and the reservation is released, so the operation reads back `Unknown` and
/// the caller may retry. `Conflict` is the taxonomy's definitive-rejection
/// variant and is what the ordinary pre-append refusals in this file already
/// return.
fn pre_append_panic_error() -> StoreError {
    StoreError::Conflict(
        "the sequencer panicked before this transaction was marked Resolving; scope 6.3 steps \
         1-3 are pre-append, so nothing was appended and nothing can be"
            .into(),
    )
}

impl ShardWriter {
    fn accept(&mut self, submission: Submission) {
        let Submission {
            mut transaction,
            completion,
        } = submission;
        // Registered before anything that can fail or panic. Until this
        // transaction joins `pending`, it is the last waiter in the list and
        // `fail_newest_waiter` is what resolves it.
        self.waiters.push(Waiter::new(completion));

        // Out **before** the `Arc`, which is the only moment it can leave: an
        // `Arc` has no move-out, and this pin has to be settled by hand. From
        // here it is a local, and every failure below settles it explicitly.
        let adoption = transaction.take_adoption();
        let transaction = Arc::new(transaction);

        // Every pre-append refusal in this function settles the pin *before*
        // resolving the waiter. Letting the local drop at the end of scope
        // would settle it too, but only after the caller already had its
        // answer — so a submit could return while staging still believed the
        // pin was live, and a caller that immediately asked staging would get
        // the pre-submit answer. Settling first makes the order a statement
        // rather than a consequence of where `adoption` happens to be declared.
        macro_rules! refuse {
            ($error:expr) => {{
                drop(adoption);
                self.fail_newest_waiter($error);
                return;
            }};
        }

        if let Some(poison) = self.poison.clone() {
            refuse!(poison);
        }

        // Pre-append revalidation, and the *only* validation that may use the
        // pin's read-only view. `resolve_committed` is the post-fence
        // counterpart and its contract requires the frame to already be
        // durable, so calling it here would be wrong in the dangerous
        // direction — it would treat an unwritten frame as authority.
        if let Some(slot) = adoption.as_ref() {
            if let Err(error) = self.revalidate_adoption(&transaction, slot) {
                refuse!(error);
            }
        }

        let (mut prepared, frame) = match self.prepare_caught(&transaction) {
            Ok(pair) => pair,
            Err(error) => {
                // A second copy of a request already in flight. Its own
                // waiter is removed and its completion moved onto the leader,
                // so from here it is answered by whatever resolves the leader
                // and by nothing else.
                if let Some(key) = self.attached_to.take() {
                    drop(adoption);
                    if let Some(follower) = self.waiters.pop() {
                        match self
                            .waiters
                            .iter_mut()
                            .find(|waiter| waiter.reservation == Some(key))
                        {
                            Some(leader) => leader.followers.push(follower.completion),
                            // The leader vanished between reserving and this
                            // lookup. It cannot: `reserve` answered `Attached`
                            // against the status root, this writer owns every
                            // transition of that entry, and nothing else runs
                            // between the two points on this thread. Answering
                            // the follower with a definitive refusal is still
                            // better than dropping its completion, which would
                            // hang the caller with no outcome at all.
                            None => follower.resolve(Err(self.poison_error(format!(
                                "operation {} attached to a leader this shard is not holding",
                                key.operation_id.to_hex()
                            )))),
                        }
                    }
                    return;
                }

                // A retry of an operation that already committed. The receipt
                // is the durable one, so nothing is sequenced and no frame is
                // appended for it.
                if let Some(receipt) = self.durable_answer.take() {
                    drop(adoption);
                    if let Some(waiter) = self.waiters.pop() {
                        if let Some(key) = waiter.reservation {
                            self.release_reservation(&key);
                        }
                        waiter.resolve(Ok(receipt));
                    }
                    return;
                }
                if !std::mem::take(&mut self.rotation_wanted) {
                    refuse!(error);
                }
                // `prepare` reserved before sequencing and the fit was tested
                // after, so the reservation is held and the speculative state
                // is not yet advanced -- that insertion happens past the test.
                // Releasing the reservation is therefore the whole rollback.
                if let Some(key) = self.in_flight_reservation.take() {
                    self.release_reservation(&key);
                }
                self.publish_open_group();
                if let Some(poison) = self.poison.clone() {
                    refuse!(poison);
                }
                if let Err(error) = self.rotate_journal() {
                    refuse!(error);
                }
                match self.prepare_caught(&transaction) {
                    Ok(pair) => pair,
                    Err(error) => refuse!(error),
                }
            }
        };

        if let Err(frame) = self.builder.push(frame) {
            // The group is full. The new request is rolled back completely —
            // reservation released, speculative state restored — *before* the
            // open group publishes, and re-prepared afterwards.
            //
            // The alternative, publishing while this request is prepared but
            // not yet in `pending`, is what made a publication panic report a
            // trailing request as poisoned though it never appended, and leave
            // its reservation pending. It also made its `shard_sequence` a
            // prediction about how many members the group about to publish
            // would keep, which the pre-mark deadline recheck can change.
            drop(frame);
            self.roll_back_prepared(&prepared);
            self.publish_open_group();
            if let Some(poison) = self.poison.clone() {
                refuse!(poison);
            }
            let (mut reprepared, frame) = match self.prepare_caught(&transaction) {
                Ok(pair) => pair,
                Err(error) => refuse!(error),
            };
            self.builder
                .push(frame)
                .expect("an empty group admits any frame");
            self.attach_newest_reservation(reprepared.key);
            // Onto the second preparation, because the first was rolled back
            // and dropped. `publish_open_group` above appended the *previous*
            // group, never this transaction, so the pin is still `BeforeAppend`
            // and this attachment is not late.
            reprepared.adoption = adoption;
            self.pending.push(reprepared);
        } else {
            self.attach_newest_reservation(prepared.key);
            prepared.adoption = adoption;
            self.pending.push(prepared);
        }

        if self.builder.is_closed() {
            self.publish_open_group();
        }
    }

    /// Prove the pin still protects the projection this frame is about to name.
    ///
    /// The pairing itself is guaranteed by [`StagedProjectionAdoption`], which
    /// cannot be assembled from mismatched halves. What that cannot guarantee
    /// is *time*: the descriptor was derived when the session finalized, and a
    /// submit happens later. This recomputes it from the pin's current
    /// read-only resolution and requires the two to be identical.
    ///
    /// Rebuilt through staging's own [`install_from_resolution`] rather than
    /// compared field by field. A second derivation of a canonical value is a
    /// second opinion about it, and the fields it forgot to compare would be
    /// exactly the ones that drifted.
    fn revalidate_adoption(
        &mut self,
        transaction: &ValidatedTransaction,
        slot: &AdoptionSlot,
    ) -> Result<(), StoreError> {
        let Some(descriptor) = transaction.projection() else {
            return Err(self.pre_append_conflict(
                "a transaction carries an adoption pin but no install descriptor".into(),
            ));
        };
        let Some(resolution) = slot.resolution() else {
            return Err(self.pre_append_conflict(
                "a transaction's adoption pin was already settled before it was sequenced".into(),
            ));
        };
        let resolution = resolution?;

        // The projection is bound to one repository at `begin`, and adopting it
        // into another would install objects under a namespace that never
        // agreed to them — the membership boundary §4 makes structural
        // everywhere else.
        let bound = NamespaceId::from(resolution.session.destination_repo);
        if bound != transaction.namespace {
            return Err(self.pre_append_conflict(format!(
                "staged projection session {} is bound to repository {} and cannot be adopted \
                 into {}",
                hex::encode(resolution.session.session_id),
                bound.to_hex(),
                transaction.namespace.to_hex()
            )));
        }

        self.adoption_fits_run_ceilings(&resolution)?;

        let current = crate::staging::install_from_resolution(&resolution)?;
        if current != *descriptor {
            return Err(self.pre_append_conflict(format!(
                "the install descriptor for staged projection session {} no longer matches what \
                 its pin resolves to; the session changed between finalize and submit",
                hex::encode(descriptor.session_id)
            )));
        }

        Ok(())
    }

    /// A refusal that happens before anything is sequenced.
    ///
    /// `Conflict` is the taxonomy's definitive-rejection variant, which is what
    /// every pre-append refusal in this file returns: nothing was appended and
    /// nothing can be, so the caller may retry.
    fn pre_append_conflict(&self, message: String) -> StoreError {
        StoreError::Conflict(message)
    }

    /// Scope 6.3 steps 1-3 with their own unwind boundary.
    ///
    /// A panic in here is a pre-append failure by definition, so it must not
    /// take the shard with it: `later_append_allowed_before_recovery` is true
    /// for every step 1-3 row of the frozen oracle, and a dead writer thread
    /// makes that false no matter what the error says.
    fn prepare_caught(
        &mut self,
        transaction: &Arc<ValidatedTransaction>,
    ) -> Result<(Prepared, Frame), StoreError> {
        let sequence = self.journal.next_shard_sequence() + self.pending.len() as u64;
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.prepare(transaction, sequence)
        })) {
            Ok(result) => result,
            Err(_) => {
                if let Some(key) = self.in_flight_reservation.take() {
                    self.release_reservation(&key);
                }
                Err(pre_append_panic_error())
            }
        }
    }

    /// Hand the reservation the newest waiter is about to depend on to that
    /// waiter, so a panic before publication releases exactly one reservation
    /// per unresolved caller.
    fn attach_newest_reservation(&mut self, key: OperationKey) {
        self.in_flight_reservation = None;
        if let Some(waiter) = self.waiters.last_mut() {
            waiter.reservation = Some(key);
        }
    }

    /// Undo a prepared-but-unpublished transaction completely: release its
    /// status reservation and restore the speculative repository state it
    /// advanced. No sequence was consumed, because sequences are assigned at
    /// publication.
    fn roll_back_prepared(&mut self, prepared: &Prepared) {
        self.release_reservation(&prepared.key);
        self.in_flight_reservation = None;
        let namespace = prepared.key.namespace;
        // The group base still holds this namespace's pre-image only if this
        // transaction is the one that recorded it; otherwise an earlier member
        // of the open group did, and its post-state is what must be restored.
        let restored = self
            .pending
            .iter()
            .rev()
            .find(|earlier| earlier.key.namespace == namespace)
            .map(|earlier| (*earlier.repo_state).clone());
        match restored {
            Some(state) => {
                self.repositories.insert(namespace, state);
            }
            None => match self.group_base.remove(&namespace) {
                Some(Some(before)) => {
                    self.repositories.insert(namespace, before);
                }
                Some(None) => {
                    self.repositories.remove(&namespace);
                }
                None => {}
            },
        }
    }

    /// Resolve the most recently registered waiter, which is the transaction
    /// currently being accepted.
    fn fail_newest_waiter(&mut self, error: StoreError) {
        if let Some(waiter) = self.waiters.pop() {
            if let Some(key) = waiter.reservation {
                self.release_reservation(&key);
            }
            waiter.resolve(Err(error));
        }
    }

    /// Admission, reservation, and scope 6.3 steps 1 to 3 for one new
    /// submission.
    ///
    /// Ordering inside this function is load-bearing. Every refusal that can
    /// happen must happen before the reservation is turned into a group
    /// member. `shard_sequence` is *not* consumed here: it is the tentative
    /// position `sequence` this transaction would occupy, and the journal's
    /// counter advances only at publication, once the pre-mark deadline
    /// recheck has decided which members survive. Consuming it here would make
    /// a dropped member leave a sequence hole, which poisons the shard.
    fn prepare(
        &mut self,
        transaction: &Arc<ValidatedTransaction>,
        sequence: u64,
    ) -> Result<(Prepared, Frame), StoreError> {
        let namespace = transaction.namespace;
        let key = OperationKey::new(namespace, transaction.operation_id);
        let now = now_micros();

        // The configured per-transaction ceilings, checked where a consumer's
        // input actually arrives: `submit` is the only entry point that takes
        // a caller-shaped transaction, and the codec's static maxima are a
        // hostile-decode bound, not an operator's configuration. Refused before
        // anything is reserved or sequenced.
        let objects = transaction.objects.len() as u64;
        let allowed_objects = u64::from(self.shared.options.max_objects_per_transaction);
        if objects > allowed_objects {
            return Err(StoreError::LimitExceeded {
                limit: "max_objects_per_transaction",
                observed: objects,
                allowed: allowed_objects,
            });
        }
        let refs = transaction.refs.len() as u64;
        let allowed_refs = u64::from(self.shared.options.max_refs_per_transaction);
        if refs > allowed_refs {
            return Err(StoreError::LimitExceeded {
                limit: "max_refs_per_transaction",
                observed: refs,
                allowed: allowed_refs,
            });
        }

        // Decision 9.8 ordering, first rule: a committed or expired operation
        // is answered from the committed root and never touches the status
        // root.
        //
        // The rule is `oracle::coalescing_decision`'s durable branch —
        // `ReturnDurable` on a matching digest, `OperationIdMismatch`
        // otherwise — applied to a terminal entry rather than restated. What
        // makes the digest load-bearing is that an operation ID alone cannot
        // distinguish a retry from a different request reusing an identity, and
        // answering the second with the first's receipt would tell a caller its
        // transaction committed when another one did.
        if let Some(entry) = self.shared.committed.load().terminal_status(&key) {
            if entry.operation_digest() != transaction.operation_digest {
                return Err(StoreError::Conflict(format!(
                    "operation {} already resolved under a different stable digest; one \
                     operation ID names one request",
                    key.operation_id.to_hex()
                )));
            }
            return match entry.transaction_status() {
                // Not an error, so it travels as a flag rather than through the
                // error channel: `accept` completes this waiter with the
                // receipt instead of failing it. Smuggling a success through
                // `StoreError` would make every caller of `prepare` responsible
                // for noticing that one variant means "it worked".
                TransactionStatus::Committed(receipt) => {
                    self.durable_answer = Some(receipt);
                    Err(StoreError::Overloaded {
                        limit: "durable_answer",
                        retry_after_micros: 0,
                    })
                }
                // The receipt aged out and only the tombstone remains, which is
                // what stops the ID being reused — but it is no longer an
                // answer about *this* submit's outcome, so it cannot be
                // returned as one.
                TransactionStatus::Expired {
                    tombstone_until_micros,
                    ..
                } => Err(StoreError::Conflict(format!(
                    "operation {} committed and its receipt is no longer retained; the ID stays \
                     bound until {tombstone_until_micros}",
                    key.operation_id.to_hex()
                ))),
                // A terminal entry is `Committed` or `Expired` by construction.
                // Naming the rest is the no-catch-all rule: a third terminal
                // shape must fail this compile rather than fall through to a
                // default answer about a durable operation.
                status @ (TransactionStatus::Pending { .. }
                | TransactionStatus::Resolving { .. }
                | TransactionStatus::Unknown) => Err(self.poison_error(format!(
                    "operation {} has a terminal entry reporting {status:?}",
                    key.operation_id.to_hex()
                ))),
            };
        }

        // Plan §5.3: at a hard ceiling the shard seals synchronously **before
        // admitting more work**. Here, and not after publishing, because this is
        // the last point at which a refusal has reserved and sequenced nothing —
        // a seal that fails partway through has to poison, and poisoning a shard
        // that has just accepted a transaction owes that caller an answer it can
        // no longer give.
        self.seal_index_if_required(transaction)?;

        // The reservation is what makes two concurrent submissions of one
        // operation ID resolvable at all. It happens before sequencing, so a
        // refusal here has consumed nothing.
        self.reserve(key, transaction, now)?;

        // Everything from here on releases the reservation on failure. Scope
        // 6.3 steps 1-3 fail definitively and pre-append, and leaving a
        // `Pending` entry behind would report `Pending` forever for an
        // operation the oracle calls definitively absent.
        match self.sequence_into_frame(transaction, sequence, now) {
            Ok(pair) => Ok(pair),
            Err(error) => {
                self.release_reservation(&key);
                Err(error)
            }
        }
    }

    /// Scope 6.3 steps 1 to 3 and the frame they feed, for a transaction whose
    /// reservation already exists.
    ///
    /// Called both by `prepare` for a new submission and by `reform_group` for
    /// a member being re-sequenced after an earlier member was dropped. There
    /// is exactly one of these because the repair path must produce bytes
    /// indistinguishable from the ones the first pass would have produced at
    /// the same position; two implementations of "sequence, chain, sign, encode"
    /// is precisely how a repaired suffix acquires a signature over a chain
    /// that no longer exists.
    fn sequence_into_frame(
        &mut self,
        transaction: &Arc<ValidatedTransaction>,
        shard_sequence: u64,
        now: i64,
    ) -> Result<(Prepared, Frame), StoreError> {
        let namespace = transaction.namespace;
        let key = OperationKey::new(namespace, transaction.operation_id);
        let state = self.speculative_state(transaction)?;
        let sequenced = self.sequence_and_sign(transaction, &state, now)?;

        let payload = sequenced.payload.encode_canonical()?;
        let payload_len = payload.len() as u64;
        let total_len = frame_total_len(payload_len);

        // The segment ceiling, and the only place it is enforced. A journal
        // that holds a frame is sealed into a segment sooner or later — by a
        // rotation, a checkpoint, or the next reopen — and none of those can
        // be refused: a checkpoint that could not seal would leave its frames
        // outside the manifest, and a reopen that could not would not open.
        // So the slot is taken here, when an empty journal is about to stop
        // being empty, and every seal afterwards spends a slot already
        // counted. Frames of one group are sequenced against the same empty
        // journal and get the same answer, since nothing is sealed between
        // them. Before anything is marked `Resolving`, so the refusal is a
        // clean pre-append condition; and `LimitExceeded`, not `Overloaded`,
        // because nothing in Phase 1 retires a segment and a retry meets the
        // same count.
        if self.journal.last_appended_shard_sequence().is_none() {
            let allowed = u64::from(self.shared.options.max_retained_segments);
            let retained =
                retained_segments_of(&self.shared.committed.load(), self.shard_index).unwrap_or(0);
            if retained >= allowed {
                return Err(StoreError::LimitExceeded {
                    limit: "max_retained_segments",
                    observed: retained.saturating_add(1),
                    allowed,
                });
            }
        }

        // Two independent rotation triggers, and the second is not implied by
        // the first. A group that no longer fits the preallocated file must
        // rotate or be refused; a cursor that has reached `segment_max_bytes`
        // must rotate so segments stay near their configured size, and with
        // `segment_max_bytes < journal_preallocate_bytes` that boundary arrives
        // first and every time. Checking only the fit let a shard run to the
        // end of its preallocation whatever the segment ceiling said.
        //
        // The exact frame length is known here and nowhere earlier, so this is
        // where both are discovered — before anything is marked `Resolving`,
        // which keeps it a clean pre-append condition.
        let group_end = self.builder.bytes().saturating_add(total_len);
        let over_segment_ceiling = self
            .journal
            .should_rotate(self.shared.options.segment_max_bytes);
        if !self.journal.fits(group_end) || over_segment_ceiling {
            // A frame no *empty* journal could hold is a ceiling and not a
            // rotation: sealing would produce a fresh journal that refuses it
            // again, so the shard would seal once per submit forever and still
            // never accept it.
            //
            // Measured against the space a fresh journal actually offers, which
            // is the preallocation less its header — a new journal's cursor
            // starts past that header, so comparing the frame with the whole
            // preallocation calls a frame rotatable when no rotation can ever
            // seat it.
            let preallocated = self.shared.options.journal_preallocate_bytes;
            let usable = preallocated.saturating_sub(JOURNAL_HEADER_LEN as u64);
            if total_len > usable {
                return Err(StoreError::LimitExceeded {
                    limit: "journal_preallocate_bytes",
                    observed: total_len,
                    allowed: usable,
                });
            }
            // Rotation cannot happen from in here. The open group's frames are
            // built but not appended, and each carries `journal_id` in its
            // header; sealing now would leave them naming a journal that no
            // longer takes writes. `accept` publishes the open group first and
            // then rotates, which is the same shape the group-full path uses.
            self.rotation_wanted = true;
            return Err(StoreError::Overloaded {
                limit: "active_journal",
                retry_after_micros: 0,
            });
        }

        let frame = Frame {
            header: FrameHeader {
                flags: 0,
                total_len,
                journal_id: self.journal.journal_id(),
                shard_sequence,
                repo_sequence: sequenced.receipt.repo_sequence,
                namespace: *key.namespace.as_bytes(),
                operation_id: *key.operation_id.as_bytes(),
                operation_digest: transaction.operation_digest,
                payload_len,
                // Derived by `Frame::encode`; carried here so the value this
                // writer holds is the value that reaches the device.
                payload_digest: crate::format::digest(
                    crate::format::FRAME_PAYLOAD_DIGEST_DOMAIN,
                    &payload,
                ),
            },
            payload,
        };

        // The speculative state of scope 6.3 step 1 advances here, not at
        // publication: every later member of the forming group must check its
        // preconditions against every earlier accepted one.
        //
        // The pre-image is recorded the first time the open group touches a
        // namespace, and it is the *only* way back: the pre-mark deadline
        // recheck can drop any member, and every retained member after it has
        // to be re-derived from the state that member saw, not from the state
        // the dropped member left.
        self.group_base
            .entry(namespace)
            .or_insert_with(|| self.repositories.get(&namespace).cloned());
        self.repositories
            .insert(namespace, (*sequenced.repo_state).clone());

        Ok((
            Prepared {
                key,
                operation_digest: sequenced.operation_digest,
                retry_until_micros: sequenced.retry_until_micros,
                first_visible_at_micros: sequenced.first_visible_at_micros,
                shard_sequence,
                repo_state: sequenced.repo_state,
                objects: sequenced.objects,
                receipt: sequenced.receipt,
                // Attached by `accept`, which owns the pin until it knows which
                // preparation is the one that lands.
                adoption: None,
                transaction: Arc::clone(transaction),
            },
            frame,
        ))
    }

    fn speculative_state(
        &self,
        transaction: &ValidatedTransaction,
    ) -> Result<RepoState, StoreError> {
        let namespace = transaction.namespace;
        let existing = self.repositories.get(&namespace);

        if let Some(genesis) = transaction.create_genesis_authority {
            if let Some(existing) = existing {
                // Plan §4 identity invariant 2: the binding is permanent.
                return Err(StoreError::Conflict(format!(
                    "namespace {} is already bound to genesis {}; refusing to rebind to {}",
                    namespace.to_hex(),
                    hex::encode(existing.genesis_authority.0),
                    hex::encode(genesis.0)
                )));
            }
            return Ok(RepoState {
                repo_sequence: 0,
                // Zero, not the genesis: `old_authority` in the event and
                // `expected_authority` in the frame are the same fact written
                // twice, and a create transaction's expected authority is
                // nothing. Seeding this with the genesis would make the two
                // copies disagree in every init frame the store ever writes.
                current_authority: ObjectId([0u8; 32]),
                genesis_authority: genesis,
                refs: TypedRefMap::new(),
                lifecycle: NamespaceLifecycle::Active,
                storage_mode: NamespaceStorageMode::Full,
                previous_event_digest: ObjectId([0u8; 32]),
            });
        }

        let existing = existing.ok_or_else(|| {
            StoreError::Conflict(format!(
                "namespace {} is not bound; a transaction that does not create a repository \
                 cannot be the first one in it",
                namespace.to_hex()
            ))
        })?;
        if !matches!(existing.lifecycle, NamespaceLifecycle::Active) {
            return Err(StoreError::Conflict(format!(
                "namespace {} does not admit mutation in lifecycle {:?}",
                namespace.to_hex(),
                existing.lifecycle
            )));
        }
        Ok(existing.clone())
    }

    /// Scope 6.3 steps 2 and 3, and the mutable-precondition half of step 1.
    ///
    /// The signer is called inline and in repository-sequence order, so no
    /// speculative suffix can exist to repair: each member is chained, signed,
    /// and sequenced completely before the next is looked at. Moving signing
    /// onto its own bounded pool (deliverable 5) is what introduces
    /// out-of-order completion, and with it the suffix re-chaining that
    /// deliverable owns.
    fn sequence_and_sign(
        &mut self,
        transaction: &ValidatedTransaction,
        before: &RepoState,
        now: i64,
    ) -> Result<Sequenced, StoreError> {
        let namespace = transaction.namespace;
        let creates = transaction.create_genesis_authority.is_some();

        // Mutable preconditions only. Nothing here re-parses, re-hashes,
        // re-verifies a signature, or re-evaluates policy: those ran before
        // the transaction was validated, and repeating them inside the
        // mutation lane is what the sequencer exists to avoid.
        let mut refs = before.refs.clone();
        let mut applied = Vec::with_capacity(transaction.refs.len());
        for update in &transaction.refs {
            let observed = refs.get(&update.target).copied();
            if observed != update.expected {
                return Err(StoreError::Conflict(format!(
                    "typed ref CAS for {:?} in namespace {} expected {:?} but observed {:?}",
                    update.target,
                    namespace.to_hex(),
                    update.expected.map(|id| hex::encode(id.0)),
                    observed.map(|id| hex::encode(id.0))
                )));
            }
            let new = match update.mutation {
                RefMutation::Set(target) => {
                    refs.insert(update.target.clone(), target);
                    Some(target)
                }
                RefMutation::Delete => {
                    refs.remove(&update.target);
                    None
                }
            };
            applied.push(AppliedRefV1 {
                target: update.target.clone(),
                old: observed,
                new,
                force: update.force,
            });
        }

        let expected_authority = transaction
            .expected_authority
            .unwrap_or(ObjectId([0u8; 32]));
        if !creates && expected_authority != before.current_authority {
            return Err(StoreError::Conflict(format!(
                "authority CAS for namespace {} expected {} but observed {}",
                namespace.to_hex(),
                hex::encode(expected_authority.0),
                hex::encode(before.current_authority.0)
            )));
        }
        let new_authority = transaction
            .new_authority
            .unwrap_or(before.current_authority);
        if creates && Some(before.genesis_authority) != transaction.new_authority {
            // The catalog binds `current_authority` from the event's
            // `new_authority` and `genesis_authority` from the create record.
            // A create that moves the first to something other than the second
            // would bind a repository to an authority it never held.
            return Err(StoreError::Conflict(
                "a repository-create transaction must set its new authority to the genesis \
                 authority it binds"
                    .into(),
            ));
        }

        // Scope 6.3 step 3, stated once (`deadline_permits_append`) and
        // delegated to the frozen oracle rather than restated. This evaluation
        // is the one at sequencing time; the binding one runs again immediately
        // before the group is marked `Resolving`.
        deadline_permits_append(now, transaction.retry_until_micros)
            .map_err(|reason| reason.into_error(transaction.operation_id))?;

        let repo_sequence = if creates {
            0
        } else {
            before.repo_sequence.checked_add(1).ok_or_else(|| {
                StoreError::Corruption(format!(
                    "repo_sequence overflow in namespace {}",
                    namespace.to_hex()
                ))
            })?
        };

        let mut object_ids: Vec<ObjectId> = transaction.objects.iter().map(|o| o.id).collect();
        object_ids.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        let commit_ids: Vec<ObjectId> = transaction
            .objects
            .iter()
            .filter(|object| matches!(object.object_type, ObjectType::Commit))
            .map(|object| object.id)
            .collect();

        let mut ref_states: Vec<RefStateV1> = refs
            .iter()
            .map(|(target, object)| RefStateV1 {
                target: target.clone(),
                object: *object,
            })
            .collect();
        ref_states.sort();
        let resulting_state_digest = protocol::ref_state_digest(&ref_states)
            .map_err(|e| StoreError::Corruption(format!("resulting state digest: {e}")))?;

        let committed = CommittedTransactionV1 {
            repo_id: ObjectId(*namespace.as_bytes()),
            repo_sequence,
            previous_event_digest: before.previous_event_digest,
            sequenced_at_micros: now,
            source_kind: transaction.evidence.source_kind(),
            // The evidence, never this instance's signing key. Frozen mirror
            // validation requires `destination_event.actor == source_instance`
            // for all four mirror kinds, and the administrative signing digests
            // bind `actor` directly, so `actor` is a property of the evidence
            // that this event restates. Filling it from the destination signer
            // produces an event that signs, fences and publishes, and only then
            // fails evidence verification — at a mirror, on another instance,
            // with the transaction already durable and unwithdrawable.
            actor: transaction.evidence.actor(),
            operation_id: *transaction.operation_id.as_bytes(),
            operation_digest: transaction.operation_digest,
            signed_evidence_digest: transaction
                .evidence
                .evidence_digest()
                .map_err(|e| StoreError::Corruption(format!("evidence digest: {e}")))?,
            old_authority: before.current_authority,
            new_authority,
            refs: applied.clone(),
            object_ids,
            commit_ids,
            resulting_state_digest,
        };
        let event_digest = committed
            .event_digest()
            .map_err(|e| StoreError::Corruption(format!("event digest: {e}")))?;

        // Scope 6.3 step 2. The handoff is the last thing that can fail before
        // a sequence is consumed.
        match failpoints::hit(Failpoint::EvidenceHandoffFailure) {
            FailpointAction::Continue => {}
            FailpointAction::Fail => {
                return Err(StoreError::Signer(crate::types::SignerError::Unavailable))
            }
            FailpointAction::Panic => {
                panic!("failpoint EvidenceHandoffFailure panicked the sequencer")
            }
            FailpointAction::HardExit => {
                unreachable!("HardExit calls _exit(3) inside failpoints::hit and never returns")
            }
        }
        let source_key_epoch = self.shared.signer.key_epoch();
        let durability_result = DurabilityResultV1::LocallyDurable;
        // The signature must be the one `SignedCommittedTransactionV1::verify`
        // checks, so it covers that type's signing digest — which binds the
        // key epoch and the durability result around the canonical event —
        // rather than the bare event digest. A frame carrying a signature over
        // anything else would be durable, correctly fenced, and verifiable
        // against nothing.
        let signing_digest = SignedCommittedTransactionV1::signing_digest(
            &committed,
            source_key_epoch,
            &durability_result,
        )
        .map_err(|e| StoreError::Corruption(format!("event signing digest: {e}")))?;
        let source_signature = self.shared.signer.sign_event(&ObjectId(signing_digest))?;

        let objects_new = transaction.objects.len() as u64;
        let receipt = CommitReceipt {
            operation_id: transaction.operation_id,
            repo_sequence,
            current_authority: new_authority,
            refs: applied,
            objects_new,
        };

        Ok(Sequenced {
            operation_digest: transaction.operation_digest,
            retry_until_micros: transaction.retry_until_micros,
            first_visible_at_micros: now,
            repo_state: Arc::new(RepoState {
                repo_sequence,
                current_authority: new_authority,
                genesis_authority: before.genesis_authority,
                refs,
                lifecycle: before.lifecycle,
                storage_mode: before.storage_mode,
                previous_event_digest: event_digest,
            }),
            objects: transaction
                .objects
                .iter()
                .map(|object| (object.id, object_type_code(object.object_type)))
                .collect(),
            receipt,
            payload: TransactionFramePayloadV1 {
                repository_create: repository_create(transaction)?,
                // One payload or the other, which the builder already refused
                // to let a caller ask for both of. An adopting transaction's
                // objects are in staging's artifacts; the frame carries only
                // the descriptor that names them.
                objects: match transaction.projection() {
                    Some(install) => FrameObjectsV1::StagedProjectionInstall(install.clone()),
                    None => FrameObjectsV1::Inline(
                        transaction
                            .objects
                            .iter()
                            .map(|object| FrameObjectV1 {
                                object_type: object.object_type,
                                object_id: object.id,
                                raw: object.raw.clone(),
                            })
                            .collect(),
                    ),
                },
                ref_cas: transaction.refs.clone(),
                expected_authority,
                new_authority,
                evidence: transaction.evidence.clone(),
                committed: SignedCommittedTransactionV1 {
                    transaction: committed,
                    source_key_epoch,
                    durability_result,
                    source_signature,
                },
                receipt: FrameReceiptFieldsV1 {
                    objects_new,
                    retry_until_micros: transaction.retry_until_micros,
                    first_receipt_visibility_micros: now,
                },
            },
        })
    }

    // -----------------------------------------------------------------------
    // Publication: scope 6.3 steps 4 to 9
    // -----------------------------------------------------------------------

    fn publish_open_group(&mut self) {
        if self.builder.is_empty() {
            debug_assert!(self.pending.is_empty());
            return;
        }
        // Scope 6.3 step 3, in the position the ordering actually requires:
        // immediately before the group is marked `Resolving`, not back at
        // sequencing time. Between the two sit the signer handoff and the whole
        // idle delay that closes an unfull group, either of which can be longer
        // than what remains of a caller's signed deadline.
        let (frames, mut pending) = self.close_group();
        if frames.is_empty() {
            debug_assert!(pending.is_empty());
            return;
        }
        debug_assert_eq!(frames.len(), pending.len());
        // The oldest `pending.len()` waiters are this group's. A transaction
        // being accepted when a full group forced this publication is newer
        // than all of them and stays registered.
        debug_assert!(self.waiters.len() >= pending.len());

        // Steps 4-8 are the poison window and the waiters say so *before* it is
        // entered, so a panic inside is classified by the phase the request is
        // in rather than by where the catch happens to sit.
        for waiter in self.waiters.iter_mut().take(pending.len()) {
            waiter.phase = WaiterPhase::Publishing;
        }

        let keys: Vec<OperationKey> = pending.iter().map(|prepared| prepared.key).collect();
        let outcome = self.publish_window(&frames, &mut pending, &keys);
        match outcome {
            Ok(()) => {
                // Step 8 removed the status entries, so the reservations are no
                // longer this waiter's to release, and the receipt is the only
                // outcome that remains truthful.
                for (prepared, waiter) in pending.iter().zip(self.waiters.iter_mut()) {
                    waiter.reservation = None;
                    waiter.phase = WaiterPhase::Committed(prepared.receipt.clone());
                }
                self.wake_committed_group(pending.len());
            }
            Err(error) => {
                // Settle every surviving pin *before* any waiter is told.
                //
                // Dropping `pending` at the end of this function would settle
                // them too — that is what the slot's `Drop` is for — but it
                // would happen after the caller already had its answer, so a
                // submit could return while staging still believed the pin was
                // live. Taking them here makes the order a statement: the
                // outcome is recorded, from the append phase each slot reached,
                // and only then does anyone learn the transaction failed.
                for prepared in pending.iter_mut() {
                    drop(prepared.adoption.take());
                }

                // Scope 3.7: steps 4 to 8 are the poison window. The shard is
                // read-only from here, the group's status entries stay
                // `Resolving` because step 8 never ran, and nothing is
                // appended, published, or acknowledged until a close and
                // reopen through recovery.
                self.poison = Some(error.clone());
                for waiter in self.waiters.drain(..pending.len()) {
                    waiter.resolve(Err(error.clone()));
                }
            }
        }
    }

    /// Scope 6.3 steps 9 and 10, which cannot poison.
    ///
    /// The transaction is committed: the fence succeeded and the root
    /// published. So this has its own unwind boundary — a panic here must not
    /// kill the writer, because the frozen oracle says
    /// `later_append_allowed_before_recovery` for this row and a dead writer
    /// thread makes that false whatever the error says. The waiters are still
    /// owned by `self` while the failpoint fires, so a caught panic can still
    /// hand every one of them the receipt it is owed.
    fn wake_committed_group(&mut self, members: usize) {
        let hung = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match failpoints::hit(Failpoint::AfterRootCasBeforeWaiterWake) {
                // Deliberately a hung request and not an error: scope 6.3 says
                // a waiter that never wakes is a hung request, never an absent
                // transaction, and the receipt stays queryable either way.
                FailpointAction::Fail => true,
                FailpointAction::Continue => false,
                FailpointAction::Panic => {
                    panic!("failpoint AfterRootCasBeforeWaiterWake panicked the writer thread")
                }
                FailpointAction::HardExit => {
                    unreachable!("HardExit calls _exit(3) inside failpoints::hit and never returns")
                }
            }
        }));

        // Charter item 6: every outcome named, no catch-all. `hung` being
        // `Err` is a caught panic, which is a *harder* reason to deliver the
        // receipt than an ordinary return, not a reason to skip it.
        let deliver = !matches!(hung, Ok(true));
        for waiter in self.waiters.drain(..members) {
            match waiter.phase {
                WaiterPhase::Committed(ref receipt) => {
                    if deliver {
                        let receipt = receipt.clone();
                        waiter.resolve(Ok(receipt));
                    }
                }
                WaiterPhase::PreAppend | WaiterPhase::Publishing => unreachable!(
                    "every member of a published group was marked Committed before the wake"
                ),
            }
        }
    }

    /// Close the open group, applying scope 6.3 step 3 to every member.
    ///
    /// A member past its signed deadline appends nothing. Because signing
    /// covers `SignedCommittedTransactionV1::signing_digest`, which commits to
    /// the chained `previous_event_digest`, dropping one member invalidates
    /// every signature after it — so the retained suffix is not patched, it is
    /// re-derived: restored to the state the group started from and then
    /// re-sequenced, re-chained, re-signed, and re-encoded in order. A partial
    /// repair would produce a durable, correctly fenced frame carrying a
    /// signature that verifies against nothing, which no later recovery can
    /// detect.
    fn close_group(&mut self) -> (Vec<Frame>, Vec<Prepared>) {
        let frames = self.builder.take();
        let pending = std::mem::take(&mut self.pending);
        let base = std::mem::take(&mut self.group_base);
        let now = now_micros();

        if pending
            .iter()
            .all(|prepared| deadline_permits_append(now, prepared.retry_until_micros).is_ok())
        {
            return (frames, pending);
        }

        // Back to the state the group started from, so every retained member is
        // re-derived against exactly what it would have seen had the dropped
        // members never been accepted.
        for (namespace, before) in base {
            match before {
                Some(state) => {
                    self.repositories.insert(namespace, state);
                }
                None => {
                    self.repositories.remove(&namespace);
                }
            }
        }

        let base_sequence = self.journal.next_shard_sequence();
        let mut new_frames = Vec::with_capacity(pending.len());
        let mut new_pending: Vec<Prepared> = Vec::with_capacity(pending.len());
        // Index into `self.waiters` of the member currently being re-derived.
        // The group's waiters are its oldest `pending.len()`, in order, and a
        // dropped member's waiter is removed at this cursor so the survivors
        // stay aligned with `new_pending`.
        let mut cursor = 0usize;

        for mut prepared in pending {
            let key = prepared.key;
            let transaction = Arc::clone(&prepared.transaction);
            // Moved out before `prepared` is dropped by this iteration.
            // `sequence_into_frame` builds a fresh `Prepared` from the retained
            // `Arc`, which cannot carry the pin — an `Arc` has no move-out —
            // so a survivor's pin would otherwise settle here as a definitive
            // pre-append failure while its transaction went on to append. This
            // is the re-sequencing route the slot exists for.
            let adoption = prepared.adoption.take();
            let next_sequence = base_sequence + new_pending.len() as u64;
            let outcome = deadline_permits_append(now, prepared.retry_until_micros)
                .map_err(|reason| reason.into_error(key.operation_id))
                .and_then(|()| self.sequence_into_frame(&transaction, next_sequence, now));
            match outcome {
                Ok((mut reprepared, frame)) => {
                    reprepared.adoption = adoption;
                    new_frames.push(frame);
                    new_pending.push(reprepared);
                    cursor += 1;
                }
                Err(error) => {
                    // Pre-append and definitive: no sequence was consumed, the
                    // reservation goes, and the caller learns its transaction
                    // is absent rather than waiting on a frame that will never
                    // be written.
                    self.release_reservation(&key);
                    let waiter = self.waiters.remove(cursor);
                    waiter.resolve(Err(error));
                }
            }
        }

        // `sequence_into_frame` repopulated the base for a group that is
        // closing right now; the next group starts from a clean one.
        self.group_base.clear();
        (new_frames, new_pending)
    }

    /// Scope 6.3 steps 4 through 8. Every failure inside poisons the shard.
    fn publish_window(
        &mut self,
        frames: &[Frame],
        pending: &mut [Prepared],
        keys: &[OperationKey],
    ) -> Result<(), StoreError> {
        // The journal's sequence counter advances here and nowhere else.
        // `prepare` computes a member's position but consumes nothing, because
        // the pre-mark deadline recheck above may drop members and a consumed
        // sequence that never appends is a hole that poisons the shard. By this
        // point the retained set is final, so consuming is safe and the
        // assertion below is what proves the two agree.
        for frame in frames {
            let assigned = self.journal.assign_shard_sequence();
            if assigned != frame.header.shard_sequence {
                return Err(self.poison_error(format!(
                    "the journal assigned shard_sequence {assigned} where the closed group \
                     carried {}",
                    frame.header.shard_sequence
                )));
            }
        }

        // --- step 4: mark every operation in the group Resolving -----------
        self.mark_resolving(pending)?;
        fire_in_poison_window(self.shard_index, Failpoint::AfterMarkedResolving)?;

        // --- step 5: exact reserved frames, one fence ----------------------
        //
        // The phase advances here, before the call and not after the fence
        // inside it. From this line on, no failure may claim that nothing was
        // written: `append_group_and_fence` can fail with a torn frame or with
        // whole frames that were never fenced, and both are states only
        // recovery can read the device to resolve. Advancing after the fence
        // would leave exactly those two outcomes settling as
        // `DefinitivePreAppendFailure` — staging releasing artifacts a durable
        // frame may already name.
        for prepared in pending.iter_mut() {
            if let Some(slot) = prepared.adoption.as_mut() {
                slot.entered_append();
            }
        }
        let sequences = self.journal.append_group_and_fence(frames)?;
        if sequences.len() != pending.len() {
            return Err(self.poison_error(format!(
                "append returned {} sequences for a group of {}",
                sequences.len(),
                pending.len()
            )));
        }

        // --- step 6: build the immutable shard subtree ---------------------
        fire_in_poison_window(self.shard_index, Failpoint::DuringCommittedRootBuild)?;
        let subtree = self.build_subtree(pending)?;
        fire_in_poison_window(
            self.shard_index,
            Failpoint::AllocationFailureBeforePublication,
        )?;

        // --- step 7: CAS-publish the committed root ------------------------
        fire_in_poison_window(self.shard_index, Failpoint::BeforeRootCas)?;
        self.publish_subtree(&subtree)?;

        #[cfg(test)]
        probe::fire(&self.shared, keys);

        // --- step 8: remove the group's status entries ---------------------
        //
        // Strictly after step 7 and never before. `ArcSwap`'s store is a
        // release operation and its load is an acquire, so a reader that
        // observes the status root without these entries has synchronized
        // with this removal and cannot then read a committed root older than
        // the publication above. The explicit fence makes the dependency
        // between the two swaps a statement rather than an inherited property
        // of the crate that implements them.
        fence(Ordering::Release);
        self.remove_status_entries(keys);

        // --- step 9: settle every adoption pin ----------------------------
        //
        // Strictly after publication, because `Adopted` is a claim that a
        // committed root references these artifacts and it carries the sequence
        // that makes the claim checkable. Staging answers "does any root still
        // point into this directory?" against a root a caller supplies, and a
        // root captured before this publication references none of them for the
        // trivial reason that it predates them — so recording the position is
        // what stops absence-measured-too-early from reading as absence.
        //
        // A settlement that fails poisons: the frame is durable and the root is
        // published, so staging believing otherwise is a disagreement about
        // committed state, not a lost update. Anything left unsettled by an
        // early return above is still correct — the slots are `Appended` by
        // now, so dropping them transfers to recovery.
        for prepared in pending.iter_mut() {
            let Some(slot) = prepared.adoption.take() else {
                continue;
            };
            slot.finish(ProjectionAdoptionOutcome::Adopted {
                committed_shard_sequence: prepared.shard_sequence,
            })
            .map_err(|error| {
                self.poison_error(format!(
                    "recording the adoption of the projection committed at shard sequence {}: \
                     {error}",
                    prepared.shard_sequence
                ))
            })?;
        }
        Ok(())
    }

    fn mark_resolving(&self, pending: &[Prepared]) -> Result<(), StoreError> {
        loop {
            let current = self.shared.status.load();
            let mut next = OperationStatusRoot::clone(&current);
            for prepared in pending {
                next = next
                    .replace_existing(
                        prepared.key,
                        StatusEntry::resolving(
                            prepared.operation_digest,
                            prepared.retry_until_micros,
                            Some(prepared.shard_sequence),
                        ),
                    )
                    .ok_or_else(|| {
                        // The reservation was made by this thread before
                        // sequencing and nothing else may remove or rebind it.
                        self.poison_error(format!(
                            "operation {} lost its status reservation before append",
                            prepared.key.operation_id.to_hex()
                        ))
                    })?;
            }
            let next = Arc::new(next);
            // The root that was just published, never the one it replaced.
            // Recording `current` makes occupancy lag every insertion and every
            // removal by one publication, which is a metric that is wrong in
            // exactly the direction that hides an approach to the ceiling.
            let previous = self
                .shared
                .status
                .compare_and_swap(&current, Arc::clone(&next));
            if Arc::ptr_eq(&previous, &current) {
                self.shared.status_metrics.record_published(&next);
                return Ok(());
            }
        }
    }

    /// Bind a committed adoption descriptor to the artifacts on disk.
    ///
    /// The post-fence counterpart of [`Self::revalidate_adoption`], and a
    /// different question asked of a different authority. That one asked
    /// staging's live session state whether the pin still matched, and could
    /// refuse. This asks staging to resolve a descriptor whose frame is
    /// **already durable**, which is what `resolve_committed` requires and why
    /// it cannot be called before the fence. There is no refusing here: the
    /// frame naming these artifacts is committed, so a failure is corruption
    /// and poisons the shard — every caller of this is inside the poison
    /// window.
    ///
    /// The shard sequence is the adoption's identity and is passed rather than
    /// looked up: it is what every artifact's logical generation derives from,
    /// and staging cannot supply it because a finalizing session has no durable
    /// position of its own. Same reason recovery passes it at `recovery.rs`.
    fn resolve_adoption(
        &self,
        prepared: &Prepared,
        install: &StagedProjectionInstallV1,
        shard_sequence: u64,
    ) -> Result<RecoveredProjectionArtifacts, StoreError> {
        // Materialize before resolving, because resolution only opens what this
        // creates. Both take the same sequence, and this is the first moment it
        // is real: the frame is fenced, so it can no longer be re-sequenced.
        self.shared
            .staging
            .materialize_committed_index_runs(prepared.key.namespace, install, shard_sequence)
            .map_err(|error| {
                self.poison_error(format!(
                    "materializing index runs for committed staged projection session {}: {error}",
                    hex::encode(install.session_id)
                ))
            })?;

        let artifacts = self
            .shared
            .staging
            .resolve_committed(prepared.key.namespace, install, shard_sequence)
            .map_err(|error| {
                self.poison_error(format!(
                    "resolving committed staged projection session {}: {error}",
                    hex::encode(install.session_id)
                ))
            })?;
        // The same recheck recovery makes for the same reason: resolution is
        // the one step where a descriptor is handed to another package and a
        // different one could come back, and every artifact below is trusted on
        // the strength of this descriptor.
        if artifacts.descriptor() != install {
            return Err(self.poison_error(format!(
                "staging resolved committed session {} to a different descriptor",
                hex::encode(install.session_id)
            )));
        }
        Ok(artifacts)
    }

    fn build_subtree(&self, pending: &[Prepared]) -> Result<ShardSubtree, StoreError> {
        let mut delta = IndexDelta::from_options(&self.shared.options);
        // The device offsets the fence just made durable, read back from the
        // journal rather than predicted, so an index location can only ever
        // name bytes that are actually there.
        let index = self.journal.frame_index();
        let appended = &index[index.len() - pending.len()..];
        // `(adoption frame's shard sequence, what staging resolved it to)`.
        // Empty for every group that adopts nothing, which is almost all of
        // them.
        let mut adopted: Vec<(u64, RecoveredProjectionArtifacts)> = Vec::new();
        for (prepared, (sequence, offset, len)) in pending.iter().zip(appended) {
            if *sequence != prepared.shard_sequence {
                return Err(self.poison_error(format!(
                    "journal recorded sequence {sequence} where the group carried {}",
                    prepared.shard_sequence
                )));
            }
            let frame_len = u32::try_from(*len).map_err(|_| StoreError::LimitExceeded {
                limit: "frame_len",
                observed: *len,
                allowed: u64::from(u32::MAX),
            })?;
            for (object, object_type) in &prepared.objects {
                delta.insert(
                    IndexKey::new(prepared.key.namespace, *object),
                    IndexLocation {
                        segment_generation: self.tail_generation,
                        frame_offset: *offset,
                        frame_len,
                        object_type: *object_type,
                        shard_sequence: *sequence,
                    },
                )?;
            }

            // An adopted projection's objects are **not** indexed at the loop
            // above's frame location. That location names the bytes of the
            // frame, and an adopting frame's bytes are a descriptor; the
            // objects live in staging's artifacts, at one logical generation
            // per chunk. `prepared.objects` is empty for these — the builder
            // refuses to pair inline objects with an adoption — so nothing here
            // overwrites anything the loop above wrote.
            if let Some(install) = prepared.transaction.projection() {
                let resolved = self.resolve_adoption(prepared, install, *sequence)?;
                adopted.push((*sequence, resolved));
            }
        }

        let mut repositories = RepoMap::new();
        let mut terminal_statuses = TerminalStatusMap::new();
        for prepared in pending {
            // In group order, so a group touching one repository twice leaves
            // the later state.
            repositories.insert(prepared.key.namespace, Arc::clone(&prepared.repo_state));
            terminal_statuses.insert(
                prepared.key,
                TerminalStatusEntry::Committed(RetainedReceipt {
                    operation_digest: prepared.operation_digest,
                    receipt: prepared.receipt.clone(),
                    shard_sequence: prepared.shard_sequence,
                    retry_until_micros: prepared.retry_until_micros,
                    first_visible_at_micros: prepared.first_visible_at_micros,
                    // Computed by the frozen protocol function, never
                    // restated: the store and the wire must not be able to
                    // disagree about when a receipt stops being visible.
                    receipt_visible_until_micros: protocol::receipt_visible_until(
                        prepared.retry_until_micros,
                        prepared.first_visible_at_micros,
                        self.shared.options.terminal_status_grace_micros,
                    )
                    .map_err(|e| StoreError::Corruption(format!("receipt visibility: {e}")))?,
                }),
            );
        }

        let last = pending
            .last()
            .map(|prepared| prepared.shard_sequence)
            .ok_or_else(|| self.poison_error("published an empty group".into()))?;

        // A group that adopted nothing publishes no generation: the active
        // journal these frames landed in is already pinned by the generation
        // recovery installed.
        let mut generations = GenerationMap::new();
        let mut adopted_runs = Vector::new();
        if !adopted.is_empty() {
            // A resolved projection's membership arrives as a delta, as sealed
            // index runs, or as both — B3 decides which by size, and the
            // recovery-direction merge handles both for the same reason.
            //
            // The delta is merged into this group's own rather than layered
            // beside it, because a `ShardSubtree` carries exactly one. The keys
            // cannot collide: an adopting transaction has no inline objects, so
            // the frame loop above wrote nothing for it, and two committed
            // frames cannot name one session — staging refuses a second
            // finalize.
            for (_, artifacts) in &adopted {
                for (key, location) in artifacts.index_delta().iter() {
                    delta.insert(key, location)?;
                }
                // Into the *root's* run stack, and not only into the generation
                // below. Pinning a run keeps its file alive; it is this that
                // makes its entries findable, and an adoption whose membership
                // came back as a run resolves to nothing without it.
                for run in artifacts.index_runs_newest_first() {
                    adopted_runs.push_back(Arc::clone(run));
                }
            }
            let generation = self.generation_with_adoptions(&adopted)?;
            generations.insert(generation.id, generation);
        }

        Ok(ShardSubtree::new(
            self.shard_index,
            last,
            Arc::new(delta),
            // `None`, though runs are installed: these cover the adopted
            // projections' own objects, not this shard's delta backlog. Naming
            // a sealed-through sequence would discard delta layers whose
            // entries no adopted run contains.
            None,
            adopted_runs,
            repositories,
            terminal_statuses,
            generations,
        ))
    }

    /// Count an adoption's index runs against the ceilings recovery enforces,
    /// **before** anything is appended.
    ///
    /// An adoption installs staging-owned index runs, and a run count this
    /// store can publish but not reopen is a root that opens once. `seal_index`
    /// makes the same check against the same numbers for its own run.
    ///
    /// Pre-append and not post-fence, though the runs only materialize after
    /// the fence: the count is a function of the descriptor's chunk count and
    /// the encoder's fixed partition rule, so it is knowable now, and knowing
    /// it now is the difference between a clean refusal the caller can act on
    /// and a poisoned shard holding a frame it already committed.
    fn adoption_fits_run_ceilings(
        &mut self,
        resolution: &crate::staging::ProjectionAdoptionResolution,
    ) -> Result<(), StoreError> {
        let planned = crate::staging::planned_index_run_count(resolution.session.chunk_count);
        // Compact before admitting, under the same trigger the seal uses with
        // `planned` standing where the seal's one run stands. An adoption is
        // allowed to land exactly on the ceiling, but landing there while
        // mergeable manifest rows still hold slots hands every later seal a
        // zero install budget: the seal's trigger fires, nothing may install,
        // and every admission that reaches the seal repeats the refusal.
        // Returning that headroom first is the difference between an adoption
        // the shard absorbs and one that wedges it.
        let root = self.shared.committed.load();
        let root = if self.compact_index_runs_if_crowded(&root, planned)? {
            self.shared.committed.load()
        } else {
            root
        };
        let projected = self.owned_run_count(&root).saturating_add(planned);
        for (limit, allowed) in [
            ("max_index_runs", self.shared.options.max_index_runs),
            (
                "max_open_index_runs",
                self.shared.options.max_open_index_runs,
            ),
        ] {
            if projected > u64::from(allowed) {
                return Err(StoreError::LimitExceeded {
                    limit,
                    observed: projected,
                    allowed: u64::from(allowed),
                });
            }
        }
        Ok(())
    }

    /// The current generation, republished with this group's adopted artifacts
    /// added to its pin set.
    ///
    /// Under the **same** `GenerationId`, not a successor. A new manifest
    /// generation is a durable artifact — `checkpoint` writes one — and this is
    /// inside the poison window after the fence, where a write that failed
    /// would poison a shard whose frames are already committed. It does not
    /// need to be durable: `checkpoint.rs` has no projection-artifact section
    /// at all, and an adoption's durability comes from the committed frame plus
    /// staging's marker, with recovery rebuilding these exact pins by replaying
    /// the frame through `resolve_committed`. What has to survive here is the
    /// in-memory pin, so that compaction cannot delete an artifact a live root
    /// resolves through.
    ///
    /// Re-publishing the same id is what `CommittedRoot::merge` already does
    /// for repositories and statuses, and `object_source`'s rule is satisfied
    /// because the pins carried forward are the identical values — same paths,
    /// same source kinds — plus new ones for generations no predecessor named.
    fn generation_with_adoptions(
        &self,
        adopted: &[(u64, RecoveredProjectionArtifacts)],
    ) -> Result<Arc<RetainedGeneration>, StoreError> {
        let root = self.shared.committed.load();
        // The *manifest* generation, which is not `tail_generation`: that one
        // numbers journal segments and is what an index location names, while
        // retention is keyed by the manifest the checkpointer publishes. The
        // two are independent counters and only coincide by accident.
        let id = GenerationId::new(self.shard_index, self.current_manifest_generation(&root)?);
        let previous = root.retained_generations().get(&id).ok_or_else(|| {
            self.poison_error(format!(
                "manifest generation {} vanished from the root while adopting",
                id.manifest_generation
            ))
        })?;

        let mut index_runs = previous.index_runs.to_vec();
        let mut artifacts = previous.projection_artifacts.to_vec();
        for (_, resolved) in adopted {
            index_runs.extend_from_slice(resolved.retained_index_runs());
            artifacts.extend_from_slice(resolved.retained_artifacts());
        }

        Ok(Arc::new(RetainedGeneration::new(
            id,
            Arc::clone(&previous.segments),
            index_runs.into(),
            Arc::clone(&previous.checkpoints),
            Arc::clone(&previous.active_tails),
            artifacts.into(),
        )))
    }

    /// This shard's unsealed index backlog, as one captured root reports it.
    fn unsealed_backlog(&self, root: &CommittedRoot) -> UnsealedBacklog {
        let mut backlog = UnsealedBacklog::default();
        for layer in root.index().delta_layers() {
            if layer.shard_index != self.shard_index {
                continue;
            }
            backlog.layers += 1;
            backlog.entries += layer.delta.len();
            // Summed rather than deduplicated: two layers holding the same key
            // are counted twice, so the total is an over-estimate and the
            // decision it feeds can only ever seal *early*. Deduplicating would
            // mean merging every layer on every admission.
            backlog.encoded_bytes += layer.delta.encoded_bytes();
            backlog.through_shard_sequence = backlog
                .through_shard_sequence
                .max(layer.through_shard_sequence);
        }
        backlog
    }

    /// The index a reopen of this shard would have to rebuild, **including** work
    /// that is admitted but not yet published.
    ///
    /// Three sources, and leaving out any one of them was a way to overshoot:
    ///
    /// - sealed runs and unsealed layers, which the published root reports;
    /// - the open group, whose members have been admitted and will publish;
    /// - the transaction being admitted right now.
    ///
    /// The last two are the reason this takes an incoming shape rather than
    /// reading the root alone. A root-only check passes on the state *before*
    /// the transaction it is deciding about, so a two-object transaction against
    /// a one-object ceiling committed and then failed to reopen.
    ///
    /// Namespaces are counted because the encoding pays a section header per
    /// namespace and the byte ceiling is measured in encoded bytes. Both figures
    /// over-estimate — an object rewritten in two groups is counted twice, and a
    /// namespace already present is re-counted if it is in the open group — so
    /// the decision can only ever refuse early.
    fn replayable_index(
        &self,
        root: &CommittedRoot,
        backlog: &UnsealedBacklog,
        incoming: Option<&ValidatedTransaction>,
    ) -> (u64, u64) {
        // Sealed-run entries, less the entries some other term here already
        // stands for. Counting every run entry outright made checkpointing
        // unable to relieve the pressure it exists to relieve: a shard at the
        // ceiling checkpointed successfully and was then refused its next
        // single-object transaction. Dropping run accounting instead would
        // reopen the hole that let a store accept work it could not read back,
        // because runs sealed after the checkpoint do cover frames a reopen
        // replays. Subtracting the baseline is what leaves each replayable
        // entry counted exactly once — see `run_entry_baseline`.
        let sealed: u64 = root
            .retained_generations()
            .values()
            .filter(|generation| generation.id.shard_index == self.shard_index)
            .flat_map(|generation| generation.index_runs.iter())
            .map(|retained| retained.run().entry_count())
            .sum::<u64>()
            .saturating_sub(self.run_entry_baseline);
        let open_group: u64 = self
            .pending
            .iter()
            .map(|prepared| prepared.objects.len() as u64)
            .sum();
        let admitting = incoming.map_or(0, |transaction| transaction.objects.len() as u64);
        let entries = sealed + backlog.entries + open_group + admitting;

        // Every namespace this shard owns, from the published root, plus the
        // ones only the open group and the incoming transaction know about.
        let shard_count = self.shared.shard_count;
        let mut namespaces: std::collections::BTreeSet<NamespaceId> = root
            .repositories()
            .keys()
            .copied()
            .filter(|namespace| StoreOptions::shard_of(namespace, shard_count) == self.shard_index)
            .collect();
        namespaces.extend(self.pending.iter().map(|prepared| prepared.key.namespace));
        if let Some(transaction) = incoming {
            namespaces.insert(transaction.namespace);
        }
        // Namespaces the checkpoint's own catalog carries are not rebuilt by
        // replay either, and the byte ceiling is measured over what replay
        // rebuilds. Only the checkpoint's count may be subtracted here: a
        // namespace created *above* the horizon is rebuilt by every replay, so
        // subtracting it would let the shard admit a section it cannot reopen.
        let namespaces = (namespaces.len() as u64).saturating_sub(self.checkpoint_namespaces);
        (
            entries,
            crate::index::encoded_bytes_for(entries, namespaces),
        )
    }

    /// The newest shard sequence a run may claim to cover.
    ///
    /// An `IndexLocation` names a **logical generation**, and a run is the first
    /// thing in this store that persists one across a session. That is only sound
    /// while the generation it names is stable across an open, and since contract
    /// review 2026-07-30-A two kinds are: a **segment**, which the manifest pins
    /// by name, and the **active tail**, whose identity is derived from the
    /// manifest's committed prefix rather than from a counter over artifacts, and
    /// which the segment recovery seals it into now inherits. Moving frames from
    /// `active/` to `segments/` changes where they are, not what they are called,
    /// so a run may cover the frames of the session that wrote them.
    ///
    /// Coverage therefore stops at the first layer holding an entry the root
    /// resolves to neither — an oldest-first prefix rather than a filter, because
    /// the discard is expressed as "everything through sequence N": covering a
    /// later layer while skipping an earlier one would discard the earlier one
    /// too.
    ///
    /// # What still bounds this
    ///
    /// A tail's identity can be *occupied* by an orphan `.seg` from an
    /// interrupted seal, and recovery must then rename the frames. Rather than
    /// leave a published run naming a generation nothing pins, recovery refuses
    /// the open (contract review 2026-07-30-B), so the unsound state this
    /// function used to avoid by restricting coverage is now avoided by
    /// refusing to produce it. The closure — recovery discarding such a run
    /// instead of refusing — is scope §6.5, with the checkpointing work.
    ///
    /// Separately and unrelated to identity: sealing moves no frame out of
    /// `active/`, so the replay ceiling below still bounds admission until
    /// `StoreEngine::checkpoint` can advance the committed prefix.
    fn coverable_through(&self, root: &CommittedRoot) -> Option<u64> {
        let mut covered = None;
        for layer in root.index().delta_layers().iter().rev() {
            if layer.shard_index != self.shard_index {
                continue;
            }
            // What "stable" asks is whether these entries still resolve after
            // the frames behind them are pruned. A sealed segment and an active
            // tail do; so does an adopted projection artifact, which is not in
            // the journal at all and which every successor generation carries
            // forward by construction. Leaving `ProjectionArtifact` out of this
            // list stopped coverage at the first adopting group and made the
            // shard permanently uncheckpointable — the entries were the most
            // durable kind in the index, and were read as the least.
            //
            // Enumerated and not a catch-all: a source kind added later must
            // fail this compile and be decided, because the wrong answer here
            // prunes frames whose objects nothing else can find.
            let stable = layer.delta.iter().all(|(_, location)| {
                matches!(
                    root.object_source(self.shard_index, location.segment_generation),
                    Ok(Some(
                        crate::roots::RetainedObjectSource::Segment(_)
                            | crate::roots::RetainedObjectSource::ActiveTail(_)
                            | crate::roots::RetainedObjectSource::ProjectionArtifact(_)
                    ))
                )
            });
            if !stable {
                break;
            }
            covered = Some(layer.through_shard_sequence);
        }
        covered
    }

    /// Seal when the accumulated delta has reached a hard ceiling (scope 3.6).
    ///
    /// Two ceilings, because the backlog has two costs. `delta_pressure` answers
    /// for entries and bytes — the memory the unsealed delta occupies — through
    /// the same function `IndexDelta::pressure` uses, so the watermark has one
    /// implementation. The layer *count* is the other cost: every layer is a map
    /// a lookup consults before it reaches any run, so a million single-object
    /// groups would leave lookup fan-out unbounded while entry pressure stayed
    /// low. `max_index_runs` bounds it, which is the ceiling the refusal this
    /// replaced already used for exactly that reason.
    fn seal_index_if_required(
        &mut self,
        incoming: &ValidatedTransaction,
    ) -> Result<(), StoreError> {
        let root = self.shared.committed.load();
        let backlog = self.unsealed_backlog(&root);
        // Only the *seal* depends on there being a backlog. The replayability
        // checks below must run on every admission: once a seal has emptied the
        // layers, everything a reopen would rebuild lives in the run it just
        // wrote, and returning early here admitted work against a ceiling that
        // was already full — the store accepted it and then could not reopen.
        let entries_or_bytes = delta_pressure(
            backlog.entries,
            backlog.encoded_bytes,
            self.shared.options.max_active_index_entries,
            self.shared.options.max_active_index_bytes,
        ) == DeltaPressure::SealRequired;
        let fan_out = backlog.layers as u64 >= u64::from(self.shared.options.max_index_runs);
        if backlog.layers != 0 && (entries_or_bytes || fan_out) {
            // Only what a run may soundly persist; see `coverable_through`. When
            // nothing is coverable the seal does not happen and the ceiling check
            // below refuses instead, which is the honest outcome — a run over
            // active-journal locations would be unreadable after the next open.
            if let Some(covered_through) = self.coverable_through(&root) {
                self.seal_index(&root, covered_through)?;
            }
        }

        // What a reopen would have to rebuild, checked **after** the seal so a
        // seal that was due still happens.
        //
        // Sealing moves entries out of the delta layers and into a run, but it
        // does not move a single *frame* out of `active/`. The manifest's
        // `committed_shard_sequence` advances only when a checkpoint or a segment
        // rotation makes a prefix durable elsewhere, and neither happens in this
        // slice — so recovery replays every frame this shard ever wrote, into one
        // delta bounded by `max_active_index_entries`. A shard that kept
        // accepting work past that point would be writing a store it could not
        // reopen, and would find out at the next open.
        //
        // Refusing makes that a refusal instead of a corrupt outcome, and it is
        // not conservative padding: recovery's delta holds at most
        // `max_active_index_entries`, and every admitted transaction adds at
        // least one object.
        //
        // The consequence is worth stating plainly, because it bounds what this
        // slice delivers: a seal triggered by **entry pressure** lands the shard
        // exactly on this ceiling, so the next admission is refused. Only a seal
        // triggered by the **fan-out** ceiling leaves the shard able to continue.
        // Entry-pressure sealing becomes useful when `StoreEngine::checkpoint`
        // can advance the committed prefix; until then it converts an
        // unreopenable store into an honest refusal, which is all it can do.
        let root = self.shared.committed.load();
        let backlog = self.unsealed_backlog(&root);
        let (entries, bytes) = self.replayable_index(&root, &backlog, Some(incoming));
        // Recovery rebuilds into one `IndexDelta::from_options`, which refuses on
        // either ceiling, so both are checked here. Guarding only entries let a
        // run of narrow frames across many namespaces pass admission and fail to
        // reopen on `max_active_index_bytes`.
        if entries > self.shared.options.max_active_index_entries {
            return Err(StoreError::LimitExceeded {
                limit: "max_active_index_entries",
                observed: entries,
                allowed: self.shared.options.max_active_index_entries,
            });
        }
        if bytes > self.shared.options.max_active_index_bytes {
            return Err(StoreError::LimitExceeded {
                limit: "max_active_index_bytes",
                observed: bytes,
                allowed: self.shared.options.max_active_index_bytes,
            });
        }
        Ok(())
    }

    /// Seal this shard's covered delta layers into one durable run and publish
    /// it, discarding exactly what the run covers in the same CAS.
    ///
    /// # The poison boundary
    ///
    /// Everything before [`segment::install_index_run`] is pre-durable: the
    /// ceiling checks, the generation lookup, the merge and the encode all fail
    /// without having changed a byte on the device, so they are ordinary errors
    /// and the shard stays usable. From that call onward the shard poisons on any
    /// failure, including a failure the call may have made *before* writing
    /// anything — the caller cannot tell those apart, and the conservative
    /// direction is the one that refuses to keep writing against a root that may
    /// no longer describe the device. A false poison costs an operator a
    /// recovery; a missed one lets the writer continue on an ambiguous root,
    /// which is the failure this boundary exists to prevent.
    /// Scope 3.7: make a committed prefix durable outside the active journal
    /// and move the replay horizon past it.
    ///
    /// Runs on the writer thread with no open group, which is the only place
    /// the committed sequence means what a checkpoint needs it to mean.
    ///
    /// # Why an index run comes first
    ///
    /// The checkpoint format holds catalog, refs and receipts — **no object
    /// index**. Once `committed_shard_sequence` advances past a frame, recovery
    /// stops replaying it, so nothing rebuilds the `(namespace, object) ->
    /// location` entries that frame carried. If those entries live only in the
    /// root's delta layers, the objects vanish at the next open: still on disk,
    /// still named by a segment, and unreachable.
    ///
    /// So every layer through the committed sequence is sealed into a run the
    /// checkpoint's own manifest names, and removed from the root, before the
    /// sequence moves. That ordering is the correctness of this function.
    ///
    /// `Ok(None)` is a shard with nothing committed — not sequence 0, which is
    /// a real frame.
    fn checkpoint(&mut self) -> Result<Option<Arc<RetainedGeneration>>, StoreError> {
        if let Some(poison) = self.poison.clone() {
            return Err(poison);
        }
        let root = self.shared.committed.load();
        let Some(committed) = root.shard_committed_sequence(self.shard_index) else {
            return Ok(None);
        };

        let paths = RootLayout::new(&self.shared.options.root).shard(self.shard_index);
        let root_uuid = self.shared.root_uuid;
        let counters = Arc::clone(self.journal.counters_handle());
        let current_generation = self.current_manifest_generation(&root)?;
        let manifest = read_manifest_or_empty(&paths, current_generation, &root_uuid)?;

        // Already checkpointed at this sequence and nothing has been committed
        // since. Reusing is not an optimization: `<sequence>.checkpoint` is the
        // installed name, so writing again would collide on a rename that
        // refuses to replace, and a second manifest generation would claim
        // progress that did not happen.
        if manifest.committed_shard_sequence == committed
            && manifest
                .checkpoints
                .iter()
                .any(|(sequence, _)| *sequence == committed)
        {
            return Ok(root
                .retained_generations()
                .get(&GenerationId::new(self.shard_index, current_generation))
                .map(Arc::clone));
        }

        // --- index first, and completely ------------------------------------
        let backlog = self.unsealed_backlog(&root);
        if backlog.layers != 0 {
            match self.coverable_through(&root) {
                Some(through) if through >= committed => self.seal_index(&root, committed)?,
                other => {
                    return Err(StoreError::Corruption(format!(
                        "shard {} cannot checkpoint through {committed}: index coverage reaches \
                         {other:?}, so advancing the committed sequence would drop the objects \
                         those frames carry",
                        self.shard_index
                    )))
                }
            }
        }

        // Re-read: sealing published a generation and discarded the layers it
        // covered, and everything below must build on that root, not the one
        // this function started with.
        let root = self.shared.committed.load();
        let current_generation = self.current_manifest_generation(&root)?;
        let manifest = read_manifest_or_empty(&paths, current_generation, &root_uuid)?;
        let next_generation = current_generation + 1;

        let checkpoint = self.checkpoint_body(&root, committed)?;

        // --- durable from here: every failure below poisons ------------------
        // Not poisoning. Nothing this shard published has moved: a refusal here
        // means the checkpoint file was never installed or was found to
        // describe other state, and the manifest, the journal and the root are
        // all untouched. Wedging the shard for a condition it can still refuse
        // cleanly would turn a diagnosable state into an outage.
        let installed =
            self.install_or_replace_checkpoint(&paths, &manifest, &checkpoint, &counters)?;

        // The manifest may not commit through a sequence no retained segment
        // names, so the prefix in `active/` is sealed in the same publication.
        // The segment inherits the tail's logical generation: the frames keep
        // the identity every `IndexLocation` above already names them by
        // (contract review 2026-07-30-A).
        //
        // Unless there is no prefix. A journal holding no frame is the state a
        // reopen leaves when everything committed is already in segments — the
        // shard is checkpointable and has nothing to seal, and A1 correctly
        // refuses to seal an empty journal. The checkpoint is then a checkpoint
        // row and nothing else, and the manifest must already commit exactly
        // where the root does or the two disagree about frames neither holds.
        let sealed = match self.journal.last_appended_shard_sequence() {
            None if manifest.committed_shard_sequence != committed => {
                return Err(StoreError::Corruption(format!(
                    "shard {} commits through {committed} with an empty journal, but its                      manifest commits through {}; nothing names the difference",
                    self.shard_index, manifest.committed_shard_sequence
                )))
            }
            None => None,
            Some(_) => {
                let sealed_generation = self.tail_generation;
                let first = self.journal.header().first_shard_sequence;
                let active_path = self.journal.path().to_path_buf();
                let segment_path = match segment::seal_journal(
                    &mut self.journal,
                    &paths,
                    sealed_generation,
                    &counters,
                ) {
                    Ok(path) => path,
                    Err(error) => {
                        return Err(
                            self.poison_now(format!("sealing the checkpointed prefix: {error}"))
                        )
                    }
                };
                let filename = match segment_path.file_name().and_then(|name| name.to_str()) {
                    Some(name) => name.to_string(),
                    None => return Err(self.poison_now("sealed segment name is not UTF-8".into())),
                };
                Some(SealedPrefix {
                    generation: sealed_generation,
                    first,
                    filename,
                    segment_path,
                    active_path,
                })
            }
        };

        let mut retained_tail_ranges = manifest.retained_tail_ranges.clone();
        if let Some(sealed) = &sealed {
            retained_tail_ranges.push(TailRange {
                generation: sealed.generation,
                first_shard_sequence: sealed.first,
                last_shard_sequence: committed,
                filename: sealed.filename.clone(),
            });
        }
        let mut checkpoints = manifest.checkpoints.clone();
        checkpoints.retain(|(sequence, _)| *sequence != committed);
        checkpoints.push((committed, checkpoint.file_name()));
        let retain = self.shared.options.checkpoint_retain.max(2) as usize;
        if checkpoints.len() > retain {
            checkpoints.drain(..checkpoints.len() - retain);
        }
        let published = Manifest {
            root_uuid,
            generation: next_generation,
            base_generation: manifest.base_generation,
            retained_tail_ranges,
            index_runs: manifest.index_runs.clone(),
            checkpoints,
            committed_shard_sequence: committed,
        };
        if let Err(error) = segment::install_manifest(
            &paths,
            &published,
            self.shared.options.manifest_retain,
            &counters,
        ) {
            return Err(self.poison_now(format!("publishing a checkpoint manifest: {error}")));
        }

        // The sealed name is now authoritative, so the active one is dead. Only
        // a shard that sealed replaces its journal; one that had nothing to
        // seal keeps writing into the journal it already has.
        if let Some(sealed) = &sealed {
            if let Err(error) =
                segment::unlink_sealed_journal(&sealed.active_path, &paths, &counters)
            {
                return Err(self.poison_now(format!("unlinking the sealed journal: {error}")));
            }
            let journal = match Journal::create(
                &paths.active(),
                fresh_checkpoint_journal_id(root_uuid, self.shard_index, committed),
                committed.saturating_add(1),
                self.shard_index,
                root_uuid,
                self.shared.options.journal_preallocate_bytes,
                now_micros(),
                Arc::clone(&counters),
            ) {
                Ok(journal) => journal,
                Err(error) => {
                    return Err(
                        self.poison_now(format!("opening the post-checkpoint journal: {error}"))
                    )
                }
            };
            self.journal = journal;
            self.tail_generation = sealed.generation + 1;
        }

        let successor = match self.retain_checkpointed_generation(
            &root,
            current_generation,
            next_generation,
            sealed.as_ref(),
            committed,
            &installed,
            &published.checkpoints,
        ) {
            Ok(successor) => successor,
            Err(error) => return Err(self.poison_now(format!("pinning a checkpoint: {error}"))),
        };

        let mut generations = GenerationMap::new();
        generations.insert(successor.id, Arc::clone(&successor));
        let mut subtree = ShardSubtree::new(
            self.shard_index,
            committed,
            Arc::new(IndexDelta::from_options(&self.shared.options)),
            Some(committed),
            Vector::new(),
            RepoMap::new(),
            TerminalStatusMap::new(),
            generations,
        );
        subtree
            .retained_generation_removals
            .push_back(GenerationId::new(self.shard_index, current_generation));
        if let Err(error) = self.publish_subtree(&subtree) {
            return Err(self.poison_now(format!("publishing a checkpoint: {error}")));
        }

        // The horizon moved, so both terms are re-taken against the state this
        // checkpoint just published. The journal is fresh and the backlog is
        // empty, so re-baselining the runs to their current total leaves the
        // ceiling measuring only work taken after this point — the same
        // one-copy-per-entry rule the open-time baseline enforces. The
        // namespace term comes from the checkpoint's own catalog, which here is
        // also the live one: nothing has been written above the horizon yet.
        self.run_entry_baseline = successor
            .index_runs
            .iter()
            .map(|retained| retained.run().entry_count())
            .sum();
        self.checkpoint_namespaces = checkpoint.catalog.len() as u64;

        // Only after both the checkpoint and its authoritative manifest are
        // fenced, so every retained manifest keeps a retained referent.
        if let Err(error) = crate::checkpoint::prune(
            &paths.checkpoints(),
            self.shared.options.checkpoint_retain,
            &counters,
        ) {
            return Err(self.poison_now(format!("pruning checkpoints: {error}")));
        }
        Ok(Some(successor))
    }

    fn current_manifest_generation(&self, root: &CommittedRoot) -> Result<u64, StoreError> {
        root.retained_generations()
            .keys()
            .filter(|id| id.shard_index == self.shard_index)
            .map(|id| id.manifest_generation)
            .max()
            .ok_or_else(|| {
                StoreError::Corruption(format!(
                    "shard {} has no retained manifest generation to checkpoint against",
                    self.shard_index
                ))
            })
    }

    /// Derived shard state through `committed`, read from the published root.
    /// Seal the active journal into a segment and continue in a fresh one.
    ///
    /// Scope 3.4, driven by the journal filling rather than by a checkpoint.
    /// The two share a sealing sequence and differ in what they *additionally*
    /// claim: a checkpoint installs a checkpoint row and moves the replay
    /// horizon, while this installs only the segment. Both advance
    /// `committed_shard_sequence`, because both make a prefix durable under a
    /// manifest-referenced name — and `validate_manifest_sequence_coverage`
    /// requires the final retained tail range to end exactly there. The
    /// checkpoint list is carried forward untouched; the horizon is the
    /// checkpoint's sequence and the active journal's position, not this field.
    ///
    /// Called from `accept` with the open group already published, so the
    /// builder is empty. It cannot be called with one forming: those frames
    /// carry `journal_id` in their headers and would name a journal that no
    /// longer accepts writes.
    ///
    /// Every failure past the seal poisons. The segment is linked into
    /// `segments/` before the manifest names it and the active name is unlinked
    /// only after — §3.4's ordering, which leaves every crash point with either
    /// a scannable journal or a manifest that references the segment, and never
    /// neither. A failure in the middle is not something this process can
    /// resolve by retrying.
    fn rotate_journal(&mut self) -> Result<(), StoreError> {
        // Nothing appended means nothing to seal. A1 refuses to seal an empty
        // journal, and a shard that reached here with one is asking for a
        // rotation that would produce a segment naming no frames.
        let Some(last) = self.journal.last_appended_shard_sequence() else {
            return Ok(());
        };

        let root = self.shared.committed.load_full();
        let paths = RootLayout::new(&self.shared.options.root).shard(self.shard_index);
        let root_uuid = self.shared.root_uuid;
        let counters = Arc::clone(self.journal.counters_handle());
        let current_generation = self.current_manifest_generation(&root)?;
        let manifest = read_manifest_or_empty(&paths, current_generation, &root_uuid)?;
        let next_generation = current_generation + 1;

        // The segment inherits the tail's logical generation, so every
        // `IndexLocation` already written against it keeps naming the same
        // bytes (contract review 2026-07-30-A).
        let sealed_generation = self.tail_generation;
        let first = self.journal.header().first_shard_sequence;
        let active_path = self.journal.path().to_path_buf();
        let segment_path =
            match segment::seal_journal(&mut self.journal, &paths, sealed_generation, &counters) {
                Ok(path) => path,
                Err(error) => {
                    return Err(self.poison_now(format!("sealing a full journal: {error}")))
                }
            };
        let filename = match segment_path.file_name().and_then(|name| name.to_str()) {
            Some(name) => name.to_string(),
            None => return Err(self.poison_now("sealed segment name is not UTF-8".into())),
        };

        let mut retained_tail_ranges = manifest.retained_tail_ranges.clone();
        retained_tail_ranges.push(TailRange {
            generation: sealed_generation,
            first_shard_sequence: first,
            last_shard_sequence: last,
            filename,
        });
        let published = Manifest {
            root_uuid,
            generation: next_generation,
            base_generation: manifest.base_generation,
            retained_tail_ranges,
            index_runs: manifest.index_runs.clone(),
            checkpoints: manifest.checkpoints.clone(),
            // Advanced to the sealed segment's last sequence, and this is the
            // one field where rotation differs from installing an index run.
            //
            // `install_index_run` carries this forward untouched because a run
            // makes no journal frame more durable than it already was — the
            // frames it indexes are still only in `active/`, and advancing
            // would tell recovery to stop replaying them. Sealing does the
            // opposite: this prefix is now durable under a second name that the
            // manifest references, which is exactly what the field records.
            //
            // `validate_manifest_sequence_coverage` requires the final retained
            // tail range to end precisely here, so leaving it behind produced a
            // manifest whose coverage stopped short of its own last range and a
            // reopen that refused. Advancing skips nothing: with no checkpoint
            // installed, recovery replays every manifest-referenced retained
            // tail range, and the replay horizon is the checkpoint's sequence
            // and the active journal's position rather than this field alone.
            committed_shard_sequence: last,
        };
        if let Err(error) = segment::install_manifest(
            &paths,
            &published,
            self.shared.options.manifest_retain,
            &counters,
        ) {
            return Err(self.poison_now(format!("publishing a rotation manifest: {error}")));
        }

        if let Err(error) = segment::unlink_sealed_journal(&active_path, &paths, &counters) {
            return Err(self.poison_now(format!("unlinking the sealed journal: {error}")));
        }
        let journal = match Journal::create(
            &paths.active(),
            fresh_checkpoint_journal_id(root_uuid, self.shard_index, last),
            last.saturating_add(1),
            self.shard_index,
            root_uuid,
            self.shared.options.journal_preallocate_bytes,
            now_micros(),
            Arc::clone(&counters),
        ) {
            Ok(journal) => journal,
            Err(error) => {
                return Err(self.poison_now(format!("opening the post-rotation journal: {error}")))
            }
        };
        self.journal = journal;
        self.tail_generation = sealed_generation + 1;

        let successor = match self.retain_rotated_generation(
            &root,
            current_generation,
            next_generation,
            sealed_generation,
            first,
            last,
            &segment_path,
        ) {
            Ok(successor) => successor,
            Err(error) => return Err(self.poison_now(format!("pinning a rotation: {error}"))),
        };

        let mut generations = GenerationMap::new();
        generations.insert(successor.id, successor);
        let mut subtree = ShardSubtree::new(
            self.shard_index,
            // Unchanged: no frame was appended by this publication.
            root.shard_committed_sequence(self.shard_index)
                .unwrap_or(last),
            Arc::new(IndexDelta::from_options(&self.shared.options)),
            // `None`, though a segment was installed. Sealing the *journal* is
            // not sealing the *index*: naming a sealed-through sequence here
            // would discard delta layers whose entries no run contains.
            None,
            Vector::new(),
            RepoMap::new(),
            TerminalStatusMap::new(),
            generations,
        );
        subtree
            .retained_generation_removals
            .push_back(GenerationId::new(self.shard_index, current_generation));
        if let Err(error) = self.publish_subtree(&subtree) {
            return Err(self.poison_now(format!("publishing a rotation: {error}")));
        }
        Ok(())
    }

    /// The successor generation pinning the newly sealed segment and the fresh
    /// journal, plus everything the predecessor pinned.
    ///
    /// The predecessor's active tail is deliberately **not** carried forward:
    /// that file is now the segment, reachable at its new name, and retaining
    /// the old pin as a tail would leave one logical generation naming two
    /// sources -- exactly the collision `object_source` refuses.
    #[allow(clippy::too_many_arguments)]
    fn retain_rotated_generation(
        &self,
        root: &CommittedRoot,
        current_generation: u64,
        next_generation: u64,
        sealed_generation: u64,
        first: u64,
        last: u64,
        segment_path: &Path,
    ) -> Result<Arc<RetainedGeneration>, StoreError> {
        let previous = root
            .retained_generations()
            .get(&GenerationId::new(self.shard_index, current_generation))
            .map(Arc::clone)
            .ok_or_else(|| {
                StoreError::Corruption(format!(
                    "generation {current_generation} vanished from the root while rotating"
                ))
            })?;

        let mut segments = previous.segments.to_vec();
        segments.push(RootRetainedSegment::new(
            sealed_generation,
            self.journal_id_of_sealed_prefix(segment_path)?,
            first,
            last,
            PinnedFile::open(segment_path)?,
        ));
        let active_tails = vec![RetainedTail::new(
            self.tail_generation,
            PinnedFile::from_shared(
                self.journal.path().to_path_buf(),
                Arc::new(self.journal.file().try_clone()?),
            ),
        )];

        Ok(Arc::new(RetainedGeneration::new(
            GenerationId::new(self.shard_index, next_generation),
            segments.into(),
            Arc::clone(&previous.index_runs),
            Arc::clone(&previous.checkpoints),
            active_tails.into(),
            Arc::clone(&previous.projection_artifacts),
        )))
    }

    fn checkpoint_body(
        &self,
        root: &CommittedRoot,
        committed: u64,
    ) -> Result<crate::checkpoint::Checkpoint, StoreError> {
        let shard_count = self.shared.shard_count;
        let mut catalog = NamespaceCatalog::new();
        let mut refs = Vec::new();
        for (namespace, state) in root.repositories().iter() {
            if StoreOptions::shard_of(namespace, shard_count) != self.shard_index {
                continue;
            }
            catalog.bind(NamespaceRecord {
                namespace: *namespace,
                genesis_authority: state.genesis_authority,
                current_authority: state.current_authority,
                lifecycle: state.lifecycle,
                storage_mode: state.storage_mode,
                repo_sequence: state.repo_sequence,
                previous_event_digest: state.previous_event_digest,
            })?;
            for (target, object) in state.refs.iter() {
                refs.push(RefRecord::from_target(*namespace, target, *object));
            }
        }

        let mut receipts = Vec::new();
        for (key, entry) in root.terminal_statuses().iter() {
            if StoreOptions::shard_of(&key.namespace, shard_count) != self.shard_index {
                continue;
            }
            let TerminalStatusEntry::Committed(retained) = entry else {
                continue;
            };
            receipts.push(ReceiptRecord {
                namespace: key.namespace,
                operation_id: key.operation_id,
                operation_digest: retained.operation_digest,
                repo_sequence: retained.receipt.repo_sequence,
                shard_sequence: retained.shard_sequence,
                current_authority: retained.receipt.current_authority,
                refs: retained.receipt.refs.clone(),
                objects_new: retained.receipt.objects_new,
                retry_until_micros: retained.retry_until_micros,
                first_receipt_visibility_micros: Some(retained.first_visible_at_micros),
                receipt_visible_until_micros: retained.receipt_visible_until_micros,
            });
        }

        // Canonical order, because a checkpoint is an encoded image and both
        // maps above are randomized HAMTs. Two runs over the same state would
        // otherwise encode differently, which makes the bytes unstable, defeats
        // any content comparison over them — including the adoption guard below
        // — and would have the same state read back differently after a
        // recovery rehashed the root.
        refs.sort_by(|left, right| {
            (left.namespace, left.ref_kind, &left.name).cmp(&(
                right.namespace,
                right.ref_kind,
                &right.name,
            ))
        });
        receipts.sort_by_key(|record| (record.namespace, record.operation_id));

        Ok(crate::checkpoint::Checkpoint {
            root_uuid: self.shared.root_uuid,
            shard_index: self.shard_index,
            shard_committed_sequence: committed,
            // The resume point. `journal_id` accompanies the offset because an
            // offset alone is meaningless once the journal has rotated, and
            // recovery checks the identity before it trusts the offset. This
            // checkpoint seals the current journal away, so the pair names the
            // journal being replaced and recovery correctly declines to resume
            // into the fresh one.
            active_journal_id: self.journal.journal_id(),
            active_journal_offset: self.journal.cursor(),
            created_at_micros: now_micros(),
            catalog,
            refs,
            receipts,
        })
    }

    /// Install the checkpoint, or replace a finalized one already at its name.
    ///
    /// A crash between `install`'s rename and the manifest that publishes it
    /// leaves a complete, fenced checkpoint no manifest references. Its name is
    /// derived from the sequence, so the next attempt at the same sequence
    /// renames onto it — and `rename_noreplace` refuses, permanently, for a
    /// file that is not wrong but merely unreferenced.
    ///
    /// # Why the retry replaces rather than adopts
    ///
    /// Adopting it — publishing the bytes already on the device — was the
    /// obvious repair and is wrong twice, because the retry necessarily happens
    /// *after* the recovery the crash forced, and the found image still holds
    /// values from before it:
    ///
    /// * **Receipt visibility.** Recovery re-derives first-visibility and the
    ///   retention deadline and may only ever *extend* them (plan invariant 7).
    ///   The found image carries the pre-crash pair; publishing it puts an
    ///   earlier `Some(first_visibility)` on the device, and the *next* open
    ///   anchors on that value instead of re-promoting — so retention regresses,
    ///   which the invariant forbids.
    /// * **The resume point.** Recovery does not independently re-derive this.
    ///   When a checkpoint's `active_journal_id` matches the surviving journal it
    ///   trusts the recorded offset outright, so a found image naming that
    ///   journal at the wrong offset is adopted straight into a store that
    ///   cannot reopen.
    ///
    /// So the shard writes its own image and replaces. Both hazards disappear
    /// with the same stroke: what reaches the device is what this call built,
    /// carrying the promoted deadlines and a resume point describing the journal
    /// this checkpoint is about to seal.
    ///
    /// # What the occupant still has to prove
    ///
    /// Replacement is not licence to overwrite. Publishing a *different*
    /// checkpoint at the right sequence suppresses replay of exactly the frames
    /// it fails to describe — an empty catalog at the live sequence makes a
    /// namespace disappear at the next open with nothing reporting a fault — and
    /// a file describing other state is evidence of something this shard does not
    /// understand. So the occupant must read back as a valid checkpoint for this
    /// shard, and then satisfy [`crate::checkpoint::reconciles_with`] — which
    /// [`crate::checkpoint::replace_reconciled`] applies itself, so the proof
    /// and the overwrite cannot come apart — before a single byte moves.
    /// Otherwise it is left exactly where it is and the checkpoint refuses,
    /// without poisoning: nothing durable has moved.
    ///
    /// A published name is never a candidate. If the current manifest already
    /// references this file the shard is not recovering from a strand at all, and
    /// overwriting a referenced checkpoint is not a repair.
    fn install_or_replace_checkpoint(
        &self,
        paths: &crate::segment::ShardPaths,
        manifest: &Manifest,
        checkpoint: &crate::checkpoint::Checkpoint,
        counters: &Arc<DurabilityCounters>,
    ) -> Result<PathBuf, StoreError> {
        let directory = paths.checkpoints();
        let destination = directory.join(checkpoint.file_name());
        match crate::sys::open_regular_nofollow_classified(&destination)? {
            crate::sys::NamedRegularFile::Absent => {
                return crate::checkpoint::install(&directory, checkpoint, counters)
            }
            // A symlink or a device at the published name is refused for the
            // same reason the temporary is opened through the funnel: writing
            // through it would put the store's bytes somewhere it never chose,
            // and a manifest row would then point at something it never wrote.
            crate::sys::NamedRegularFile::NotRegular => {
                return Err(StoreError::UnrecognizedLayout(format!(
                    "{} is not a regular file; refusing to install a checkpoint through it",
                    destination.display()
                )))
            }
            crate::sys::NamedRegularFile::Opened(_) => {}
        }

        let name = checkpoint.file_name();
        if manifest
            .checkpoints
            .iter()
            .any(|(_, published)| *published == name)
        {
            return Err(StoreError::Corruption(format!(
                "{} is referenced by the current manifest of shard {}, so it is published \
                 rather than stranded; a checkpoint at this sequence has already been taken",
                destination.display(),
                self.shard_index
            )));
        }

        // Read back through the reader recovery itself uses, so a file that
        // does not validate is not a checkpoint here either.
        let existing = match crate::checkpoint::load_newest_valid(
            &directory,
            &self.shared.root_uuid,
            self.shard_index,
            self.shared.options.manifest_retain.max(2) as usize,
        )? {
            crate::checkpoint::CheckpointLoad::Loaded {
                checkpoint: existing,
                path,
                ..
            } if path == destination => *existing,
            _ => {
                return Err(StoreError::Corruption(format!(
                    "{} already exists and does not read back as a checkpoint for shard {}",
                    destination.display(),
                    self.shard_index
                )))
            }
        };

        // Proof and replacement are one call: there is no way to overwrite a
        // checkpoint in this crate that does not first establish the occupant
        // reconciles with what is about to replace it.
        crate::checkpoint::replace_reconciled(&directory, &existing, checkpoint, counters)
    }

    /// The successor pin: what the predecessor held, plus the sealed segment
    /// and the checkpoint, with the active tail replaced by the fresh journal.
    #[allow(
        clippy::too_many_arguments,
        reason = "one caller, which holds each of these as a separate fact of the checkpoint"
    )]
    fn retain_checkpointed_generation(
        &self,
        root: &CommittedRoot,
        current_generation: u64,
        next_generation: u64,
        sealed: Option<&SealedPrefix>,
        last: u64,
        checkpoint_path: &Path,
        published_rows: &[(u64, String)],
    ) -> Result<Arc<RetainedGeneration>, StoreError> {
        let previous = root
            .retained_generations()
            .get(&GenerationId::new(self.shard_index, current_generation))
            .map(Arc::clone)
            .ok_or_else(|| {
                StoreError::Corruption(format!(
                    "generation {current_generation} vanished from the root while checkpointing"
                ))
            })?;

        let mut segments = previous.segments.to_vec();
        if let Some(sealed) = sealed {
            segments.push(RootRetainedSegment::new(
                sealed.generation,
                self.journal_id_of_sealed_prefix(&sealed.segment_path)?,
                sealed.first,
                last,
                PinnedFile::open(&sealed.segment_path)?,
            ));
        }
        // Only the rows the published manifest keeps. The predecessor's pins
        // are what the *predecessor* manifest named, and carrying them forward
        // unfiltered made the pin set grow by one per checkpoint while the
        // manifest correctly trimmed to `checkpoint_retain` — so pruned names
        // vanished from the directory while this generation held their inodes,
        // and their disk space, alive until the process exited. An older
        // lease's `Arc` still retains its own generation, which is what a lease
        // is for.
        let mut checkpoints: Vec<PinnedFile> = previous
            .checkpoints
            .iter()
            .filter(|pinned| {
                pinned
                    .path()
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| published_rows.iter().any(|(_, row)| row == name))
            })
            .cloned()
            .collect();
        checkpoints.push(PinnedFile::open(checkpoint_path)?);
        let active_tails = vec![RetainedTail::new(
            self.tail_generation,
            PinnedFile::from_shared(
                self.journal.path().to_path_buf(),
                Arc::new(self.journal.file().try_clone()?),
            ),
        )];

        Ok(Arc::new(RetainedGeneration::new(
            GenerationId::new(self.shard_index, next_generation),
            segments.into(),
            Arc::clone(&previous.index_runs),
            checkpoints.into(),
            active_tails.into(),
            Arc::clone(&previous.projection_artifacts),
        )))
    }

    /// Read back through the same reader recovery uses, rather than trusting
    /// the id the writer happened to be holding.
    fn journal_id_of_sealed_prefix(&self, segment_path: &Path) -> Result<[u8; 16], StoreError> {
        let reader = SegmentReader::open(segment_path, &self.shared.root_uuid)?;
        Ok(reader.footer().journal_id)
    }

    /// Merge this shard's manifest-named runs when the next seal is close
    /// enough to the run ceilings that refusing is the alternative.
    ///
    /// Nothing else in the store removes a sealed run, so without this the
    /// ceilings are a countdown, not a bound: every campaign long enough to
    /// seal `max_open_index_runs` runs ends in a refusal regardless of load.
    /// Runs merge newest-wins within their generation domain; staging-owned
    /// (projection band) runs are never candidates, because they are not
    /// manifest rows — they are re-derived by recovery from committed adoption
    /// frames, and retiring what a recovery re-creates removes nothing.
    ///
    /// Every run this shard's generation pins hold — manifest rows and
    /// adoption-resolved runs alike, because recovery's post-resolve count
    /// enforces the open ceiling over exactly this total.
    fn owned_run_count(&self, root: &CommittedRoot) -> u64 {
        root.retained_generations()
            .values()
            .filter(|generation| generation.id.shard_index == self.shard_index)
            .map(|generation| generation.index_runs.len() as u64)
            .sum()
    }

    /// Returns whether a compaction was published, in which case the caller's
    /// root is stale and must be reloaded. `incoming_runs` is what the caller
    /// is about to add — one for a seal, the planned count for an adoption —
    /// so both admissions share one trigger arithmetic.
    fn compact_index_runs_if_crowded(
        &mut self,
        root: &CommittedRoot,
        incoming_runs: u64,
    ) -> Result<bool, StoreError> {
        let allowed = u64::from(self.shared.options.max_open_index_runs);
        let owned = self.owned_run_count(root);
        // `max_open_index_runs <= max_index_runs` is a `StoreOptions` invariant,
        // so headroom against the open ceiling is headroom against both.
        if owned.saturating_add(incoming_runs) + COMPACTION_INSTALL_RESERVE <= allowed {
            return Ok(false);
        }
        // A shard with no committed sequence has sealed nothing this writer may
        // merge, and a maintenance publication would mint sequence 0 — a real
        // frame — for a shard that has none.
        let Some(committed_sequence) = root.shard_committed_sequence(self.shard_index) else {
            return Ok(false);
        };
        let current_generation = self.current_manifest_generation(root)?;
        let paths = RootLayout::new(&self.shared.options.root).shard(self.shard_index);
        let manifest = read_manifest_or_empty(&paths, current_generation, &self.shared.root_uuid)?;
        if manifest.index_runs.len() < 2 {
            return Ok(false);
        }
        let pin = root
            .retained_generations()
            .get(&GenerationId::new(self.shard_index, current_generation))
            .ok_or_else(|| {
                StoreError::Corruption(format!(
                    "generation {current_generation} vanished from the root while compacting"
                ))
            })?;
        // Newest-first, mirroring both the answer order and the manifest read
        // back in reverse — the same orientation recovery rebuilds.
        let mut candidates = Vec::new();
        for (row_generation, filename) in manifest.index_runs.iter().rev() {
            let retained = pin
                .index_runs
                .iter()
                .find(|retained| retained.run().generation() == *row_generation)
                .ok_or_else(|| {
                    StoreError::Corruption(format!(
                        "manifest row {row_generation} ({filename}) is not pinned by \
                         generation {current_generation}"
                    ))
                })?;
            candidates.push(CompactionSource {
                row_generation: *row_generation,
                filename: filename.clone(),
                run: Arc::clone(retained.run()),
            });
        }
        let budget = allowed
            .saturating_sub(owned)
            .min(COMPACTION_INSTALL_RESERVE);
        let Some(plan) = self.plan_index_run_compaction(&candidates, current_generation, budget)?
        else {
            return Ok(false);
        };
        self.compact_index_runs(root, committed_sequence, current_generation, plan)?;
        Ok(true)
    }

    /// Decide a full pass — groups, install generations, encoded bytes and the
    /// retirement row set — before anything durable, so every planning failure
    /// is an ordinary error on an unchanged store.
    fn plan_index_run_compaction(
        &self,
        candidates: &[CompactionSource],
        current_generation: u64,
        budget: u64,
    ) -> Result<Option<PlannedCompaction>, StoreError> {
        let root_uuid = self.shared.root_uuid;
        let groups = span_partitioned_groups(root_uuid, current_generation + 1, candidates)?;
        let selected = select_compaction_groups(groups, budget);
        if selected.is_empty() {
            return Ok(None);
        }
        // Oldest first, so ascending install generations reproduce precedence
        // order in the manifest. The bytes are encoded again here rather than
        // kept from the probe because only now is each group's real generation
        // known; the delta is unchanged, so a span the probe accepted cannot
        // fail.
        let mut next_generation = current_generation;
        let mut installs = Vec::new();
        for group in selected.iter().rev() {
            if group.merged.is_empty() {
                continue;
            }
            next_generation += 1;
            let bytes = IndexRunBuilder::new(root_uuid, next_generation, next_generation)
                .build(&group.merged)
                .map_err(|error| {
                    StoreError::Corruption(format!(
                        "encoding merged index run {next_generation}: {error}"
                    ))
                })?;
            installs.push(PlannedRunInstall {
                generation: next_generation,
                bytes,
            });
        }
        let retired: Vec<CompactionSource> = selected
            .into_iter()
            .flat_map(|group| group.sources)
            .collect();
        Ok(Some(PlannedCompaction {
            installs,
            retired,
            retire_generation: next_generation + 1,
        }))
    }

    /// Execute a planned pass: install every merged run, then one manifest
    /// generation that stops naming the sources, then a single root swap that
    /// answers from the merge.
    ///
    /// The durable order is what makes a crash anywhere here recoverable: each
    /// intermediate manifest names a superset of the index (sources and merge
    /// both), never less, and the trigger's headroom keeps every superset
    /// within the row count recovery accepts. The poison boundary is the same
    /// as `seal_index`'s — everything before the first install is pre-durable
    /// and fails ordinary; from it onward, failure poisons.
    fn compact_index_runs(
        &mut self,
        root: &CommittedRoot,
        committed_sequence: u64,
        current_generation: u64,
        plan: PlannedCompaction,
    ) -> Result<(), StoreError> {
        let paths = RootLayout::new(&self.shared.options.root).shard(self.shard_index);
        let root_uuid = self.shared.root_uuid;
        let manifest_retain = self.shared.options.manifest_retain;
        let counters = Arc::clone(self.journal.counters_handle());

        let previous = root
            .retained_generations()
            .get(&GenerationId::new(self.shard_index, current_generation))
            .map(Arc::clone)
            .ok_or_else(|| {
                StoreError::Corruption(format!(
                    "generation {current_generation} vanished from the root while compacting"
                ))
            })?;
        let mut index_runs: Vec<RetainedIndexRun> = previous
            .index_runs
            .iter()
            .filter(|retained| {
                !plan
                    .retired
                    .iter()
                    .any(|source| Arc::ptr_eq(&source.run, retained.run()))
            })
            .cloned()
            .collect();

        // --- durable from here: every failure below poisons ----------------
        let mut previous_generation = current_generation;
        let mut installed: Vec<Arc<IndexRun>> = Vec::new();
        for install in &plan.installs {
            let sealed = match segment::install_index_run(
                &paths,
                &root_uuid,
                previous_generation,
                install.generation,
                &install.bytes,
                manifest_retain,
                &counters,
            ) {
                Ok(sealed) => sealed,
                Err(error) => {
                    return Err(self.poison_now(format!("installing a merged index run: {error}")))
                }
            };
            // Reopened from the device for the reason `seal_index` gives: a
            // merged run that cannot be reopened is found while the shard can
            // still poison, not at the next open.
            let run = match IndexRun::open(&sealed.path, &root_uuid) {
                Ok(run) => Arc::new(run),
                Err(error) => {
                    return Err(self.poison_now(format!("reopening a merged run: {error}")))
                }
            };
            index_runs.push(RetainedIndexRun::new(sealed.path.clone(), Arc::clone(&run)));
            installed.push(run);
            previous_generation = install.generation;
        }

        // The retirement manifest: everything carried forward untouched except
        // the run rows this pass replaced. When nothing was installed — a pass
        // retiring only empty coverage stamps — the read is still pre-durable
        // and fails ordinary.
        let manifest = if plan.installs.is_empty() {
            segment::read_manifest(&paths, previous_generation, &root_uuid)?
        } else {
            match segment::read_manifest(&paths, previous_generation, &root_uuid) {
                Ok(manifest) => manifest,
                Err(error) => {
                    return Err(self.poison_now(format!(
                        "rereading the manifest after a merged-run install: {error}"
                    )))
                }
            }
        };
        let mut manifest = manifest;
        manifest.generation = plan.retire_generation;
        manifest.index_runs.retain(|(generation, filename)| {
            !plan
                .retired
                .iter()
                .any(|source| source.row_generation == *generation && &source.filename == filename)
        });
        if let Err(error) = segment::install_manifest(&paths, &manifest, manifest_retain, &counters)
        {
            return Err(self.poison_now(format!("installing the retirement manifest: {error}")));
        }

        // Reclaim every run file no manifest still on the device names.
        // Sources survive exactly as long as a fallback could select them:
        // `install_manifest` just trimmed the manifest set to
        // `manifest_retain`, so the union of rows across the manifests that
        // remain is the complete set of names any recovery can reach. What is
        // left over is an orphan recovery ignores — but not one it skips:
        // the generation-artifact scan inspects and budgets every `.idx`, so
        // a store that compacted forever and unlinked nothing would stop
        // reopening while its current manifest stayed small, and repeated
        // full merges would hold roughly quadratic bytes. A retained manifest
        // that no longer decodes contributes no names on purpose — it can
        // never be selected, so files only it named are already unreachable.
        // Open pins are unaffected: an unlinked inode lives for as long as
        // any root or reader still maps it.
        let sweep = || -> Result<(), StoreError> {
            let mut named: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for generation in segment::list_manifest_generations(&paths)? {
                let Ok(kept) = segment::read_manifest(&paths, generation, &root_uuid) else {
                    continue;
                };
                named.extend(kept.index_runs.into_iter().map(|(_, filename)| filename));
            }
            // Runs this session's recovery reported as reclaimed are forensic
            // evidence, not residue (contract review 2026-07-30-G): the
            // reclamation is invisible in the opened store, so the report and
            // the `.idx` it points at are the only pair that explains it. The
            // sweep spares them for as long as the report exists — this
            // session — and a later session, whose recovery reported nothing
            // about them, may reclaim their bytes like any other unmanifested
            // run (2026-08-11-A, amendment 2).
            named.extend(
                self.shared
                    .reclaimed_run_names
                    .iter()
                    .filter(|(shard, _)| *shard == self.shard_index)
                    .map(|(_, name)| name.clone()),
            );
            let entries = match std::fs::read_dir(paths.indexes()) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            let mut removed = false;
            for entry in entries {
                let path = entry?.path();
                if path.extension().and_then(|value| value.to_str()) != Some("idx") {
                    continue;
                }
                let orphaned = path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .is_some_and(|name| !named.contains(name));
                if orphaned {
                    crate::sys::unlink(&path)?;
                    removed = true;
                }
            }
            if removed {
                crate::sys::fsync_dir(&paths.indexes(), &counters)?;
            }
            Ok(())
        };
        if let Err(error) = sweep() {
            return Err(self.poison_now(format!("reclaiming retired index runs: {error}")));
        }

        // One root swap: merged runs in, sources out, the successor generation
        // pinning exactly what the retirement manifest names plus what it
        // carried forward. Retired run files stay on the device — older
        // manifest generations recovery may fall back to still name them.
        let successor = Arc::new(RetainedGeneration::new(
            GenerationId::new(self.shard_index, plan.retire_generation),
            Arc::clone(&previous.segments),
            index_runs.into(),
            Arc::clone(&previous.checkpoints),
            Arc::clone(&previous.active_tails),
            Arc::clone(&previous.projection_artifacts),
        ));
        let mut generations = GenerationMap::new();
        generations.insert(successor.id, successor);
        let mut sealed_runs = Vector::new();
        for run in installed.iter().rev() {
            sealed_runs.push_back(Arc::clone(run));
        }
        let mut subtree = ShardSubtree::new(
            self.shard_index,
            committed_sequence,
            Arc::new(IndexDelta::from_options(&self.shared.options)),
            None,
            sealed_runs,
            RepoMap::new(),
            TerminalStatusMap::new(),
            generations,
        );
        for source in &plan.retired {
            subtree
                .sealed_run_retirements
                .push_back(Arc::clone(&source.run));
        }
        subtree
            .retained_generation_removals
            .push_back(GenerationId::new(self.shard_index, current_generation));
        if let Err(error) = self.publish_subtree(&subtree) {
            return Err(self.poison_now(format!("publishing an index compaction: {error}")));
        }

        // `replayable_index` estimates what a reopen must rebuild as
        // `sealed_total - run_entry_baseline` plus the unsealed terms, and the
        // newest-wins merge just shrank `sealed_total` by every duplicate it
        // dropped — while what a reopen replays did not move at all. Left
        // alone, that difference under-counts: a baseline-covered entry
        // rewritten above the horizon loses its old copy here, admission
        // stops counting the rewrite, and enough of them admit a store whose
        // reopen exceeds `max_active_index_entries`. Shrinking the baseline by
        // the same amount preserves the difference; `saturating_sub` can only
        // leave the estimate higher than exact, which is the refuse-early
        // direction every term of that estimator already leans.
        let retired_entries: u64 = plan
            .retired
            .iter()
            .map(|source| source.run.entry_count())
            .sum();
        let installed_entries: u64 = installed.iter().map(|run| run.entry_count()).sum();
        self.run_entry_baseline = self
            .run_entry_baseline
            .saturating_sub(retired_entries.saturating_sub(installed_entries));
        Ok(())
    }

    fn seal_index(&mut self, root: &CommittedRoot, covered_through: u64) -> Result<(), StoreError> {
        // A seal is the only place this shard's manifest run count grows, so
        // approaching the ceilings is relieved here, before this seal's own
        // admission below. When a pass ran, the caller's root is one
        // publication behind and everything below must build on the compacted
        // one.
        let compacted;
        let root: &CommittedRoot = if self.compact_index_runs_if_crowded(root, 1)? {
            compacted = self.shared.committed.load();
            &compacted
        } else {
            root
        };
        // Both ceilings, before anything is durable, and against the *same*
        // numbers recovery enforces when it reopens the manifest (scope 3.8). A
        // seal that passed here can always be reopened; one that bypassed them
        // would install a manifest this store could never open again.
        // This shard's runs, not the root's. Recovery enforces both ceilings
        // against one shard's manifest, so counting every shard here refused a
        // shard its first run because another shard already had one — a refusal
        // recovery would never have made.
        let projected = self.owned_run_count(root) + 1;
        for (limit, allowed) in [
            ("max_index_runs", self.shared.options.max_index_runs),
            (
                "max_open_index_runs",
                self.shared.options.max_open_index_runs,
            ),
        ] {
            if projected > u64::from(allowed) {
                return Err(StoreError::LimitExceeded {
                    limit,
                    observed: projected,
                    allowed: u64::from(allowed),
                });
            }
        }

        // Newest-first, skipping any key a newer layer already answered: that is
        // `LayeredObjectIndex::lookup`'s first-hit-wins rule, so the run answers
        // every covered key exactly as the layers did. Merging oldest-first would
        // instead meet `IndexDelta::insert`'s conflict check the moment one object
        // had been rewritten at a new offset — a legitimate history that would
        // then fail to seal.
        //
        // The merge target's ceilings are relaxed on purpose. Its contents are
        // already resident in the layers being merged, so the bound that matters
        // was applied when those were admitted; measuring the accumulation
        // against the configured ceiling *here* would refuse the very seal that
        // relieves it.
        let mut merged = IndexDelta::new(u64::MAX, u64::MAX);
        for layer in root.index().delta_layers() {
            if layer.shard_index != self.shard_index
                || layer.through_shard_sequence > covered_through
            {
                continue;
            }
            for (key, location) in layer.delta.iter() {
                if merged.get(&key).is_none() {
                    merged.insert(key, location)?;
                }
            }
        }

        let current_generation = root
            .retained_generations()
            .keys()
            .filter(|id| id.shard_index == self.shard_index)
            .map(|id| id.manifest_generation)
            .max()
            .ok_or_else(|| {
                // Not a poison: nothing has been written, and wedging the shard
                // for a condition that only recovery can have produced would
                // turn a diagnosable state into an outage.
                StoreError::Corruption(format!(
                    "shard {} has no retained manifest generation to seal an index run against",
                    self.shard_index
                ))
            })?;
        let next_generation = current_generation + 1;

        let root_uuid = self.shared.root_uuid;
        let run_bytes = IndexRunBuilder::new(root_uuid, next_generation, next_generation)
            .build(&merged)
            .map_err(|error| {
                StoreError::Corruption(format!("encoding index run {next_generation}: {error}"))
            })?;
        let paths = RootLayout::new(&self.shared.options.root).shard(self.shard_index);
        let manifest_retain = self.shared.options.manifest_retain;
        let counters = Arc::clone(self.journal.counters_handle());

        // --- durable from here: every failure below poisons ----------------
        let sealed = segment::install_index_run(
            &paths,
            &root_uuid,
            current_generation,
            next_generation,
            &run_bytes,
            manifest_retain,
            &counters,
        );
        let sealed = match sealed {
            Ok(sealed) => sealed,
            Err(error) => return Err(self.poison_now(format!("installing index run: {error}"))),
        };

        // Reopened from the device rather than kept from the bytes just encoded.
        // The run's checksum, header and `root_uuid` are validated by the same
        // code recovery will use, so a run that cannot be reopened is found now —
        // while the shard can still poison — instead of at the next open.
        let run = match IndexRun::open(&sealed.path, &root_uuid) {
            Ok(run) => Arc::new(run),
            Err(error) => return Err(self.poison_now(format!("reopening a sealed run: {error}"))),
        };

        // The successor generation pins what the predecessor pinned plus the new
        // run, and the predecessor's pin is released in the same publication.
        // Copying rather than referencing keeps `object_source`'s rule satisfied:
        // one logical generation may appear in several manifest generations, but
        // every occurrence must name the same path.
        let previous = root
            .retained_generations()
            .get(&GenerationId::new(self.shard_index, current_generation))
            .map(Arc::clone);
        let previous = match previous {
            Some(previous) => previous,
            None => {
                return Err(self.poison_now(format!(
                    "generation {current_generation} vanished from the root while sealing"
                )))
            }
        };
        let mut index_runs = previous.index_runs.to_vec();
        index_runs.push(RetainedIndexRun::new(sealed.path.clone(), Arc::clone(&run)));
        let successor = Arc::new(RetainedGeneration::new(
            GenerationId::new(self.shard_index, next_generation),
            Arc::clone(&previous.segments),
            index_runs.into(),
            Arc::clone(&previous.checkpoints),
            Arc::clone(&previous.active_tails),
            Arc::clone(&previous.projection_artifacts),
        ));

        let mut generations = GenerationMap::new();
        generations.insert(successor.id, successor);
        let mut sealed_runs = Vector::new();
        sealed_runs.push_back(run);
        let mut subtree = ShardSubtree::new(
            self.shard_index,
            // No frame was appended, so the shard's committed sequence is
            // unchanged. `CommittedRoot::merge` recognizes a maintenance
            // publication and does not treat the unchanged sequence as a
            // duplicate group (contract review 2026-07-29-C, amendment 3).
            root.shard_committed_sequence(self.shard_index)
                .unwrap_or(covered_through),
            Arc::new(IndexDelta::from_options(&self.shared.options)),
            Some(covered_through),
            sealed_runs,
            RepoMap::new(),
            TerminalStatusMap::new(),
            generations,
        );
        subtree
            .retained_generation_removals
            .push_back(GenerationId::new(self.shard_index, current_generation));

        if let Err(error) = self.publish_subtree(&subtree) {
            return Err(self.poison_now(format!("publishing a sealed index run: {error}")));
        }
        Ok(())
    }

    fn publish_subtree(&self, subtree: &ShardSubtree) -> Result<(), StoreError> {
        loop {
            let current = self.shared.committed.load();
            #[cfg(test)]
            probe::fire_cas_contention(&self.shared);
            let merged = Arc::new(current.merge(subtree));
            let previous = self.shared.committed.compare_and_swap(&current, merged);
            if Arc::ptr_eq(&previous, &current) {
                return Ok(());
            }
            // Another shard published between the load and the swap. Merge
            // again against the newer root; the subtree is unchanged and
            // `merge` is pure, so this is a re-merge and never a lost update.
            #[cfg(test)]
            self.shared
                .root_cas_retries
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            fire_in_poison_window(self.shard_index, Failpoint::DuringRootCasRetry)?;
        }
    }

    fn remove_status_entries(&self, keys: &[OperationKey]) {
        loop {
            let current = self.shared.status.load();
            let next = Arc::new(current.without_all(keys));
            let previous = self
                .shared
                .status
                .compare_and_swap(&current, Arc::clone(&next));
            if Arc::ptr_eq(&previous, &current) {
                self.shared.status_metrics.record_published(&next);
                return;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Status-root reservations
    // -----------------------------------------------------------------------

    fn reserve(
        &mut self,
        key: OperationKey,
        transaction: &ValidatedTransaction,
        now: i64,
    ) -> Result<(), StoreError> {
        let entry = StatusEntry::pending(
            transaction.operation_digest,
            transaction.retry_until_micros,
            PendingPhase::Sequenced,
        );
        loop {
            let current = self.shared.status.load();
            // Decision 9.8: identity is examined before capacity, and the
            // bound is enforced atomically with the insert by retrying this
            // whole reconsideration on CAS failure.
            match current.reserve(key, entry) {
                // Same ID, same stable digest, already in flight: one
                // request that arrived twice. It reserves nothing and
                // sequences nothing -- `accept` moves its completion onto the
                // leader's waiter and it is answered with whatever the leader
                // is answered with.
                StatusReservation::Attached(_) => {
                    self.attached_to = Some(key);
                    return Err(StoreError::Overloaded {
                        limit: "coalesced_follower",
                        retry_after_micros: 0,
                    });
                }
                StatusReservation::OperationIdMismatch { .. } => {
                    return Err(StoreError::Conflict(format!(
                        "operation {} is already in flight with a different stable digest",
                        key.operation_id.to_hex()
                    )))
                }
                StatusReservation::AtCapacity { .. } => {
                    // Decision 9.8: the bound is enforced by refusal, never by
                    // eviction. Evicting a `Pending` entry would silently turn
                    // it into `Unknown`, which is a correctness change wearing
                    // a capacity policy's clothes.
                    self.shared.status_metrics.record_rejection();
                    return Err(StoreError::Overloaded {
                        limit: "max_status_entries",
                        retry_after_micros: retry_after_micros(
                            transaction.retry_until_micros,
                            now,
                            &self.shared.options,
                        ),
                    });
                }
                StatusReservation::Inserted(next) => {
                    let next = Arc::new(next);
                    let previous = self
                        .shared
                        .status
                        .compare_and_swap(&current, Arc::clone(&next));
                    if Arc::ptr_eq(&previous, &current) {
                        self.shared.status_metrics.record_published(&next);
                        // Owned by the writer until it is handed to a waiter or
                        // released, so a panic anywhere in steps 1-3 has exactly
                        // one place to look for a reservation to drop.
                        self.in_flight_reservation = Some(key);
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Drop a reservation for a transaction that will definitively never
    /// append. Only legal before step 5; after it, a status entry is removed
    /// exactly once, by step 8.
    fn release_reservation(&mut self, key: &OperationKey) {
        loop {
            let current = self.shared.status.load();
            let next = Arc::new(current.without(key));
            let previous = self
                .shared
                .status
                .compare_and_swap(&current, Arc::clone(&next));
            if Arc::ptr_eq(&previous, &current) {
                self.shared.status_metrics.record_published(&next);
                if self.in_flight_reservation == Some(*key) {
                    self.in_flight_reservation = None;
                }
                return;
            }
        }
    }

    fn poison_error(&self, cause: String) -> StoreError {
        StoreError::ShardPoisoned {
            shard: self.shard_index,
            cause,
        }
    }

    /// Poison the shard **and** latch it, for a failure outside the publication
    /// window that reaches this file's other durable sequence.
    ///
    /// `poison_error` only builds the error. That is right inside
    /// `publish_window`, whose caller latches `self.poison` for the whole group;
    /// it is wrong for an index seal, which runs at admission and whose error
    /// otherwise returns to one caller and leaves the writer accepting the next
    /// transaction against a root that may no longer describe the device.
    fn poison_now(&mut self, cause: String) -> StoreError {
        let error = self.poison_error(cause);
        self.poison = Some(error.clone());
        error
    }
}

/// A [`Prepared`] that still carries its undecoded payload.
struct Sequenced {
    operation_digest: ObjectId,
    retry_until_micros: i64,
    first_visible_at_micros: i64,
    repo_state: Arc<RepoState>,
    objects: Vec<(ObjectId, u8)>,
    receipt: CommitReceipt,
    payload: TransactionFramePayloadV1,
}

/// Why scope 6.3 step 3 refused an append.
///
/// Named rather than inlined because the rule is evaluated at two points — at
/// sequencing, and again immediately before the group is marked `Resolving` —
/// and the two must be the same rule. Two copies of a deadline test are two
/// opinions about when a signed receipt expires.
enum DeadlineRefusal {
    Expired,
    AlreadyAppending,
}

impl DeadlineRefusal {
    fn into_error(self, operation: OperationId) -> StoreError {
        match self {
            Self::Expired => StoreError::Conflict(format!(
                "operation {} passed its signed deadline before append",
                operation.to_hex()
            )),
            Self::AlreadyAppending => StoreError::Corruption(
                "pre-append deadline check reported an append that had already started".into(),
            ),
        }
    }
}

/// Scope 6.3 step 3, delegated to the frozen oracle rather than restated.
///
/// Plan §7 stage 9: no operation may first append after its signed deadline.
fn deadline_permits_append(now: i64, retry_until_micros: i64) -> Result<(), DeadlineRefusal> {
    let deadline =
        oracle::deadline_expectation(now, retry_until_micros, AppendDeadlinePhase::PreAppend);
    match deadline.decision {
        DeadlineDecision::ContinuePreAppend => Ok(()),
        DeadlineDecision::RejectReceiptExpired => Err(DeadlineRefusal::Expired),
        DeadlineDecision::RemainResolving => Err(DeadlineRefusal::AlreadyAppending),
    }
}

/// Fire a failpoint inside the poison window. Every action is enumerated, so a
/// new one cannot be added without a decision here.
fn fire_in_poison_window(shard: u16, point: Failpoint) -> Result<(), StoreError> {
    match failpoints::hit(point) {
        FailpointAction::Continue => Ok(()),
        FailpointAction::Fail => Err(StoreError::ShardPoisoned {
            shard,
            cause: format!("failpoint {} inside the publication window", point.name()),
        }),
        FailpointAction::Panic => {
            panic!("failpoint {} panicked the writer thread", point.name())
        }
        FailpointAction::HardExit => {
            unreachable!("HardExit calls _exit(3) inside failpoints::hit and never returns")
        }
    }
}

fn repository_create(
    transaction: &ValidatedTransaction,
) -> Result<Option<RepositoryCreateV1>, StoreError> {
    let Some(genesis) = transaction.create_genesis_authority else {
        return Ok(None);
    };
    // The builder already refused a create whose genesis object is absent, so
    // this is the second half of that check rather than a new one: the exact
    // length and hash come from the bytes the transaction carries.
    let object = transaction
        .objects
        .iter()
        .find(|object| object.id == genesis)
        .ok_or_else(|| {
            StoreError::Corruption(
                "a repository-create transaction reached the sequencer without its genesis \
                 authority object"
                    .into(),
            )
        })?;
    Ok(Some(RepositoryCreateV1 {
        genesis_authority: genesis,
        genesis_len: object.raw.len() as u64,
        genesis_hash: object.id,
        projection: protocol::ProjectionMode::Full,
    }))
}

/// How long an overloaded caller should wait.
///
/// Bounded by what remains of the caller's own signed deadline: telling a
/// caller to retry after its receipt expires is telling it to stop.
fn retry_after_micros(retry_until_micros: i64, now: i64, options: &StoreOptions) -> u64 {
    let idle = options
        .max_group_idle
        .as_micros()
        .try_into()
        .unwrap_or(i64::MAX);
    let remaining = retry_until_micros.saturating_sub(now).max(0);
    u64::try_from(idle.min(remaining.max(0))).unwrap_or(0)
}

fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_micros() as i64)
        .unwrap_or(0)
}

/// A hook fired at exactly one place: after the committed root is published
/// and before the status entries are removed.
///
/// It exists because the scope 6.3 step 7/8 ordering is otherwise only
/// observable as a race. A concurrent reader can prove the property
/// statistically, and a test over a helper would prove nothing about the path
/// that runs. Firing here lets a test assert, deterministically and on the
/// real writer, that at this instant the receipt is already in the committed
/// root *and* the status entry is still present. Moving the removal before the
/// publication fails the first half; moving the publication after the removal
/// fails the second.
///
/// `cfg(test)` only: the shipping writer has no hook, no atomic load, and no
/// indirect call here.
#[cfg(test)]
mod probe {
    use std::sync::{Arc, Mutex, MutexGuard};

    use super::{EngineShared, OperationKey};

    type Hook = Arc<dyn Fn(&EngineShared, &[OperationKey]) + Send + Sync>;
    type CasHook = Arc<dyn Fn(&EngineShared) + Send + Sync>;

    static SERIAL: Mutex<()> = Mutex::new(());
    static INSTALLED: Mutex<Option<Hook>> = Mutex::new(None);
    static CAS_CONTENTION: Mutex<Option<CasHook>> = Mutex::new(None);

    /// Exclusive use of the process-global hook, cleared on acquire.
    ///
    /// Takes the same shape as `sys::FaultSerial` and for the same reason: a
    /// lock a test *may* take is a lock a new test will not take, and a test
    /// that panics cannot run its own cleanup.
    pub(super) struct ProbeSerial(#[allow(dead_code)] MutexGuard<'static, ()>);

    pub(super) fn serial() -> ProbeSerial {
        let guard = SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *INSTALLED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        *CAS_CONTENTION
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        ProbeSerial(guard)
    }

    /// Install a competing publisher that runs between the committed root's
    /// load and its compare-and-swap.
    ///
    /// Contention on that CAS is otherwise only reachable as a race, and a test
    /// that waits for one either flakes or asserts nothing. This runs inside
    /// the real `publish_subtree` loop — the production path — and only the
    /// source of the contention is synthetic.
    pub(super) fn install_cas_contention(
        _serial: &ProbeSerial,
        hook: impl Fn(&EngineShared) + Send + Sync + 'static,
    ) {
        *CAS_CONTENTION
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(hook));
    }

    pub(super) fn fire_cas_contention(shared: &EngineShared) {
        let hook = CAS_CONTENTION
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(shared);
        }
    }

    pub(super) fn install(
        _serial: &ProbeSerial,
        hook: impl Fn(&EngineShared, &[OperationKey]) + Send + Sync + 'static,
    ) {
        *INSTALLED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(hook));
    }

    pub(super) fn fire(shared: &EngineShared, keys: &[OperationKey]) {
        let hook = INSTALLED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(shared, keys);
        }
    }
}

#[cfg(test)]
impl StoreEngine {
    /// The published committed root, for assertions the reader API cannot yet
    /// make: `RepoSnapshot` is B1 deliverable 8. This is the same immutable
    /// value every reader captures, not a private mirror of it.
    fn committed_root(&self) -> arc_swap::Guard<Arc<CommittedRoot>> {
        self.shared.committed.load()
    }
}

#[cfg(test)]
// `WriterSerial` is `crate::sys::FaultSerial` with the `failpoints` feature and
// `()` without it, so the token every test binds is a unit value in the default
// configuration. Binding it anyway is the point: the same test source must take
// the lock in the configuration where the lock exists.
#[allow(clippy::let_unit_value)]
mod tests {
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::sync::Mutex;
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::Duration;

    use levcs_protocol::v2::{RefTarget, TransactionEvidenceV1, TypedRefCas};

    use super::*;
    use crate::index::IndexKey;
    use crate::segment;
    use crate::transaction::StagedObject;
    use crate::types::{PrivilegedConstruction, SignerError};

    // -----------------------------------------------------------------------
    // Harness
    // -----------------------------------------------------------------------

    /// A deterministic stand-in for the injected signer.
    ///
    /// It is not Ed25519, and it does not need to be: the store never verifies
    /// a signature (plan §5.1 forbids it from deciding who may sign). What the
    /// tests need is a signature that is a pure function of the digest it was
    /// asked to cover, so a test can recompute what *should* have been signed
    /// and prove the writer signed that and not something else.
    #[derive(Default)]
    struct TestSigner {
        calls: AtomicU64,
    }

    impl TestSigner {
        fn expected_signature(digest: &ObjectId) -> [u8; 64] {
            let mut signature = [0u8; 64];
            let first = blake3::hash(digest.as_bytes());
            let second = blake3::hash(first.as_bytes());
            signature[..32].copy_from_slice(first.as_bytes());
            signature[32..].copy_from_slice(second.as_bytes());
            signature
        }
    }

    impl CommitEvidenceSigner for TestSigner {
        fn key_epoch(&self) -> u64 {
            7
        }

        fn public_key(&self) -> [u8; 32] {
            [0x5a; 32]
        }

        fn sign_event(&self, event_digest: &ObjectId) -> Result<[u8; 64], SignerError> {
            self.calls.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(Self::expected_signature(event_digest))
        }
    }

    /// Drive one future to completion on this thread.
    ///
    /// `levcs-store` starts no runtime, so its tests must not depend on one
    /// either.
    pub(super) fn block_on<F: Future>(future: F) -> F::Output {
        match block_on_until(future, Duration::from_secs(30)) {
            Some(output) => output,
            None => panic!("future did not complete within the test deadline"),
        }
    }

    /// Drive one future until it completes or the deadline passes.
    ///
    /// `None` is a real answer here rather than a failure: scope 6.3 says a
    /// failure to wake a waiter leaves a hung request, and a test that asserts
    /// that has to be able to observe the hang.
    fn block_on_until<F: Future>(future: F, deadline: Duration) -> Option<F::Output> {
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
        let start = std::time::Instant::now();
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return Some(output),
                Poll::Pending => {
                    let elapsed = start.elapsed();
                    if elapsed >= deadline {
                        return None;
                    }
                    std::thread::park_timeout(deadline - elapsed);
                }
            }
        }
    }

    /// Exclusive use of the process-global failpoint and fault registries.
    ///
    /// Every helper that can produce a `StoreOptions` takes one, so a test
    /// cannot reach the writer without holding it. That is deliberate and it
    /// is the Wave A `recovery_eio.rs` lesson applied one layer up: the
    /// registries are one-shot and global, so a test that merely *submits* can
    /// consume a failpoint another test armed. A comment cannot fail a build;
    /// a parameter can.
    #[cfg(feature = "failpoints")]
    pub(super) type WriterSerial = crate::sys::FaultSerial;
    /// Without `failpoints` there is no registry to serialize. A token of its
    /// own type and not `()`, so that `let serial = writer_serial();` binds a
    /// value in both builds and the call sites stay the same.
    #[cfg(not(feature = "failpoints"))]
    pub(super) struct WriterSerial;

    pub(super) fn writer_serial() -> WriterSerial {
        #[cfg(feature = "failpoints")]
        {
            crate::sys::serial()
        }
        #[cfg(not(feature = "failpoints"))]
        {
            WriterSerial
        }
    }

    /// For the one test that opens a journal beside the engine, which exists
    /// only where the drive seam does.
    #[cfg(feature = "store-internals")]
    fn counters() -> Arc<DurabilityCounters> {
        Arc::new(DurabilityCounters::default())
    }

    pub(super) fn options(_serial: &WriterSerial, root: &Path, shard_count: u16) -> StoreOptions {
        let mut options = StoreOptions::new(root);
        options.shard_count = shard_count;
        options.max_group_transactions = 4;
        options.max_group_bytes = 64 * 1024;
        options.max_group_idle = Duration::from_millis(50);
        options.journal_preallocate_bytes = 4 * 1024 * 1024;
        options.signer = Some(Arc::new(TestSigner::default()));
        options
    }

    /// Every writer test's root, built by the entry point a consumer calls.
    ///
    /// This used to seed the root with `segment::initialize_root` and then
    /// open it, because `StoreEngine::open` refused startup state 1. That was
    /// the charter item 8 weakening at the heart of this deliverable: the
    /// production `submit` was being exercised over a root production could
    /// not create. With state 1 implemented there is nothing left to seed —
    /// the first call initializes and every later call on the same path is
    /// state 2, which is also what makes the reopen tests below reopens rather
    /// than re-seedings.
    fn open(serial: &WriterSerial, root: &Path, shard_count: u16) -> StoreEngine {
        StoreEngine::open(options(serial, root, shard_count))
            .expect("open initializes an absent root and reopens a formatted one")
    }

    /// The client principal on whose behalf a transaction is submitted.
    ///
    /// Deliberately **not** `TestSigner`'s public key. The two were the same
    /// value, and `CommittedTransactionV1.actor` was being filled from the
    /// destination signer rather than from the evidence — a defect no assertion
    /// in this file could see, because every value it could have been was
    /// `[0x5a; 32]`. Frozen mirror validation requires
    /// `destination_event.actor == source_instance`, so the substitution
    /// produces an event that signs, fences, and publishes and only then fails
    /// verification at a mirror on another instance.
    const EVIDENCE_ACTOR: [u8; 32] = [0x7e; 32];

    pub(super) fn evidence() -> TransactionEvidenceV1 {
        TransactionEvidenceV1::AdministrativeV1 {
            actor: EVIDENCE_ACTOR,
            actor_key_epoch: 7,
            command_digest: ObjectId([0x33; 32]),
            signature: [0x44; 64],
        }
    }

    pub(super) fn deadline() -> i64 {
        now_micros() + 600_000_000
    }

    pub(super) fn genesis_object() -> StagedObject {
        StagedObject {
            id: ObjectId([0xa1; 32]),
            object_type: ObjectType::Authority,
            raw: vec![0xa1; 32],
        }
    }

    pub(super) fn create_transaction(
        namespace: NamespaceId,
        operation: u8,
    ) -> ValidatedTransaction {
        let genesis = genesis_object();
        let id = genesis.id;
        ValidatedTransaction::builder(PrivilegedConstruction::internal())
            .namespace(namespace)
            .operation(
                OperationId([operation; 16]),
                ObjectId([operation; 32]),
                deadline(),
            )
            .create_repository(id)
            .objects(vec![genesis])
            .refs(Vec::new())
            .authority(None, Some(id))
            .evidence(evidence())
            .build()
            .expect("a complete create transaction")
    }

    /// A push carrying one blob and, optionally, one typed ref update.
    pub(super) fn push_transaction(
        namespace: NamespaceId,
        operation: u8,
        blob: u8,
        reference: Option<TypedRefCas>,
    ) -> ValidatedTransaction {
        let authority = genesis_object().id;
        ValidatedTransaction::builder(PrivilegedConstruction::internal())
            .namespace(namespace)
            .operation(
                OperationId([operation; 16]),
                ObjectId([operation; 32]),
                deadline(),
            )
            .objects(vec![StagedObject {
                id: ObjectId([blob; 32]),
                object_type: ObjectType::Blob,
                raw: vec![blob; 64],
            }])
            .refs(reference.into_iter().collect())
            .authority(Some(authority), Some(authority))
            .evidence(evidence())
            .build()
            .expect("a complete push transaction")
    }

    pub(super) fn set_branch(
        name: &str,
        expected: Option<ObjectId>,
        target: ObjectId,
    ) -> TypedRefCas {
        TypedRefCas {
            target: RefTarget::Branch(name.into()),
            expected,
            mutation: RefMutation::Set(target),
            force: false,
        }
    }

    // -----------------------------------------------------------------------
    // Startup
    // -----------------------------------------------------------------------

    /// Deliverable 1's central claim: one session, held from before the first
    /// shard's recovery until the engine is dropped.
    ///
    /// The lock is the observable. If `open` took and released a session per
    /// shard, or dropped it once recovery finished, a second `open` would
    /// succeed here — and a second process entering a recovered-but-not-yet-
    /// ready root is exactly what the single session exists to prevent.
    #[test]
    fn one_retained_session_recovers_every_shard_and_holds_the_root_lock() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let engine = open(&serial, temporary.path(), 4);

        assert!(matches!(
            StoreEngine::open(options(&serial, temporary.path(), 4)),
            Err(StoreError::AlreadyLocked)
        ));

        // Every shard was recovered, not only the one a transaction happens to
        // route to: each contributes its committed sequence and its retained
        // generation to the first published root.
        let root = engine.committed_root();
        assert_eq!(root.retained_generations().len(), 4);

        drop(engine);
        StoreEngine::open(options(&serial, temporary.path(), 4))
            .expect("the lock is released when the engine is dropped");
    }

    // -----------------------------------------------------------------------
    // Plan §5.2's startup states, one test per state
    //
    // Charter item 8: every one of these asserts against `StoreEngine::open`,
    // the entry point a consumer calls, and never against `classify_root` or
    // `segment::initialize_root` directly. A root that only `initialize_root`
    // can create is a root the production path has never been shown to build.
    // -----------------------------------------------------------------------

    /// A recursive, order-independent image of a directory tree: relative
    /// path, whether it is a directory, and the exact bytes of every file.
    ///
    /// This is what "byte-identical after the refusal" is asserted with. It
    /// deliberately captures *contents* rather than mtimes: an mtime can
    /// change for reasons outside this process, and a test that flakes on it
    /// would be retried rather than believed. What it must catch is a probe
    /// that created a directory, truncated a file, or appended a byte, and it
    /// catches all three including the empty-directory case, which a
    /// contents-only digest would miss.
    /// What one entry of a tree image is.
    ///
    /// A symlink is its own kind and carries its target rather than its
    /// target's contents. An image that resolved links would not be an image of
    /// *this* root -- it would describe files somewhere else, miss a link whose
    /// target changed under it, and fail outright on a link to a directory --
    /// and it would call a symlink replaced by a real directory of the same
    /// name "unchanged", which is exactly the substitution these refusals
    /// promise not to make.
    #[derive(Debug, PartialEq, Eq)]
    enum ImageNode {
        Dir,
        File(Vec<u8>),
        Symlink(PathBuf),
    }

    fn tree_image(root: &Path) -> Vec<(PathBuf, ImageNode)> {
        fn walk(base: &Path, dir: &Path, out: &mut Vec<(PathBuf, ImageNode)>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .expect("read a directory of the image")
                .map(|entry| entry.expect("a directory entry").path())
                .collect();
            entries.sort();
            for path in entries {
                let relative = path
                    .strip_prefix(base)
                    .expect("every walked path is under the base")
                    .to_path_buf();
                let kind = std::fs::symlink_metadata(&path)
                    .expect("stat an entry of the image")
                    .file_type();
                if kind.is_symlink() {
                    out.push((
                        relative,
                        ImageNode::Symlink(
                            std::fs::read_link(&path).expect("read a symlink target"),
                        ),
                    ));
                } else if kind.is_dir() {
                    out.push((relative, ImageNode::Dir));
                    walk(base, &path, out);
                } else {
                    out.push((
                        relative,
                        ImageNode::File(std::fs::read(&path).expect("read a file")),
                    ));
                }
            }
        }
        let mut image = Vec::new();
        // `symlink_metadata`, so a root that is itself a dangling symlink is
        // an empty image rather than a panic.
        if std::fs::symlink_metadata(root).is_ok() {
            walk(root, root, &mut image);
        }
        image
    }

    /// State 1, absent path. The root's *name* does not exist when `open` is
    /// called, so this also covers the case in which initialization has to
    /// make a new directory entry durable in the parent.
    #[test]
    fn startup_state_1_initializes_an_absent_root_through_open() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let root = temporary.path().join("not").join("yet").join("a-root");
        assert!(!root.exists());

        let engine = StoreEngine::open(options(&serial, &root, 3))
            .expect("startup state 1 initializes an absent root");

        // Charter item 7: not "it must have fsynced", but how many times, and
        // for which entry. The total is stated as its parts so that a change to
        // any one of them fails here with its name attached.
        //
        // `segment::initialize_root` costs six directories per shard, each
        // fsynced as it is created, plus the shard directory a second time once
        // its children are durable — seven per shard — and then shards/,
        // quarantine/, the root, and the root's parent. `staging/` is created
        // and not separately fsynced, which is correct rather than missing: it
        // is empty, so the only thing that has to become durable about it is
        // its name in the root, and the root fsync is what covers that.
        let inside_initialize_root = 3 * 7 + 4;
        // The path is `<tmp>/not/yet/a-root` and none of the three exist, so
        // `open` creates three directory entries before it can take the root
        // lock — and fences each one by fsyncing the directory that names it:
        // `yet` (which names `a-root`), `not` (which names `yet`), and the
        // tempdir (which names `not`), in that order.
        //
        // This is the assertion the P1-1 finding turns on. `initialize_root`
        // fsyncs `root.parent()` and nothing above it, so before the fix this
        // number was zero and a power loss could take `not` or `yet` — and the
        // root with them — from a store that had already reported itself
        // initialized.
        let created_ancestors = 3;
        // The `INITIALIZING` marker: one fsync of the root to make its name
        // durable before the tree is built, and one more to make its removal
        // durable after `FORMAT` is installed.
        let initialization_marker = 2;
        let initialization = engine
            .shared
            .initialization
            .expect("state 1 records what it cost");
        assert_eq!(
            initialization.fdatasync, 2,
            "the INITIALIZING marker and FORMAT are each fenced exactly once"
        );
        assert_eq!(
            initialization.fsync_dir,
            created_ancestors + initialization_marker + inside_initialize_root,
            "every created ancestor, the initialization marker's install and removal, \
             every created directory, shards/, quarantine/, the root, and its parent"
        );
        assert_eq!(initialization.short_writes, 0);
        assert!(
            !root.join("INITIALIZING").exists(),
            "a finished initialization leaves no marker behind"
        );

        // The root it built is the root the production path then opens: the
        // frozen topology is the configured one, and it is readable through
        // `FORMAT` rather than assumed.
        assert_eq!(engine.shared.shard_count, 3);
        let marker = segment::read_format(&RootLayout::new(&root)).expect("FORMAT is valid");
        assert_eq!(marker.shard_count, 3);
        assert_eq!(marker.root_uuid, engine.shared.root_uuid);

        // And it is a *usable* root, not merely a well-formed one.
        let namespace = NamespaceId([0x51; 32]);
        block_on(engine.submit(create_transaction(namespace, 1)))
            .expect("a transaction commits into a root open() created");
    }

    /// P1-1, isolated from every other cost in the open.
    ///
    /// The absolute count above is the whole claim, but it is one number made
    /// of four terms, and a reader has to trust the arithmetic to believe the
    /// ancestor term is in it. This asserts the ancestor term on its own: two
    /// otherwise identical initializations whose roots differ only in how many
    /// directory entries have to be created must differ in directory fsyncs by
    /// exactly that many.
    ///
    /// Before the fix the difference was zero — `create_dir_all` made all the
    /// entries and `initialize_root` fenced one of them — so this fails without
    /// it, and it fails with a number rather than an absence.
    #[test]
    fn startup_state_1_fences_one_directory_entry_per_created_ancestor() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");

        // One new entry: the root itself, inside an existing directory.
        let shallow = temporary.path().join("shallow");
        let shallow_cost = StoreEngine::open(options(&serial, &shallow, 1))
            .expect("state 1 at depth one")
            .shared
            .initialization
            .expect("state 1 records what it cost")
            .fsync_dir;

        // Three new entries: two ancestors and the root.
        let deep = temporary.path().join("deep").join("er").join("still");
        let deep_cost = StoreEngine::open(options(&serial, &deep, 1))
            .expect("state 1 at depth three")
            .shared
            .initialization
            .expect("state 1 records what it cost")
            .fsync_dir;

        assert_eq!(
            deep_cost - shallow_cost,
            2,
            "two extra created ancestors must cost two extra directory fences; \
             everything else about the two initializations is identical"
        );
    }

    /// State 1, present but empty. Distinguished from the absent case only by
    /// who created the directory entry, and required to reach the same place.
    #[test]
    fn startup_state_1_initializes_an_existing_empty_root() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        assert_eq!(tree_image(temporary.path()), Vec::new());

        let engine = StoreEngine::open(options(&serial, temporary.path(), 1))
            .expect("an existing empty directory is startup state 1");
        assert!(engine.shared.initialization.is_some());
        assert!(temporary.path().join("FORMAT").exists());
    }

    /// State 1, and the deliberate decision inside it: a directory holding
    /// only `LOCK` is empty.
    ///
    /// This is not a hypothetical. `segment::lock_root` creates `LOCK` if it is
    /// absent, so an initialization that dies between taking the lock
    /// and the `FORMAT` rename leaves precisely this, and so does any process
    /// that merely asked whether the root was busy. Classifying it as
    /// unrecognized would wedge a root with no bytes to lose.
    #[test]
    fn startup_state_1_treats_a_root_holding_only_lock_as_empty() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let layout = RootLayout::new(temporary.path());
        drop(segment::lock_root(&layout).expect("probing the root creates LOCK"));

        let image = tree_image(temporary.path());
        assert_eq!(image.len(), 1, "exactly LOCK is present: {image:?}");
        assert_eq!(image[0].0, PathBuf::from("LOCK"));

        let engine = StoreEngine::open(options(&serial, temporary.path(), 1))
            .expect("a root holding only LOCK is still startup state 1");
        assert!(engine.shared.initialization.is_some());
    }

    /// State 1 is a mutation, so it happens under the root lock.
    ///
    /// The observable is the refusal: with `LOCK` held elsewhere, `open` on
    /// what is otherwise a state-1 root must be refused `AlreadyLocked` and
    /// must leave the root exactly as empty as it found it. An initialization
    /// that ran before locking, or without locking, would create `FORMAT` here
    /// — and two processes doing that concurrently is the race the lock
    /// exists to close.
    #[test]
    fn startup_state_1_does_not_initialize_a_root_another_process_holds() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let layout = RootLayout::new(temporary.path());
        let held = segment::lock_root(&layout).expect("take the root lock first");

        assert!(matches!(
            StoreEngine::open(options(&serial, temporary.path(), 1)),
            Err(StoreError::AlreadyLocked)
        ));
        let image = tree_image(temporary.path());
        assert_eq!(image.len(), 1, "nothing but LOCK was created: {image:?}");

        // Releasing it makes the same call succeed, so the refusal was the
        // lock and not something else about the root.
        drop(held);
        StoreEngine::open(options(&serial, temporary.path(), 1))
            .expect("the same root initializes once the lock is released");
        assert_eq!(segment::RootLock::release_failures(), 0);
    }

    /// P1-2. An initialization interrupted after it has left residue is
    /// **finished** by the next `open` rather than refused for ever.
    ///
    /// Before the fix, any crash between `segment::initialize_root`'s first
    /// `create_dir_all` and its `FORMAT` rename turned a brand-new root into a
    /// permanently unopenable one: the root was non-empty and carried no
    /// `FORMAT`, so it was refused as states 3/4 — with a message about legacy
    /// layouts and migration, for a root that had never held a byte of anyone's
    /// data.
    ///
    /// The crash is simulated, not raced: the image below is written directly,
    /// so this test has no timing in it at all. The load-bearing part of the
    /// image — the marker — is produced by *production's own* encoder, so a
    /// change to the marker format cannot leave this test passing against bytes
    /// production no longer writes. The companion test below injects the
    /// interruption into a real `open` instead, which is what proves production
    /// writes the marker at the moment this image claims it does.
    #[test]
    fn startup_state_1_resumes_an_interrupted_initialization() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let root = temporary.path().join("interrupted");

        // The crash image: the marker `open` installs as its first durable act,
        // plus as much of the tree as `segment::initialize_root` had built when
        // the power went — including a half-built shard directory, which is the
        // deepest residue the window can produce.
        std::fs::create_dir_all(root.join("quarantine")).expect("partial tree");
        std::fs::create_dir_all(root.join("staging")).expect("partial tree");
        std::fs::create_dir_all(root.join("shards").join("00").join("active"))
            .expect("partial tree");
        std::fs::write(
            root.join("INITIALIZING"),
            initializing_marker_bytes(2, now_micros()),
        )
        .expect("the marker production writes");

        let engine = StoreEngine::open(options(&serial, &root, 2))
            .expect("an interrupted initialization is finished, not refused");
        assert!(
            engine.shared.initialization.is_some(),
            "the resume is an initialization, and is recorded as one"
        );
        assert!(root.join("FORMAT").exists());
        assert!(
            !root.join("INITIALIZING").exists(),
            "the marker is removed once FORMAT is durable, so the finished root \
             classifies as state 2 and not as an interrupted one"
        );

        // Usable, not merely well-formed. A resume that produced a tree nothing
        // could commit into would satisfy every assertion above.
        let namespace = NamespaceId([0x62; 32]);
        block_on(engine.submit(create_transaction(namespace, 1)))
            .expect("a transaction commits into a resumed root");
    }

    /// P1-2's dangerous direction, asserted rather than argued.
    ///
    /// Refusing a resumable root wastes an operator's time; adopting a root
    /// that is not ours destroys their data. Each of these is one condition
    /// away from the resumable shape, and each must be refused **and left
    /// byte-identical**.
    #[test]
    fn an_unrecognized_layout_is_never_mistaken_for_an_interrupted_initialization() {
        let serial = writer_serial();
        let refuse = |label: &str, root: &Path| {
            let before = tree_image(root);
            match StoreEngine::open(options(&serial, root, 1)) {
                Err(StoreError::UnrecognizedLayout(reason)) => {
                    assert!(
                        reason.contains("has not been modified"),
                        "{label}: {reason}"
                    );
                }
                other => panic!("{label}: expected a refusal, got {other:?}"),
            }
            assert_eq!(
                tree_image(root),
                before,
                "{label}: a refused layout must be byte-identical afterwards"
            );
        };

        // The whole initialization skeleton and no marker. This is the shape
        // the classification must *not* adopt on the strength of the names
        // alone: those names are ours, but without the marker there is nothing
        // to say this directory was ever built by this store rather than
        // arranged to look like it was.
        let skeleton = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(skeleton.path().join("quarantine")).expect("skeleton");
        std::fs::create_dir_all(skeleton.path().join("staging")).expect("skeleton");
        std::fs::create_dir_all(skeleton.path().join("shards").join("00")).expect("skeleton");
        refuse("skeleton without a marker", skeleton.path());

        // A byte-exact marker with one foreign name beside it. The marker alone
        // does not authorize anything: an initialization in progress cannot
        // have produced a name this store never writes, so the foreign entry
        // means the marker is in somebody else's directory.
        let intruded = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            intruded.path().join("INITIALIZING"),
            initializing_marker_bytes(1, now_micros()),
        )
        .expect("marker");
        std::fs::create_dir_all(intruded.path().join("quarantine")).expect("skeleton");
        std::fs::write(intruded.path().join("notes.txt"), b"someone's data\n").expect("foreign");
        refuse("a valid marker with a foreign entry", intruded.path());

        // A file of exactly the marker's length, under exactly the marker's
        // name, that is not the marker. Length is not evidence; the magic is.
        let impostor = tempfile::tempdir().expect("tempdir");
        std::fs::write(impostor.path().join("INITIALIZING"), [0u8; 27]).expect("impostor");
        refuse("a same-length file that is not the marker", impostor.path());

        // The magic and nothing after it. A prefix of the marker is not the
        // marker: accepting short reads would make every truncated file in the
        // universe of this name a licence to initialize.
        let truncated = tempfile::tempdir().expect("tempdir");
        std::fs::write(truncated.path().join("INITIALIZING"), b"levcs-store-init").expect("short");
        refuse("a truncated marker", truncated.path());

        // A symlink of the marker's name, pointing at bytes that *are* a valid
        // marker. The content test passes if it is allowed to run at all, so
        // this is entirely a test of the type check: our marker is a regular
        // file in this directory, not a name that resolves to one somewhere
        // else.
        let elsewhere = tempfile::tempdir().expect("tempdir");
        let real_marker = elsewhere.path().join("borrowed-marker");
        std::fs::write(&real_marker, initializing_marker_bytes(1, now_micros())).expect("marker");
        let linked = tempfile::tempdir().expect("tempdir");
        std::os::unix::fs::symlink(&real_marker, linked.path().join("INITIALIZING"))
            .expect("symlink");
        refuse("a symlink at the marker's name", linked.path());
    }

    /// Contract review finding P1, direction 1: **a regular file at the staging
    /// name is not this store's residue and is not destroyed.**
    ///
    /// `classify_root` used to ignore `INITIALIZING.tmp` whatever it held,
    /// because the name "can only be this code path's residue by construction"
    /// — the one claim a classifier running *in order to establish* that is not
    /// entitled to. `build_root_under_lock` then opened it `create` +
    /// `truncate`. So an otherwise-empty configured root containing an
    /// operator's file of that name lost it silently, and reported success.
    ///
    /// Every shape below is one that used to be overwritten, including the torn
    /// marker — refusing that one is the trade `install_initializing_marker`
    /// states, and it is asserted here so the trade is a fact rather than a
    /// comment.
    #[test]
    fn a_foreign_entry_at_the_initializing_staging_name_is_refused_and_left_intact() {
        let serial = writer_serial();
        let refuse = |label: &str, root: &Path| {
            let before = tree_image(root);
            match StoreEngine::open(options(&serial, root, 1)) {
                Err(StoreError::UnrecognizedLayout(reason)) => {
                    assert!(
                        reason.contains("has not been modified"),
                        "{label}: {reason}"
                    )
                }
                other => panic!("{label}: expected a refusal, got {other:?}"),
            }
            assert_eq!(
                tree_image(root),
                before,
                "{label}: a refused root must be byte-identical afterwards"
            );
        };

        // An operator's file that happens to carry the name. This is the whole
        // finding: nothing else is in the root, so before the fix `open`
        // returned a working store and this file was gone.
        let operators = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            operators.path().join("INITIALIZING.tmp"),
            b"do not delete: staging notes for the migration\n",
        )
        .expect("operator file");
        refuse("an operator's file at the staging name", operators.path());

        // A prefix of the marker — the exact residue of a crash between the
        // create and the fence. Refused, deliberately: nothing on disk tells it
        // apart from a stranger's truncated file, so a rule that adopts this one
        // destroys that one.
        let torn = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            torn.path().join("INITIALIZING.tmp"),
            &initializing_marker_bytes(1, now_micros())[..12],
        )
        .expect("torn marker");
        refuse("a torn temporary marker", torn.path());

        // The right length and the wrong bytes, and a directory. Both are
        // "not a regular file holding our marker", and neither is a shape the
        // classifier may fold into a neighbour.
        let impostor = tempfile::tempdir().expect("tempdir");
        std::fs::write(impostor.path().join("INITIALIZING.tmp"), [0u8; 27]).expect("impostor");
        refuse("a same-length file that is not the marker", impostor.path());

        let directory = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(directory.path().join("INITIALIZING.tmp")).expect("directory");
        refuse("a directory at the staging name", directory.path());

        // A fifo, asserted without `tree_image` — deliberately, and the reason
        // is the point of the case. `tree_image` reads every entry it walks,
        // and reading a fifo with no writer blocks for ever; using it here
        // hangs the test before `open` is ever called. That is exactly the
        // hazard on the production side: anything that opens a name in an
        // unowned root before establishing its type can be stopped dead by one
        // `mkfifo`. `classify_root` checks `file_type` first and never opens
        // this entry, and `sys::open_regular_nofollow` passes `O_NONBLOCK` for
        // the path that can reach one anyway. This test completes rather than
        // timing out only because both of those hold.
        let fifo = tempfile::tempdir().expect("tempdir");
        let fifo_name = fifo.path().join("INITIALIZING.tmp");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo_name,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .expect("mkfifo");
        match StoreEngine::open(options(&serial, fifo.path(), 1)) {
            Err(StoreError::UnrecognizedLayout(reason)) => {
                assert!(reason.contains("has not been modified"), "{reason}")
            }
            other => panic!("a fifo at the staging name: expected a refusal, got {other:?}"),
        }
        assert!(
            std::os::unix::fs::FileTypeExt::is_fifo(
                &fifo_name
                    .symlink_metadata()
                    .expect("the fifo is still there")
                    .file_type()
            ),
            "the refusal must not have replaced the fifo with anything"
        );
        assert!(!fifo.path().join("FORMAT").exists());
    }

    /// Contract review finding P1, direction 2 and the worse one: **a symlink
    /// at the staging name must not be written through.**
    ///
    /// `create` + `truncate` follows a final symlink, so the truncation landed
    /// on a file the store had never owned and that was not even inside the
    /// configured root — and the link was then renamed onto `INITIALIZING` and
    /// unlinked, so the only evidence of what had been destroyed went with it.
    ///
    /// The assertion is on the *target*, outside the root, because that is
    /// where the damage was. `O_CREAT | O_EXCL` is what makes it impossible:
    /// it fails with `EEXIST` on a symlink whether or not the link resolves.
    #[test]
    fn a_symlink_at_the_initializing_staging_name_never_truncates_its_target() {
        let serial = writer_serial();

        let outside = tempfile::tempdir().expect("tempdir");
        let victim = outside.path().join("payroll.db");
        let contents: Vec<u8> = (0..4096u32).map(|byte| (byte % 251) as u8).collect();
        std::fs::write(&victim, &contents).expect("the file outside the root");

        let root = tempfile::tempdir().expect("tempdir");
        let link = root.path().join("INITIALIZING.tmp");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");

        match StoreEngine::open(options(&serial, root.path(), 1)) {
            Err(StoreError::UnrecognizedLayout(reason)) => {
                assert!(reason.contains("has not been modified"), "{reason}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        assert_eq!(
            std::fs::read(&victim).expect("the target still exists"),
            contents,
            "a symlink in the root must not be able to redirect a truncation at a \
             file outside it"
        );
        assert_eq!(
            std::fs::read_link(&link).expect("the link is still a link"),
            victim,
            "the link itself must not have been renamed or unlinked either — that is \
             what removed the evidence"
        );
        assert!(
            !root.path().join("FORMAT").exists(),
            "the refusal must not have initialized the root"
        );
    }

    /// The other half of the trade: a **whole** temporary marker still resumes,
    /// and is *adopted* rather than rewritten.
    ///
    /// This is the shape a crash between the fence and the `rename_noreplace`
    /// leaves, and it must not become collateral damage of the type and content
    /// checks above.
    ///
    /// "Still resumes" alone cannot fail without the fix — the old code reached
    /// the same working root by truncating the file and writing it again, which
    /// is precisely the operation that destroyed an operator's file at the same
    /// name. So the load-bearing assertion is a counter, not an outcome: two
    /// otherwise identical initializations, one from an empty root and one from
    /// a root already carrying a whole marker, must differ in durable bytes by
    /// exactly the marker's length, because the second one does not write it.
    /// Before the fix that difference was zero.
    #[test]
    fn a_whole_temporary_marker_is_adopted_rather_than_rewritten() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");

        // The control: the same initialization with nothing staged.
        let fresh = temporary.path().join("fresh");
        let fresh_bytes = StoreEngine::open(options(&serial, &fresh, 1))
            .expect("state 1 from an empty root")
            .shared
            .initialization
            .expect("state 1 records what it cost")
            .bytes_written;

        let staged = temporary.path().join("staged");
        std::fs::create_dir(&staged).expect("root");
        std::fs::write(
            staged.join("INITIALIZING.tmp"),
            initializing_marker_bytes(1, now_micros()),
        )
        .expect("staged marker");

        let engine = StoreEngine::open(options(&serial, &staged, 1))
            .expect("a whole temporary marker is this store's residue and is resumed from");
        let initialization = engine
            .shared
            .initialization
            .expect("the resume is an initialization");
        assert_eq!(
            fresh_bytes - initialization.bytes_written,
            INITIALIZING_MARKER_LEN as u64,
            "the staged marker already holds what this attempt would have written, so \
             adoption writes nothing and fences what is there; everything else about the \
             two initializations is identical"
        );
        assert_eq!(
            initialization.fdatasync, 2,
            "adoption still costs exactly the marker's fence and FORMAT's"
        );
        assert!(staged.join("FORMAT").exists());
        assert!(
            !staged.join("INITIALIZING.tmp").exists(),
            "the staging name is consumed by the rename onto INITIALIZING"
        );
        assert!(!staged.join("INITIALIZING").exists());

        let namespace = NamespaceId([0x73; 32]);
        block_on(engine.submit(create_transaction(namespace, 1)))
            .expect("a transaction commits into a root resumed from a staged marker");
    }

    /// The same hazard at the other two names this file opens or ignores.
    ///
    /// `segment::lock_root` opens `LOCK` and `segment::write_fenced` opens
    /// `FORMAT.tmp`. Both are in A1's frozen file, so neither open was changed by
    /// this deliverable; what it changed is that a root carrying a symlink at
    /// either name never reaches them, because the classification that authorizes
    /// the write refuses it first.
    ///
    /// Both have since been amended by the lead — `lock_root` in contract review
    /// 2026-07-29-A, `write_fenced` in 2026-07-29-B — because
    /// `RecoverySession::open`, `drive.rs` and `store-bench` all reach them with
    /// no classification at all. This test therefore no longer carries either
    /// guarantee on its own; it asserts that the classifier refuses first, which
    /// is still the answer an operator wants, and the assertions in `segment.rs`
    /// are what hold the opens themselves.
    #[test]
    fn a_symlink_at_lock_or_format_tmp_is_refused_before_anything_opens_it() {
        let serial = writer_serial();
        let outside = tempfile::tempdir().expect("tempdir");

        // `LOCK`, pointing at a name that does not exist. `create(true)` through
        // this link would bring a file into being outside the root.
        let absent = outside.path().join("not-there");
        let locked = tempfile::tempdir().expect("tempdir");
        std::os::unix::fs::symlink(&absent, locked.path().join("LOCK")).expect("symlink");
        match StoreEngine::open(options(&serial, locked.path(), 1)) {
            Err(StoreError::UnrecognizedLayout(reason)) => {
                assert!(reason.contains("has not been modified"), "{reason}")
            }
            other => panic!("expected a refusal for a symlinked LOCK, got {other:?}"),
        }
        assert!(
            !absent.exists(),
            "a symlinked LOCK must not create a file outside the root"
        );

        // `FORMAT.tmp`, beside a valid marker — the one arrangement that would
        // otherwise reach `segment::write_fenced`, because a `FORMAT.tmp` on its
        // own is already refused for having no marker to explain it.
        let victim = outside.path().join("ledger");
        std::fs::write(&victim, b"balances\n").expect("the file outside the root");
        let resumable = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            resumable.path().join("INITIALIZING"),
            initializing_marker_bytes(1, now_micros()),
        )
        .expect("marker");
        std::os::unix::fs::symlink(&victim, resumable.path().join("FORMAT.tmp")).expect("symlink");
        match StoreEngine::open(options(&serial, resumable.path(), 1)) {
            Err(StoreError::UnrecognizedLayout(reason)) => {
                assert!(reason.contains("has not been modified"), "{reason}")
            }
            other => panic!("expected a refusal for a symlinked FORMAT.tmp, got {other:?}"),
        }
        assert_eq!(
            std::fs::read(&victim).expect("the target still exists"),
            b"balances\n",
            "a symlink at FORMAT.tmp must not become a truncation outside the root"
        );
    }

    /// P1-2, with the interruption injected into a real `StoreEngine::open`
    /// instead of written to disk.
    ///
    /// One directory fsync is made to fail. On an existing empty root the first
    /// one `open` issues is the fence that makes the marker's *name* durable,
    /// so this stops initialization at the earliest instant that can leave
    /// residue — and proves the ordering the classification depends on: the
    /// marker is on disk and the tree is not.
    ///
    /// Deterministic, not raced: the fault registry is one-shot and positional,
    /// and this test holds the serial that makes it exclusively its own.
    #[cfg(feature = "failpoints")]
    #[test]
    fn an_interrupted_open_leaves_a_marker_the_next_open_resumes_from() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");

        crate::sys::arm(&serial, crate::sys::Fault::DirSyncEio);
        let interrupted = StoreEngine::open(options(&serial, temporary.path(), 1));
        crate::sys::disarm(&serial);
        match interrupted {
            Err(StoreError::NotImplemented(reason)) => {
                panic!("an injected I/O failure must not read as an unbuilt state: {reason}")
            }
            Err(_) => {}
            Ok(_) => panic!("the injected directory fsync failure did not stop the open"),
        }

        let marker = temporary.path().join("INITIALIZING");
        assert_eq!(
            std::fs::read(&marker)
                .expect("the interrupted open left its marker")
                .len(),
            27,
            "the marker is installed by rename, so it is whole or absent and never torn"
        );
        assert!(
            !temporary.path().join("shards").exists(),
            "the marker must become durable before the first directory of the tree exists, \
             or a crash can leave tree residue with nothing to say whose it is"
        );

        let engine = StoreEngine::open(options(&serial, temporary.path(), 1))
            .expect("the next open finishes what the interrupted one started");
        assert!(engine.shared.initialization.is_some());
        assert!(!marker.exists(), "the finished root carries no marker");
        assert_eq!(segment::RootLock::release_failures(), 0);
    }

    /// State 2. Reopening a formatted root runs recovery and initializes
    /// nothing — asserted directly, through the counter, rather than inferred
    /// from the tree looking unchanged.
    #[test]
    fn startup_state_2_opens_a_formatted_root_without_reinitializing_it() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let root = temporary.path().join("root");

        let first = StoreEngine::open(options(&serial, &root, 2)).expect("state 1");
        let uuid = first.shared.root_uuid;
        assert!(first.shared.initialization.is_some());
        drop(first);

        let second = StoreEngine::open(options(&serial, &root, 2)).expect("state 2");
        assert!(
            second.shared.initialization.is_none(),
            "a formatted root must not be initialized again"
        );
        assert_eq!(
            second.shared.root_uuid, uuid,
            "the identity FORMAT froze is the identity the reopen carries"
        );
    }

    /// States 3 and 4, both still refused this pass — and the property that
    /// survives the refusal either way: **the root is byte-identical**.
    ///
    /// Both layouts are checked because the whole hazard of implementing state
    /// 1 is that classifying "absent or empty" requires looking at a root that
    /// might be neither, and a probe that creates so much as a directory has
    /// destroyed this guarantee before the refusal is reached.
    #[test]
    fn startup_states_3_and_4_are_refused_by_name_and_leave_the_root_byte_identical() {
        let serial = writer_serial();

        // State 3's shape: the legacy instance signature, `<64-hex>/.levcs/`.
        let legacy = tempfile::tempdir().expect("tempdir");
        let repo = legacy.path().join("a".repeat(64));
        std::fs::create_dir_all(repo.join(".levcs").join("objects")).expect("legacy tree");
        std::fs::write(repo.join(".levcs").join("HEAD"), b"ref: refs/heads/main\n")
            .expect("legacy file");

        // State 4's shape: non-empty, no `FORMAT`, no legacy signature —
        // including an empty directory and a zero-byte file, which a
        // contents-only comparison would not notice being removed.
        let unrecognized = tempfile::tempdir().expect("tempdir");
        std::fs::write(unrecognized.path().join("notes.txt"), b"someone's data\n")
            .expect("stray file");
        std::fs::write(unrecognized.path().join("FORMAT.tmp"), b"\x00\x01\x02").expect("residue");
        std::fs::create_dir_all(unrecognized.path().join("empty")).expect("stray directory");
        std::fs::write(unrecognized.path().join("empty-file"), b"").expect("stray empty file");

        // The two are asserted separately and not through one shared shape,
        // because the whole point of the recognizer is that they get different
        // answers. A test that accepted either error for either root would
        // pass with the recognizer deleted.
        let before = tree_image(legacy.path());
        match StoreEngine::open(options(&serial, legacy.path(), 1)) {
            Err(StoreError::LegacyLayout { migrate_command }) => {
                assert_eq!(
                    migrate_command,
                    format!(
                        "levcs-instance migrate-store --source {} --destination <dest>",
                        legacy.path().display()
                    ),
                    "state 3 must carry the exact migrate-store command, source included: an \
                     operator holding real data needs the next step and not a diagnosis"
                );
            }
            other => panic!("expected a legacy-layout refusal, got {other:?}"),
        }
        assert_eq!(
            tree_image(legacy.path()),
            before,
            "a refused legacy layout must be byte-identical afterwards"
        );

        let before = tree_image(unrecognized.path());
        match StoreEngine::open(options(&serial, unrecognized.path(), 1)) {
            Err(StoreError::UnrecognizedLayout(reason)) => {
                assert!(reason.contains("carries no FORMAT"), "{reason}");
                assert!(reason.contains("has not been modified"), "{reason}");
                assert!(
                    !reason.contains("migrate-store"),
                    "state 4 must not suggest a migration: this store does not know what the \
                     directory is, and a migration command taken on faith costs data: {reason}"
                );
            }
            other => panic!("expected an unrecognized-layout refusal, got {other:?}"),
        }
        assert_eq!(
            tree_image(unrecognized.path()),
            before,
            "a refused unrecognized layout must be byte-identical afterwards"
        );
    }

    /// The signature is a *shape*, not a name that looks repository-ish.
    ///
    /// Each root here is one edit away from state 3 and must be state 4: the
    /// hazard is a recognizer loose enough to call an operator's ordinary
    /// directory a legacy instance, which answers them with a migration command
    /// for data that is not there.
    #[test]
    fn near_misses_of_the_legacy_signature_are_unrecognized_rather_than_legacy() {
        let serial = writer_serial();
        type Case<'a> = (&'a str, &'a dyn Fn(&Path));
        let cases: [Case; 6] = [
            ("63 hex characters", &|root: &Path| {
                std::fs::create_dir_all(root.join("a".repeat(63)).join(".levcs")).expect("tree");
            }),
            ("64 characters that are not all hex", &|root: &Path| {
                std::fs::create_dir_all(root.join(format!("{}z", "a".repeat(63))).join(".levcs"))
                    .expect("tree");
            }),
            ("a repository name with no .levcs", &|root: &Path| {
                std::fs::create_dir_all(root.join("a".repeat(64)).join("objects")).expect("tree");
            }),
            ("a .levcs that is a file", &|root: &Path| {
                let repo = root.join("a".repeat(64));
                std::fs::create_dir_all(&repo).expect("tree");
                std::fs::write(repo.join(".levcs"), b"not a directory").expect("file");
            }),
            // The signature is about what this root holds, not what it can
            // reach. A `.levcs` link to a directory elsewhere satisfies any
            // check that follows links, and answering it as state 3 hands an
            // operator a migration command for repositories that are not here.
            (
                "a .levcs symlinked to an external directory",
                &|root: &Path| {
                    let external = root.join("elsewhere");
                    std::fs::create_dir_all(external.join("objects")).expect("external tree");
                    let repo = root.join("a".repeat(64));
                    std::fs::create_dir_all(&repo).expect("tree");
                    std::os::unix::fs::symlink(&external, repo.join(".levcs")).expect("symlink");
                },
            ),
            // And the repository directory itself, for the same reason.
            ("a repository entry that is a symlink", &|root: &Path| {
                let external = root.join("elsewhere");
                std::fs::create_dir_all(external.join(".levcs")).expect("external tree");
                std::os::unix::fs::symlink(&external, root.join("a".repeat(64))).expect("symlink");
            }),
        ];

        for (what, build) in cases {
            let root = tempfile::tempdir().expect("tempdir");
            build(root.path());
            let before = tree_image(root.path());
            match StoreEngine::open(options(&serial, root.path(), 1)) {
                Err(StoreError::UnrecognizedLayout(_)) => {}
                other => panic!("{what} must be state 4, got {other:?}"),
            }
            assert_eq!(
                tree_image(root.path()),
                before,
                "{what}: a refused root must be byte-identical afterwards"
            );
        }
    }

    /// A `FORMAT` that exists but does not decode is state 2 and stays state
    /// 2. The dangerous misclassification is the other direction: treating an
    /// unreadable marker as "no marker, therefore empty" would authorize
    /// `initialize_root` to build a fresh tree over a populated root.
    #[test]
    fn a_corrupt_format_is_refused_rather_than_reinitialized_over() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        drop(StoreEngine::open(options(&serial, temporary.path(), 1)).expect("state 1"));

        let format = RootLayout::new(temporary.path()).format_path();
        let original = std::fs::read(&format).expect("read FORMAT");
        std::fs::write(&format, vec![0u8; original.len()]).expect("corrupt FORMAT");
        let before = tree_image(temporary.path());

        let error = StoreEngine::open(options(&serial, temporary.path(), 1))
            .expect_err("a corrupt FORMAT is refused");
        assert!(
            !matches!(error, StoreError::NotImplemented(_)),
            "a corrupt marker is state 2's refusal, not an unbuilt state: {error:?}"
        );
        assert_eq!(
            tree_image(temporary.path()),
            before,
            "the refusal must not have rebuilt the root"
        );
    }

    /// Copy a whole directory tree, file bytes included.
    ///
    /// The equivalence test below needs *two* copies of one crash image
    /// because recovery is a mutation: it seals the validated prefix,
    /// quarantines the discarded tail, and opens a fresh journal. Running both
    /// paths over one directory would compare the first path's recovery
    /// against the second path's recovery of what the first left behind, which
    /// would agree for the wrong reason.
    #[cfg(feature = "store-internals")]
    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("create the destination");
        for entry in std::fs::read_dir(from).expect("read the source") {
            let entry = entry.expect("a directory entry");
            let target = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), &target).expect("copy a file");
            }
        }
    }

    /// Scope 6.4 deliverable 1's second acceptance clause: **the engine and
    /// the drive seam produce the same recovered state from one crash image.**
    ///
    /// The two go through `recovery::recover_shard`, so they agree by
    /// construction — but "by construction" is exactly the kind of claim that
    /// survives the construction changing. `ShardDrive::reopen_through_recovery`
    /// makes one call to that function and `StoreEngine::open` makes one per
    /// shard; if either ever grows a local decision, this is what notices.
    ///
    /// The image is built at production altitude: `StoreEngine::open`
    /// initializes the root (startup state 1), real transactions are
    /// submitted, sequenced, signed and fenced through `submit`, and only then
    /// is the *journal file* damaged. The damage is a byte-level edit and not
    /// a logic-level one, which is the only kind a crash can produce.
    ///
    /// # What is compared, and what is deliberately not
    ///
    /// Every field of `ShardRecoveryReport` that is a function of the crash
    /// image. The two `PathBuf` fields — `quarantined` and `preserved_journal`
    /// — are excluded because they name files inside two different copies and
    /// can never be equal; their *contents* are covered by
    /// `quarantined_bytes`, which is compared. The recovery configurations are
    /// pinned to the drive's constants so that a disagreement here is a
    /// disagreement about the algorithm rather than about tuning.
    #[cfg(feature = "store-internals")]
    #[test]
    fn the_engine_and_the_drive_seam_recover_one_crash_image_identically() {
        use crate::drive::{ShardDrive, DRIVE_PREALLOCATE_BYTES};

        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x9c; 32]);

        // The drive's recovery configuration is a set of constants rather than
        // a `StoreOptions`, so the engine's options are pinned to match it.
        // Anything left unmatched would show up as an algorithmic
        // disagreement, which is the one thing this test must not be able to
        // report falsely.
        let configured = |root: &Path| {
            let mut configured = options(&serial, root, 1);
            configured.journal_preallocate_bytes = DRIVE_PREALLOCATE_BYTES;
            configured.manifest_retain = 2;
            configured.checkpoint_retain = 2;
            configured.terminal_status_grace_micros = 900_000_000;
            configured.max_active_index_entries = 4_000_000;
            configured.max_active_index_bytes = 512 * 1024 * 1024;
            configured.max_index_runs = 64;
            configured.max_open_index_runs = 32;
            configured
        };

        let image = temporary.path().join("image");
        {
            let engine = StoreEngine::open(configured(&image)).expect("startup state 1");
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");
            block_on(engine.submit(push_transaction(namespace, 2, 0xb1, None))).expect("push");
            block_on(engine.submit(push_transaction(namespace, 3, 0xb2, None))).expect("push");
        }

        // Where the fenced region ends, asked of the scanner rather than
        // computed: there is one definition of where a journal ends and this
        // test does not get to be a second one.
        let layout = RootLayout::new(&image);
        let root_uuid = segment::read_format(&layout).expect("FORMAT").root_uuid;
        let journal_path = std::fs::read_dir(layout.shard(0).active())
            .expect("read active/")
            .map(|entry| entry.expect("entry").path())
            .next()
            .expect("one active journal");
        let (stop_offset, last_frame) = {
            let (_journal, scan) =
                crate::journal::Journal::open(&journal_path, &root_uuid, counters())
                    .expect("open the journal");
            assert_eq!(scan.frames.len(), 3, "three fenced frames");
            // A cleanly closed journal already stops early: the preallocated
            // remainder is zeros, and zeros are `NotAFrame`. Stated here
            // because it is why the damage below has to be a *torn frame* and
            // not merely non-zero residue — the latter would produce the same
            // classification a clean close does, and the comparison would no
            // longer be about a crash.
            assert_eq!(scan.stop, crate::journal::TailStop::NotAFrame);
            let last = scan.frames.last().expect("a third frame").clone();
            (scan.stop_offset, last)
        };

        // The crash residue: a frame whose header reached the device and whose
        // tail did not — the interrupted append. Recovery must stop at it,
        // discard it, and quarantine it, and both paths must reach the same
        // verdict about *which* completeness condition failed.
        {
            use std::io::{Read, Seek, SeekFrom, Write};
            let mut torn = vec![0u8; last_frame.len as usize];
            let mut file = std::fs::File::open(&journal_path).expect("read the journal");
            file.seek(SeekFrom::Start(last_frame.offset)).expect("seek");
            file.read_exact(&mut torn).expect("read a whole frame");
            drop(file);
            torn.truncate(torn.len() - 8);

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&journal_path)
                .expect("open the journal for damage");
            file.seek(SeekFrom::Start(stop_offset)).expect("seek");
            file.write_all(&torn).expect("write the torn frame");
            file.sync_all().expect("fence the damage");
        }

        let through_drive_root = temporary.path().join("through-drive");
        let through_engine_root = temporary.path().join("through-engine");
        copy_tree(&image, &through_drive_root);
        copy_tree(&image, &through_engine_root);

        let drive = ShardDrive::reopen_through_recovery(&through_drive_root, 0)
            .expect("the drive seam recovers the image");
        let engine =
            StoreEngine::open(configured(&through_engine_root)).expect("the engine recovers it");
        let engine_report = engine.shared.recovery_reports[0].clone();
        let drive_report = drive.report.clone();

        // The image really was a crash image, or the comparison below is a
        // comparison of two clean opens and proves nothing.
        assert!(
            drive_report.quarantined_bytes > 0,
            "the damaged tail must have been discarded: {drive_report:?}"
        );
        assert!(
            matches!(
                drive_report.tail_stop,
                Some(crate::journal::TailStop::Incomplete(_))
            ),
            "the tail must have been rejected as an incomplete frame: {drive_report:?}"
        );

        assert_eq!(engine_report.shard_index, drive_report.shard_index);
        assert_eq!(
            engine_report.adopted_shard_sequences,
            drive_report.adopted_shard_sequences
        );
        assert_eq!(engine_report.tail_stop, drive_report.tail_stop);
        assert_eq!(
            engine_report.quarantined_bytes,
            drive_report.quarantined_bytes
        );
        assert_eq!(engine_report.active_journal, drive_report.active_journal);
        assert_eq!(
            engine_report.manifest_generation,
            drive_report.manifest_generation
        );
        assert_eq!(engine_report.manifest_source, drive_report.manifest_source);
        assert_eq!(
            engine_report.checkpoint_sequence,
            drive_report.checkpoint_sequence
        );
        assert_eq!(
            engine_report.offline_rebuild_required,
            drive_report.offline_rebuild_required
        );
        assert_eq!(engine_report.promotions, drive_report.promotions);
        assert_eq!(engine_report.ready, drive_report.ready);
        assert!(engine_report.ready);

        // And the engine turned that shared recovered state into a committed
        // root a consumer can read, which is the half the drive seam has no
        // opinion about: three operations survived the crash image, and the
        // fourth — never submitted — is `Unknown` rather than invented.
        for operation in 1u8..=3 {
            assert!(
                matches!(
                    engine.transaction_status(namespace, OperationId([operation; 16])),
                    Ok(TransactionStatus::Committed(_))
                ),
                "operation {operation} did not survive the crash image"
            );
        }
        assert!(matches!(
            engine.transaction_status(namespace, OperationId([4; 16])),
            Ok(TransactionStatus::Unknown)
        ));
    }

    /// A configuration error must not be able to leave a root behind. The
    /// signer check runs before the root is touched at all, so a signerless
    /// open of an absent path creates nothing — not even the directory.
    #[test]
    fn a_configuration_error_refuses_before_startup_state_1_creates_anything() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let root = temporary.path().join("never-created");

        let mut without = options(&serial, &root, 1);
        without.signer = None;
        assert!(matches!(
            StoreEngine::open(without),
            Err(StoreError::InvalidConfiguration(_))
        ));
        assert!(!root.exists(), "a refused configuration created a root");
    }

    #[test]
    fn a_configured_shard_count_that_disagrees_with_format_is_refused() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        // The topology is frozen by the *production* initialization, so the
        // mismatch is between two consumer-visible opens of one path rather
        // than between a hand-seeded root and an open.
        drop(open(&serial, temporary.path(), 4));
        match StoreEngine::open(options(&serial, temporary.path(), 2)) {
            Err(StoreError::FormatMismatch(reason)) => {
                assert!(reason.contains("4 shards"), "{reason}")
            }
            other => panic!("expected FormatMismatch, got {other:?}"),
        }
    }

    #[test]
    fn opening_without_a_signer_is_refused_rather_than_deferred_to_the_first_submit() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        drop(open(&serial, temporary.path(), 1));
        let mut without = options(&serial, temporary.path(), 1);
        without.signer = None;
        assert!(matches!(
            StoreEngine::open(without),
            Err(StoreError::InvalidConfiguration(_))
        ));
    }

    // -----------------------------------------------------------------------
    // The writer, end to end
    // -----------------------------------------------------------------------

    #[test]
    fn a_committed_transaction_survives_close_and_reopen_through_recovery() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x20; 32]);
        let blob = ObjectId([0x77; 32]);
        let branch = set_branch("main", None, blob);

        let (create_receipt, push_receipt) = {
            let engine = open(&serial, temporary.path(), 1);
            let create = block_on(engine.submit(create_transaction(namespace, 1)))
                .expect("the create commits");
            let push =
                block_on(engine.submit(push_transaction(namespace, 2, 0x77, Some(branch.clone()))))
                    .expect("the push commits");

            assert_eq!(create.repo_sequence, 0);
            assert_eq!(push.repo_sequence, 1);
            assert_eq!(push.objects_new, 1);
            assert_eq!(
                push.refs,
                vec![AppliedRefV1 {
                    target: RefTarget::Branch("main".into()),
                    old: None,
                    new: Some(blob),
                    force: false,
                }]
            );
            assert_eq!(
                engine
                    .transaction_status(namespace, OperationId([2; 16]))
                    .expect("status"),
                TransactionStatus::Committed(push.clone())
            );
            (create, push)
        };

        // Reopen through production recovery. Everything asserted below came
        // back off the device: the receipts, the applied refs, the repository
        // state, and the index entry with its object-type code.
        let engine = StoreEngine::open(options(&serial, temporary.path(), 1)).expect("reopen");
        assert_eq!(
            engine
                .transaction_status(namespace, OperationId([1; 16]))
                .expect("status"),
            TransactionStatus::Committed(create_receipt)
        );
        assert_eq!(
            engine
                .transaction_status(namespace, OperationId([2; 16]))
                .expect("status"),
            TransactionStatus::Committed(push_receipt)
        );

        let root = engine.committed_root();
        let repository = root.repo(&namespace).expect("the repository is bound");
        assert_eq!(repository.repo_sequence, 1);
        assert_eq!(repository.genesis_authority, genesis_object().id);
        assert_eq!(repository.current_authority, genesis_object().id);
        assert_eq!(
            repository.refs.get(&RefTarget::Branch("main".into())),
            Some(&blob)
        );

        // The object-type code this writer put in the index and the one
        // recovery reconstructs are the same table stated twice (see the
        // interface request on `object_type_code`). This is the assertion that
        // fails if they ever diverge.
        let located = root
            .index()
            .get(&IndexKey::new(namespace, blob))
            .expect("the recovered index locates the pushed blob");
        assert_eq!(located.object_type, object_type_code(ObjectType::Blob));
        assert!(
            root.index()
                .get(&IndexKey::new(NamespaceId([0x21; 32]), blob))
                .is_none(),
            "namespace isolation is a property of the key, on the recovered path too"
        );
    }

    /// The frame the writer appends carries a signature over
    /// `SignedCommittedTransactionV1::signing_digest`, which is what the frozen
    /// `verify` checks — not over the bare event digest.
    ///
    /// A frame signed over anything else would be durable, correctly fenced,
    /// and verifiable against nothing, which no later recovery could detect.
    #[test]
    fn the_appended_frame_is_signed_over_the_digest_the_frozen_verifier_checks() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x30; 32]);
        {
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("commit");
        }
        // Reopening runs production recovery, which seals the validated
        // prefix. Reading the frame back out of that segment means this test
        // inspects the bytes recovery accepted, not the bytes the writer
        // believes it wrote.
        drop(StoreEngine::open(options(&serial, temporary.path(), 1)).expect("reopen"));

        let signed = only_frame_payload(temporary.path()).committed;
        let digest = SignedCommittedTransactionV1::signing_digest(
            &signed.transaction,
            signed.source_key_epoch,
            &signed.durability_result,
        )
        .expect("signing digest");
        assert_eq!(
            signed.source_signature,
            TestSigner::expected_signature(&ObjectId(digest))
        );
        assert_eq!(signed.source_key_epoch, 7);
        assert_ne!(
            digest,
            signed.transaction.event_digest().expect("event digest").0,
            "the two digests must differ, or this test proves nothing"
        );
    }

    /// Read the single frame a one-transaction store wrote, through the same
    /// sealed segment the reopen produced.
    fn only_frame_payload(root: &Path) -> TransactionFramePayloadV1 {
        let layout = RootLayout::new(root);
        let paths = layout.shard(0);
        // The root identity is read out of `FORMAT` rather than restated: the
        // root is now built by `StoreEngine::open`, which mints a fresh
        // `root_uuid` per root, and a hard-coded one here would be a second
        // definition of the identity every file in the root is bound to.
        let root_uuid = segment::read_format(&layout).expect("FORMAT").root_uuid;
        // Reopening sealed the validated prefix, so the frame is in a segment.
        let (manifest, _) = segment::load_manifest_with_fallback(&paths, &root_uuid)
            .expect("manifest")
            .expect("a manifest exists after the reopen sealed the prefix");
        let range = manifest
            .retained_tail_ranges
            .last()
            .expect("one retained range");
        let reader =
            segment::SegmentReader::open(&paths.segments().join(&range.filename), &root_uuid)
                .expect("segment");
        let frame = reader
            .read_frame(range.first_shard_sequence)
            .expect("frame");
        TransactionFramePayloadV1::decode_canonical(&frame.payload).expect("canonical payload")
    }

    /// Every frame the store durably wrote, in `shard_sequence` order, read
    /// back out of the sealed segments a reopen produced.
    fn all_frame_payloads(root: &Path) -> Vec<TransactionFramePayloadV1> {
        let layout = RootLayout::new(root);
        let paths = layout.shard(0);
        let root_uuid = segment::read_format(&layout).expect("FORMAT").root_uuid;
        let (manifest, _) = segment::load_manifest_with_fallback(&paths, &root_uuid)
            .expect("manifest")
            .expect("a manifest exists after the reopen sealed the prefix");
        let mut payloads = Vec::new();
        for range in &manifest.retained_tail_ranges {
            let reader =
                segment::SegmentReader::open(&paths.segments().join(&range.filename), &root_uuid)
                    .expect("segment");
            for sequence in range.first_shard_sequence..=range.last_shard_sequence {
                let frame = reader.read_frame(sequence).expect("frame");
                payloads.push(
                    TransactionFramePayloadV1::decode_canonical(&frame.payload)
                        .expect("canonical payload"),
                );
            }
        }
        payloads
    }

    /// Every durable frame carries a signature over the digest the frozen
    /// verifier recomputes, and its `previous_event_digest` is the event digest
    /// of the frame before it in its repository.
    ///
    /// This is the assertion a partial suffix repair fails. Dropping a member
    /// from a forming group re-chains every later member, and a repair that
    /// re-chained without re-signing leaves a durable, correctly fenced frame
    /// whose signature covers a chain that no longer exists — which nothing
    /// downstream of the append can detect.
    fn assert_every_frame_is_chained_and_signed(root: &Path) -> Vec<TransactionFramePayloadV1> {
        let payloads = all_frame_payloads(root);
        let mut previous: BTreeMap<ObjectId, ObjectId> = BTreeMap::new();
        for payload in &payloads {
            let signed = &payload.committed;
            let digest = SignedCommittedTransactionV1::signing_digest(
                &signed.transaction,
                signed.source_key_epoch,
                &signed.durability_result,
            )
            .expect("signing digest");
            assert_eq!(
                signed.source_signature,
                TestSigner::expected_signature(&ObjectId(digest)),
                "repo_sequence {} carries a signature over a message the signer never signed",
                signed.transaction.repo_sequence
            );
            let repo = signed.transaction.repo_id;
            let expected = previous.get(&repo).copied().unwrap_or(ObjectId([0u8; 32]));
            assert_eq!(
                signed.transaction.previous_event_digest, expected,
                "repo_sequence {} is chained to an event that is not its predecessor",
                signed.transaction.repo_sequence
            );
            previous.insert(
                repo,
                signed.transaction.event_digest().expect("event digest"),
            );
        }
        payloads
    }

    /// P1-1. The committed event's `actor` is the evidence's principal, never
    /// the destination instance's signing key.
    ///
    /// The two are deliberately different values in this file. Under the defect
    /// this test exists for, `actor` was `TestSigner::public_key()`, the frame
    /// signed and fenced and published, and the first thing to notice was a
    /// mirror on another instance running `validate_mirror_application` against
    /// a transaction that could no longer be withdrawn.
    #[test]
    fn the_committed_event_takes_its_actor_from_the_evidence_not_from_the_signer() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x31; 32]);
        {
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("commit");
        }
        drop(StoreEngine::open(options(&serial, temporary.path(), 1)).expect("reopen"));

        let signed = only_frame_payload(temporary.path()).committed;
        assert_eq!(
            signed.transaction.actor,
            evidence().actor(),
            "the committed event restates the evidence's actor"
        );
        assert_eq!(signed.transaction.actor, EVIDENCE_ACTOR);
        assert_ne!(
            signed.transaction.actor,
            TestSigner::default().public_key(),
            "the destination signer's key is not the actor, and this store's two values \
             differ so that substituting one for the other is visible"
        );
    }

    /// Configured per-transaction ceilings, asserted through `submit` — the
    /// entry point a consumer calls — rather than through the codec maxima that
    /// happen to sit further down.
    #[test]
    fn configured_per_transaction_ceilings_are_enforced_at_submit() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x32; 32]);
        let mut configured = options(&serial, temporary.path(), 1);
        configured.max_objects_per_transaction = 1;
        configured.max_refs_per_transaction = 1;
        let engine = StoreEngine::open(configured).expect("open");
        block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

        let authority = genesis_object().id;
        let two_objects = ValidatedTransaction::builder(PrivilegedConstruction::internal())
            .namespace(namespace)
            .operation(OperationId([2; 16]), ObjectId([2; 32]), deadline())
            .objects(vec![
                StagedObject {
                    id: ObjectId([0xb1; 32]),
                    object_type: ObjectType::Blob,
                    raw: vec![1; 8],
                },
                StagedObject {
                    id: ObjectId([0xb2; 32]),
                    object_type: ObjectType::Blob,
                    raw: vec![2; 8],
                },
            ])
            .refs(Vec::new())
            .authority(Some(authority), Some(authority))
            .evidence(evidence())
            .build()
            .expect("a well formed but oversized transaction");
        match block_on(engine.submit(two_objects)) {
            Err(StoreError::LimitExceeded {
                limit,
                observed,
                allowed,
            }) => {
                assert_eq!(limit, "max_objects_per_transaction");
                assert_eq!((observed, allowed), (2, 1));
            }
            other => panic!("the configured object ceiling must refuse, got {other:?}"),
        }

        let two_refs = ValidatedTransaction::builder(PrivilegedConstruction::internal())
            .namespace(namespace)
            .operation(OperationId([3; 16]), ObjectId([3; 32]), deadline())
            .objects(vec![StagedObject {
                id: ObjectId([0xb3; 32]),
                object_type: ObjectType::Blob,
                raw: vec![3; 8],
            }])
            .refs(vec![
                set_branch("main", None, ObjectId([0xb3; 32])),
                set_branch("other", None, ObjectId([0xb3; 32])),
            ])
            .authority(Some(authority), Some(authority))
            .evidence(evidence())
            .build()
            .expect("a well formed but over-referenced transaction");
        match block_on(engine.submit(two_refs)) {
            Err(StoreError::LimitExceeded {
                limit,
                observed,
                allowed,
            }) => {
                assert_eq!(limit, "max_refs_per_transaction");
                assert_eq!((observed, allowed), (2, 1));
            }
            other => panic!("the configured ref ceiling must refuse, got {other:?}"),
        }

        // Neither refusal reserved anything, and the shard still commits.
        for operation in [2u8, 3] {
            assert_eq!(
                engine
                    .transaction_status(namespace, OperationId([operation; 16]))
                    .expect("status"),
                TransactionStatus::Unknown
            );
        }
        block_on(engine.submit(push_transaction(namespace, 4, 0xb4, None))).expect("push");
    }

    /// Status occupancy is the size of the root that was just published, not of
    /// the one it replaced.
    ///
    /// Recording the previous root makes occupancy lag every insertion and
    /// every removal by one publication — wrong in exactly the direction that
    /// hides an approach to `max_status_entries`, since the reading is always
    /// one behind on the way up and never returns to zero on the way down.
    #[test]
    fn status_occupancy_reports_the_root_that_was_published() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x33; 32]);
        let engine = open(&serial, temporary.path(), 1);
        assert_eq!(engine.operation_status_metrics().occupancy, 0);

        block_on(engine.submit(create_transaction(namespace, 1))).expect("create");
        assert_eq!(
            engine.operation_status_metrics().occupancy,
            0,
            "a published group removes its status entries, and the metric must say so"
        );
        assert_eq!(engine.operation_status_metrics().rejections, 0);

        block_on(engine.submit(push_transaction(namespace, 2, 0xc1, None))).expect("push");
        assert_eq!(engine.operation_status_metrics().occupancy, 0);
    }

    /// Deliverable 6's concurrent-publication case, and the first test in this
    /// package to submit to more than one shard.
    ///
    /// Two shards publish into one `ArcSwap<CommittedRoot>`, so the losing CAS
    /// must reload and merge against the newer root. Charter item 7: the retry
    /// is counted rather than asserted to have happened, and the no-lost-update
    /// property is checked against every receipt from both shards.
    #[test]
    fn concurrent_publication_from_two_shards_re_merges_and_never_loses_an_update() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let mut configured = options(&serial, temporary.path(), 2);
        configured.max_group_transactions = 2;
        configured.max_group_idle = Duration::from_millis(20);
        let engine = StoreEngine::open(configured).expect("open");

        // Two namespaces that route to different shards, found rather than
        // assumed: the routing function is the authority on the mapping.
        let mut namespaces: Vec<NamespaceId> = Vec::new();
        for byte in 0u8..=255 {
            let candidate = NamespaceId([byte; 32]);
            let shard = StoreOptions::shard_of(&candidate, 2);
            if namespaces.len() == usize::from(shard) {
                namespaces.push(candidate);
            }
            if namespaces.len() == 2 {
                break;
            }
        }
        assert_eq!(namespaces.len(), 2, "both shards must be reachable");

        const ROUNDS: u8 = 24;
        std::thread::scope(|scope| {
            let handles: Vec<_> = namespaces
                .iter()
                .enumerate()
                .map(|(lane, namespace)| {
                    let namespace = *namespace;
                    let engine = &engine;
                    let base = 1 + (lane as u8) * (ROUNDS + 1);
                    scope.spawn(move || {
                        block_on(engine.submit(create_transaction(namespace, base)))
                            .expect("create");
                        for index in 0..ROUNDS {
                            block_on(engine.submit(push_transaction(
                                namespace,
                                base + 1 + index,
                                index,
                                None,
                            )))
                            .expect("push");
                        }
                    })
                })
                .collect();
            for handle in handles {
                handle.join().expect("no writer panics");
            }
        });

        // No lost update: every operation from both lanes is in the one root,
        // and each repository's sequence counted every one of its own.
        let root = engine.committed_root();
        for (lane, namespace) in namespaces.iter().enumerate() {
            let base = 1 + (lane as u8) * (ROUNDS + 1);
            for index in 0..=ROUNDS {
                let key = OperationKey::new(*namespace, OperationId([base + index; 16]));
                assert!(
                    root.terminal_status(&key).is_some(),
                    "lane {lane} operation {index} is missing from the merged root"
                );
            }
            assert_eq!(
                root.repo(namespace).expect("bound").repo_sequence,
                u64::from(ROUNDS)
            );
        }
        assert_eq!(root.retained_generations().len(), 2);
    }

    /// Deliverable 6's re-merge, made deterministic.
    ///
    /// A competing root is published between the load and the compare-and-swap
    /// of the real `publish_subtree` loop, so the CAS provably fails exactly
    /// once. What must survive is both sides: the receipt this writer is
    /// publishing *and* the entry the competing publisher added. A lost update
    /// here is a re-merge against the stale root, which the previous test —
    /// two shards racing — can only ever catch by luck.
    ///
    /// The sibling test above submits to two shards concurrently and asserts no
    /// lost update; it cannot assert that any CAS contended, because whether it
    /// does depends on scheduling. This one owns that claim.
    #[test]
    fn a_contended_root_cas_re_merges_against_the_newer_root() {
        let probe_serial = probe::serial();
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x71; 32]);
        // The competing subtree names the shard this namespace does *not*
        // route to, so it never disturbs the sequence bookkeeping of the shard
        // under test. Derived from the routing function rather than assumed.
        let publishing_shard = StoreOptions::shard_of(&namespace, 2);
        let other_shard = 1 - publishing_shard;
        // A marker only the competing publisher writes. If the writer re-merges
        // against the root it loaded rather than the newer one, this is gone.
        let marker = OperationKey::new(NamespaceId([0x72; 32]), OperationId([0x72; 16]));
        let competing = Arc::new(ShardSubtree::new(
            other_shard,
            0,
            Arc::new(IndexDelta::from_options(&options(
                &serial,
                temporary.path(),
                2,
            ))),
            None,
            Vector::new(),
            RepoMap::new(),
            {
                let mut statuses = TerminalStatusMap::new();
                statuses.insert(
                    marker,
                    TerminalStatusEntry::Committed(RetainedReceipt {
                        operation_digest: ObjectId([0x72; 32]),
                        receipt: CommitReceipt {
                            operation_id: marker.operation_id,
                            repo_sequence: 0,
                            current_authority: ObjectId([0; 32]),
                            refs: Vec::new(),
                            objects_new: 0,
                        },
                        shard_sequence: 0,
                        retry_until_micros: deadline(),
                        first_visible_at_micros: now_micros(),
                        receipt_visible_until_micros: deadline(),
                    }),
                );
                statuses
            },
            GenerationMap::new(),
        ));

        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let armed = Arc::clone(&fired);
        // Filtered by root, because the hook is process-global and every other
        // test in this binary publishes through the same `publish_subtree`.
        // Without this, the one-shot perturbation is consumed by whichever
        // engine happens to publish first and this test observes no contention
        // at all — the Wave A lesson about one-shot global registries, one
        // layer up.
        let this_root = temporary.path().to_path_buf();
        probe::install_cas_contention(&probe_serial, move |shared| {
            if shared.options.root != this_root {
                return;
            }
            // Once: the second pass through the loop must find an uncontended
            // root, or the writer would spin forever.
            if armed.swap(true, AtomicOrdering::SeqCst) {
                return;
            }
            let current = shared.committed.load();
            shared.committed.store(Arc::new(current.merge(&competing)));
        });

        let engine = StoreEngine::open(options(&serial, temporary.path(), 2)).expect("open");
        let receipt = block_on(engine.submit(create_transaction(namespace, 1)))
            .expect("the contended publication still commits");

        assert_eq!(
            engine.shared.root_cas_retries.load(AtomicOrdering::Relaxed),
            1,
            "the committed-root CAS must have contended exactly once"
        );
        let root = engine.committed_root();
        assert!(
            root.terminal_status(&marker).is_some(),
            "the competing publisher's entry was lost: the re-merge used the stale root"
        );
        assert_eq!(
            root.terminal_status(&OperationKey::new(namespace, OperationId([1; 16])))
                .map(|entry| entry.transaction_status()),
            Some(TransactionStatus::Committed(receipt)),
            "this writer's own receipt was lost by the re-merge"
        );
    }

    // -----------------------------------------------------------------------
    // Scope 6.3 step 3: the pre-mark deadline recheck and its suffix repair
    // -----------------------------------------------------------------------

    /// Submit `members` pushes into one forming group, the one at `expiring`
    /// carrying a deadline that passes while the group waits for its idle
    /// bound, and report each submission's outcome in submission order.
    ///
    /// The group is closed by the idle delay and never by the transaction
    /// ceiling, which is what puts real time between sequencing and the mark:
    /// scope 6.3 step 3 exists precisely because signing latency and the idle
    /// wait sit between the two.
    fn group_with_one_expiring_member(
        engine: &StoreEngine,
        namespace: NamespaceId,
        first_operation: u8,
        members: u8,
        expiring: u8,
    ) -> Vec<Result<CommitReceipt, StoreError>> {
        type Outcomes = Vec<(u8, Result<CommitReceipt, StoreError>)>;
        let outcomes: Arc<Mutex<Outcomes>> = Arc::new(Mutex::new(Vec::new()));
        std::thread::scope(|scope| {
            for index in 0..members {
                let outcomes = Arc::clone(&outcomes);
                scope.spawn(move || {
                    // Staggered so the group forms in a known order.
                    std::thread::sleep(Duration::from_millis(60 * u64::from(index)));
                    let operation = first_operation + index;
                    let retry_until = if index == expiring {
                        now_micros() + 250_000
                    } else {
                        deadline()
                    };
                    let transaction =
                        ValidatedTransaction::builder(PrivilegedConstruction::internal())
                            .namespace(namespace)
                            .operation(
                                OperationId([operation; 16]),
                                ObjectId([operation; 32]),
                                retry_until,
                            )
                            .objects(vec![StagedObject {
                                id: ObjectId([operation; 32]),
                                object_type: ObjectType::Blob,
                                raw: vec![operation; 64],
                            }])
                            .refs(Vec::new())
                            .authority(Some(genesis_object().id), Some(genesis_object().id))
                            .evidence(evidence())
                            .build()
                            .expect("a complete push transaction");
                    let outcome = block_on(engine.submit(transaction));
                    outcomes.lock().expect("outcomes").push((index, outcome));
                });
            }
        });
        let mut collected = Arc::try_unwrap(outcomes)
            .map_err(|_| "outcomes outlived the scope")
            .expect("sole owner")
            .into_inner()
            .expect("outcomes");
        collected.sort_by_key(|(index, _)| *index);
        collected.into_iter().map(|(_, outcome)| outcome).collect()
    }

    /// Scope 6.3 step 3 at the first, middle, and last position of a forming
    /// group, each with the later members already sequenced and signed.
    ///
    /// The expired member appends nothing, and every retained member is
    /// re-sequenced, re-chained, re-signed, and left with no sequence gap.
    /// A repair that re-chained without re-signing, or that shifted sequences
    /// without re-chaining, produces a durable and correctly fenced frame
    /// carrying a signature that verifies against nothing — which is why the
    /// assertion is made against the bytes recovery read back, not against the
    /// receipts.
    #[test]
    fn a_member_that_crosses_its_deadline_before_the_mark_appends_nothing() {
        for expiring in 0u8..3 {
            let serial = writer_serial();
            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0x60 + expiring; 32]);
            let mut configured = options(&serial, temporary.path(), 1);
            // Never the transaction ceiling: the idle bound is what closes this
            // group, and it is long enough that the short deadline passes while
            // the group is still open.
            configured.max_group_transactions = 16;
            configured.max_group_idle = Duration::from_millis(900);
            let engine = StoreEngine::open(configured).expect("open");
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            let outcomes = group_with_one_expiring_member(&engine, namespace, 2, 3, expiring);
            let mut expected_repo_sequence = 1u64;
            for (index, outcome) in outcomes.iter().enumerate() {
                if index as u8 == expiring {
                    match outcome {
                        Err(StoreError::Conflict(reason)) => assert!(
                            reason.contains("passed its signed deadline"),
                            "position {expiring}: {reason}"
                        ),
                        other => panic!(
                            "position {expiring}: an expired member must be refused, \
                             got {other:?}"
                        ),
                    }
                    // Definitively absent: the reservation is released, so the
                    // operation reads back Unknown rather than Pending forever.
                    assert_eq!(
                        engine
                            .transaction_status(namespace, OperationId([2 + expiring; 16]))
                            .expect("status"),
                        TransactionStatus::Unknown,
                        "position {expiring}: an expired member holds no reservation"
                    );
                } else {
                    let receipt = outcome
                        .as_ref()
                        .unwrap_or_else(|e| panic!("position {expiring}: retained member {e:?}"));
                    assert_eq!(
                        receipt.repo_sequence, expected_repo_sequence,
                        "position {expiring}: the retained suffix left a repo_sequence gap"
                    );
                    expected_repo_sequence += 1;
                }
            }

            // The shard is not poisoned: nothing was appended for the dropped
            // member, so no sequence was consumed and no hole exists.
            block_on(engine.submit(push_transaction(namespace, 9, 0x9f, None)))
                .expect("the shard still admits mutation");
            drop(engine);

            let engine = StoreEngine::open(options(&serial, temporary.path(), 1)).expect("reopen");
            let payloads = assert_every_frame_is_chained_and_signed(temporary.path());
            assert_eq!(
                payloads.len(),
                4,
                "position {expiring}: one create, two retained members, one later push"
            );
            for (index, payload) in payloads.iter().enumerate() {
                assert_eq!(
                    payload.committed.transaction.repo_sequence, index as u64,
                    "position {expiring}: durable repo_sequence is not gapless"
                );
            }
            assert_eq!(
                engine
                    .transaction_status(namespace, OperationId([2 + expiring; 16]))
                    .expect("status"),
                TransactionStatus::Unknown,
                "position {expiring}: an expired member is absent after recovery too"
            );
        }
    }

    #[test]
    fn a_repository_create_binds_its_genesis_permanently() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x40; 32]);
        let engine = open(&serial, temporary.path(), 1);
        block_on(engine.submit(create_transaction(namespace, 1))).expect("the first create");

        match block_on(engine.submit(create_transaction(namespace, 2))) {
            Err(StoreError::Conflict(reason)) => {
                assert!(reason.contains("already bound to genesis"), "{reason}")
            }
            other => panic!("a second create must be refused, got {other:?}"),
        }
    }

    /// Phase 1 exit criterion "exact same-ref winner", asserted through
    /// `submit` rather than through the ref map it updates.
    #[test]
    fn exactly_one_writer_wins_a_contested_typed_ref() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x50; 32]);
        let engine = open(&serial, temporary.path(), 1);
        block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

        let first = block_on(engine.submit(push_transaction(
            namespace,
            2,
            0x60,
            Some(set_branch("main", None, ObjectId([0x60; 32]))),
        )))
        .expect("the first writer wins");
        assert_eq!(first.refs.len(), 1);

        // Same expected value, different new value: the loser must be a typed
        // conflict and must leave no partial state behind.
        match block_on(engine.submit(push_transaction(
            namespace,
            3,
            0x61,
            Some(set_branch("main", None, ObjectId([0x61; 32]))),
        ))) {
            Err(StoreError::Conflict(reason)) => {
                assert!(reason.contains("typed ref CAS"), "{reason}")
            }
            other => panic!("the loser must be a typed conflict, got {other:?}"),
        }

        let root = engine.committed_root();
        assert_eq!(
            root.repo(&namespace)
                .expect("bound")
                .refs
                .get(&RefTarget::Branch("main".into())),
            Some(&ObjectId([0x60; 32]))
        );
        assert!(
            root.index()
                .get(&IndexKey::new(namespace, ObjectId([0x61; 32])))
                .is_none(),
            "a refused transaction publishes none of its objects"
        );
        assert_eq!(
            engine
                .transaction_status(namespace, OperationId([3; 16]))
                .expect("status"),
            TransactionStatus::Unknown,
            "a definitively refused operation leaves no status entry behind"
        );
    }

    // -----------------------------------------------------------------------
    // Counters, not claims (charter item 7)
    // -----------------------------------------------------------------------

    /// Group formation is bounded by transactions, bytes, and idle delay —
    /// asserted against the sequencer that forms the groups, and counted in
    /// `DurabilityCounters.fdatasync`, which is the only witness that says how
    /// many fences actually reached the device.
    ///
    /// This is the Wave A `GroupBuilder` carry-forward: the bounds are now
    /// observed through the production caller rather than through unit tests
    /// over a type nothing calls.
    #[test]
    fn group_formation_bounds_are_observed_as_fences_on_the_device() {
        // (a) the transaction bound: eight concurrent submissions with a
        //     ceiling of four close exactly two groups.
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x70; 32]);
        let mut configured = options(&serial, temporary.path(), 1);
        configured.max_group_transactions = 4;
        // Long enough that the idle bound cannot be what closes these groups.
        configured.max_group_idle = Duration::from_secs(5);
        let engine = StoreEngine::open(configured).expect("open");

        // The create is alone in its group, so it is the idle bound that
        // closes it — case (c), and the reason this engine cannot use a
        // multi-second idle delay for the whole test.
        let before_create = engine.durability_counters(0).expect("counters").fdatasync;
        assert_eq!(before_create, 0, "opening a recovered shard fences nothing");

        let fences_after = commit_concurrently(&engine, namespace, 1, 8);
        assert_eq!(
            fences_after, 3,
            "one fence for the create's group and one for each of two full groups"
        );
        assert!(
            fences_after < 9,
            "nine transactions must not cost nine fences"
        );
    }

    #[test]
    fn a_group_is_also_closed_by_its_byte_ceiling() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x80; 32]);
        let mut configured = options(&serial, temporary.path(), 1);
        configured.max_group_transactions = 64;
        // One push frame is comfortably over 512 bytes once its evidence and
        // signed event are encoded, so the byte ceiling closes the group after
        // one transaction while the transaction ceiling is nowhere near.
        configured.max_group_bytes = 512;
        configured.max_group_idle = Duration::from_secs(5);
        let engine = StoreEngine::open(configured).expect("open");

        let fences = commit_concurrently(&engine, namespace, 1, 4);
        assert_eq!(
            fences, 5,
            "the byte ceiling admits one transaction per group, so five \
             transactions cost five fences"
        );
    }

    /// Submit a create for `namespace` and then `pushes` concurrent pushes,
    /// and report the shard's fence count once every one of them has resolved.
    fn commit_concurrently(
        engine: &StoreEngine,
        namespace: NamespaceId,
        first_operation: u8,
        pushes: u8,
    ) -> u64 {
        block_on(engine.submit(create_transaction(namespace, first_operation))).expect("create");

        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..pushes)
                .map(|index| {
                    let operation = first_operation + 1 + index;
                    scope.spawn(move || {
                        block_on(engine.submit(push_transaction(
                            namespace,
                            operation,
                            0x90 + index,
                            None,
                        )))
                    })
                })
                .collect();
            for handle in handles {
                handle.join().expect("no writer panics").expect("commit");
            }
        });

        engine.durability_counters(0).expect("counters").fdatasync
    }

    // -----------------------------------------------------------------------
    // Publication ordering (scope 6.3 steps 7 to 9)
    // -----------------------------------------------------------------------

    /// Step 8 is strictly after step 7.
    ///
    /// The probe fires between them on the real writer. At that instant the
    /// receipt must already be in the committed root and the status entry must
    /// still be present. Removing the entry before the CAS fails the second
    /// assertion; publishing after the removal fails the first. Nothing else
    /// in this file can distinguish the two orders deterministically, because
    /// from outside they differ only by a window.
    #[test]
    fn the_committed_root_is_published_before_the_status_entry_is_removed() {
        let probe_serial = probe::serial();
        let observations = Arc::new(Mutex::new(Vec::new()));
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0xa0; 32]);
        let recorded = Arc::clone(&observations);
        // Filtered by namespace: the hook is process-global and other tests
        // publish through it in parallel. Recording their groups would make
        // this test's count depend on the rest of the binary.
        probe::install(&probe_serial, move |shared, keys| {
            for key in keys.iter().filter(|key| key.namespace == namespace) {
                let committed = shared.committed.load().terminal_status(key).is_some();
                let still_resolving = matches!(
                    shared.status.load().get(key).map(|entry| entry.phase),
                    Some(crate::roots::StatusPhase::Resolving)
                );
                recorded
                    .lock()
                    .expect("probe mutex")
                    .push((*key, committed, still_resolving));
            }
        });

        let engine = open(&serial, temporary.path(), 1);
        block_on(engine.submit(create_transaction(namespace, 1))).expect("create");
        block_on(engine.submit(push_transaction(namespace, 2, 0xb0, None))).expect("push");

        let observations = observations.lock().expect("probe mutex").clone();
        assert_eq!(observations.len(), 2, "one observation per published group");
        for (key, committed, still_resolving) in observations {
            assert!(
                committed,
                "operation {} must be in the committed root before its status entry is removed",
                key.operation_id.to_hex()
            );
            assert!(
                still_resolving,
                "operation {} must still be Resolving at the instant its receipt becomes visible",
                key.operation_id.to_hex()
            );
        }
    }

    /// The same property from the outside, through the API a consumer calls.
    ///
    /// A reader spinning on `transaction_status` may legitimately see
    /// `Unknown` before the operation is reserved. What it may never see is
    /// `Unknown` *after* it has already seen the operation, because that is
    /// the manufactured-`Unknown` race step 8 exists to close.
    #[test]
    fn a_status_reader_never_regresses_to_unknown_once_an_operation_is_visible() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0xc0; 32]);
        let engine = open(&serial, temporary.path(), 1);
        block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader_stop = Arc::clone(&stop);
        std::thread::scope(|scope| {
            let observer = scope.spawn(|| {
                // Per operation, not per sweep: `Unknown` before an operation
                // is reserved is correct, and only a regression *after* it has
                // been seen is the manufactured `Unknown` step 8 closes.
                let mut seen = [false; 16];
                let mut regressions = 0u64;
                while !reader_stop.load(AtomicOrdering::Relaxed) {
                    for operation in 2u8..=17 {
                        let index = usize::from(operation) - 2;
                        let status = engine
                            .transaction_status(namespace, OperationId([operation; 16]))
                            .expect("status");
                        match status {
                            TransactionStatus::Unknown => {
                                if seen[index] {
                                    regressions += 1;
                                }
                            }
                            TransactionStatus::Committed(_)
                            | TransactionStatus::Pending { .. }
                            | TransactionStatus::Resolving { .. }
                            | TransactionStatus::Expired { .. } => seen[index] = true,
                        }
                    }
                }
                regressions
            });

            for operation in 2u8..=17 {
                block_on(engine.submit(push_transaction(namespace, operation, operation, None)))
                    .expect("push");
            }
            stop.store(true, AtomicOrdering::Relaxed);
            assert_eq!(
                observer.join().expect("observer"),
                0,
                "a committed operation may never read back as Unknown"
            );
        });
    }

    // -----------------------------------------------------------------------
    // Failpoints: the publication half of the matrix (scope 6.3, oracle rows)
    // -----------------------------------------------------------------------

    #[cfg(feature = "failpoints")]
    mod publication_failures {
        use levcs_protocol::oracle::{append_publication_expectation, ImmediateStatus};

        use super::*;
        use crate::failpoints::{arm, disarm};

        /// The frozen oracle's classification for a row, so each test below
        /// states which contract it is pinning rather than restating it.
        fn expectation(point: Failpoint) -> levcs_protocol::oracle::FailpointExpectation {
            append_publication_expectation(point.into())
        }

        /// Scope 6.3 step 9. The fence succeeded and the root published, so
        /// the transaction is committed even though no waiter will ever be
        /// woken: a hung request, never an absent transaction.
        #[test]
        fn a_lost_wake_leaves_a_committed_and_queryable_receipt() {
            let expectation = expectation(Failpoint::AfterRootCasBeforeWaiterWake);
            assert!(!expectation.shard_poisoned);
            assert!(expectation.acknowledgment_allowed);
            assert_eq!(expectation.immediate_status, ImmediateStatus::Committed);

            let serial = writer_serial();
            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0xd0; 32]);
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            arm(
                &serial,
                Failpoint::AfterRootCasBeforeWaiterWake,
                FailpointAction::Fail,
            );
            let hung = block_on_until(
                engine.submit(push_transaction(namespace, 2, 0xd1, None)),
                Duration::from_millis(750),
            );
            disarm(&serial);
            assert!(hung.is_none(), "the waiter is never woken");

            match engine
                .transaction_status(namespace, OperationId([2; 16]))
                .expect("status")
            {
                TransactionStatus::Committed(receipt) => {
                    assert_eq!(receipt.repo_sequence, 1);
                    assert_eq!(receipt.objects_new, 1);
                }
                other => panic!("a published transaction must stay queryable, got {other:?}"),
            }

            // The shard is not poisoned, so the next transaction commits.
            block_on(engine.submit(push_transaction(namespace, 3, 0xd2, None)))
                .expect("a later append is allowed");
        }

        /// Scope 6.3 step 10, same rule one step later.
        #[test]
        fn a_lost_response_leaves_a_committed_and_queryable_receipt() {
            let expectation = expectation(Failpoint::BeforeResponse);
            assert!(!expectation.shard_poisoned);
            assert!(expectation.acknowledgment_allowed);
            assert_eq!(expectation.immediate_status, ImmediateStatus::Committed);

            let serial = writer_serial();
            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0xe0; 32]);
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            arm(&serial, Failpoint::BeforeResponse, FailpointAction::Fail);
            let lost = block_on(engine.submit(push_transaction(namespace, 2, 0xe1, None)));
            disarm(&serial);
            assert!(matches!(lost, Err(StoreError::Io(_))));

            assert!(matches!(
                engine
                    .transaction_status(namespace, OperationId([2; 16]))
                    .expect("status"),
                TransactionStatus::Committed(_)
            ));
            block_on(engine.submit(push_transaction(namespace, 3, 0xe2, None)))
                .expect("a later append is allowed");
        }

        /// Scope 3.7: steps 4 to 8 are the poison window. A failure between
        /// the `Resolving` mark and the committed-root publication leaves the
        /// operation `Resolving` — never `Unknown`, and never a receipt — and
        /// the shard admits no further mutation.
        #[test]
        fn a_failure_inside_the_publication_window_poisons_and_stays_resolving() {
            let expectation = expectation(Failpoint::BeforeRootCas);
            assert!(expectation.shard_poisoned);
            assert!(!expectation.acknowledgment_allowed);
            assert!(!expectation.later_append_allowed_before_recovery);
            assert_eq!(expectation.immediate_status, ImmediateStatus::Resolving);

            let serial = writer_serial();
            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0xf0; 32]);
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            arm(&serial, Failpoint::BeforeRootCas, FailpointAction::Fail);
            let poisoned = block_on(engine.submit(push_transaction(namespace, 2, 0xf1, None)));
            disarm(&serial);
            assert!(matches!(poisoned, Err(StoreError::ShardPoisoned { .. })));

            match engine
                .transaction_status(namespace, OperationId([2; 16]))
                .expect("status")
            {
                TransactionStatus::Resolving {
                    shard_sequence,
                    operation_digest,
                    ..
                } => {
                    assert_eq!(shard_sequence, Some(1));
                    assert_eq!(operation_digest, ObjectId([2; 32]));
                }
                other => panic!("the group must remain Resolving, got {other:?}"),
            }

            assert!(matches!(
                block_on(engine.submit(push_transaction(namespace, 3, 0xf2, None))),
                Err(StoreError::ShardPoisoned { .. })
            ));
        }

        /// The `Panic` action on a publication-side row (scope 4-A3 condition
        /// (b)). The failpoint names a *location*; the driver chooses the
        /// *action*, and the two axes are independent.
        ///
        /// The property under test is not the panic — it is that a panicking
        /// writer thread still resolves every caller it owes an outcome to. A
        /// completion that unwound with the frame it belonged to would leave
        /// `submit` waiting forever, which from outside is indistinguishable
        /// from a store that hung.
        #[test]
        fn a_writer_panic_inside_the_window_resolves_its_callers_rather_than_hanging() {
            let serial = writer_serial();
            let expectation = expectation(Failpoint::DuringCommittedRootBuild);
            assert!(expectation.shard_poisoned);
            assert_eq!(expectation.immediate_status, ImmediateStatus::Resolving);

            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0x28; 32]);
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            arm(
                &serial,
                Failpoint::DuringCommittedRootBuild,
                FailpointAction::Panic,
            );
            let outcome = block_on_until(
                engine.submit(push_transaction(namespace, 2, 0x29, None)),
                Duration::from_secs(5),
            );
            disarm(&serial);
            match outcome {
                Some(Err(StoreError::ShardPoisoned { shard, .. })) => assert_eq!(shard, 0),
                other => panic!("a panicking writer must resolve its callers, got {other:?}"),
            }

            // The operation stays `Resolving`: step 8 never ran, and only
            // recovery may resolve it.
            assert!(matches!(
                engine
                    .transaction_status(namespace, OperationId([2; 16]))
                    .expect("status"),
                TransactionStatus::Resolving { .. }
            ));

            // The writer thread is gone, so the shard admits no further
            // mutation before a close and reopen through recovery.
            assert!(matches!(
                block_on(engine.submit(push_transaction(namespace, 3, 0x2a, None))),
                Err(StoreError::NotReady)
            ));
        }

        /// P1-5 case 1. A **panic** in scope 6.3 steps 1-3 is a pre-append
        /// failure, not a poisoning one.
        ///
        /// The single boundary catch treated every panic as a publication
        /// panic: the caller was told `ShardPoisoned` — which asserts the
        /// transaction may already be durable — and the reservation taken
        /// before sequencing was left behind, so the operation read back
        /// `Pending` forever for something that never reached the device.
        /// Nothing appended, so nothing can: the fate must match the phase.
        #[test]
        fn a_panic_before_the_mark_is_definitively_absent_and_does_not_poison() {
            let expectation = expectation(Failpoint::EvidenceHandoffFailure);
            assert!(!expectation.shard_poisoned);
            assert!(expectation.later_append_allowed_before_recovery);
            assert_eq!(
                expectation.immediate_status,
                ImmediateStatus::DefinitiveAbsent
            );

            let serial = writer_serial();
            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0x1b; 32]);
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            arm(
                &serial,
                Failpoint::EvidenceHandoffFailure,
                FailpointAction::Panic,
            );
            let refused = block_on_until(
                engine.submit(push_transaction(namespace, 2, 0x1c, None)),
                Duration::from_secs(5),
            );
            disarm(&serial);
            match refused {
                Some(Err(StoreError::Conflict(reason))) => assert!(
                    reason.contains("pre-append"),
                    "the refusal must say the transaction is absent, got {reason}"
                ),
                other => panic!(
                    "a pre-append panic must be a definitive refusal, never a poisoned \
                     shard or a hang, got {other:?}"
                ),
            }

            assert_eq!(
                engine
                    .transaction_status(namespace, OperationId([2; 16]))
                    .expect("status"),
                TransactionStatus::Unknown,
                "a pre-append panic releases the reservation it took"
            );
            assert_eq!(
                engine.operation_status_metrics().occupancy,
                0,
                "no status entry survives a pre-append panic"
            );

            // Steps 1-3 cannot poison, and a dead writer thread would make
            // `later_append_allowed_before_recovery` false whatever the error
            // said. The next transaction commits, contiguously.
            let later = block_on(engine.submit(push_transaction(namespace, 3, 0x1d, None)))
                .expect("a later append is allowed");
            assert_eq!(later.repo_sequence, 1);
        }

        /// P1-5 case 2. A request that overflows the open byte-bounded group is
        /// not a member of the group that publication is about to write.
        ///
        /// The old order added the new request to the group's bookkeeping and
        /// then published the *old* group, so a publication panic reported the
        /// trailing request as poisoned though it never appended, and left its
        /// reservation `Pending` with nothing to resolve it. It also made the
        /// trailing frame's `shard_sequence` a prediction about how many
        /// members the closing group would keep — which scope 6.3 step 3 can
        /// change.
        #[test]
        fn a_request_that_overflows_a_publishing_group_is_not_reported_as_its_member() {
            let serial = writer_serial();
            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0x1e; 32]);
            let mut configured = options(&serial, temporary.path(), 1);
            configured.max_group_transactions = 64;
            // Wide enough that one small frame leaves the group open, and
            // narrow enough that a small frame plus a large one overflows it.
            // Stated as two sizes rather than one measured constant so the
            // overflow does not depend on the exact framing overhead.
            configured.max_group_bytes = 8 * 1024;
            configured.max_group_idle = Duration::from_secs(5);
            let engine = StoreEngine::open(configured).expect("open");
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            let large = || {
                ValidatedTransaction::builder(PrivilegedConstruction::internal())
                    .namespace(namespace)
                    .operation(OperationId([3; 16]), ObjectId([3; 32]), deadline())
                    .objects(vec![StagedObject {
                        id: ObjectId([0x3f; 32]),
                        object_type: ObjectType::Blob,
                        raw: vec![0x3f; 32 * 1024],
                    }])
                    .refs(Vec::new())
                    .authority(Some(genesis_object().id), Some(genesis_object().id))
                    .evidence(evidence())
                    .build()
                    .expect("a complete push transaction")
            };

            // A panic and not a `Fail`: the old code released the trailing
            // request's reservation explicitly on the `Fail` path, so the leak
            // only appears when the publication unwinds and the single boundary
            // catch is the only thing left to resolve anyone.
            arm(
                &serial,
                Failpoint::AfterMarkedResolving,
                FailpointAction::Panic,
            );
            let (small, big) = std::thread::scope(|scope| {
                let small = scope.spawn(|| {
                    block_on_until(
                        engine.submit(push_transaction(namespace, 2, 0x2f, None)),
                        Duration::from_secs(10),
                    )
                });
                let big = scope.spawn(|| {
                    // Long enough that the small frame is already in the open
                    // group, short enough that the idle bound has not closed it.
                    std::thread::sleep(Duration::from_millis(300));
                    block_on_until(engine.submit(large()), Duration::from_secs(10))
                });
                (small.join().expect("small"), big.join().expect("big"))
            });
            disarm(&serial);

            assert!(
                matches!(small, Some(Err(StoreError::ShardPoisoned { .. }))),
                "the member that was marked Resolving is inside the poison window, got {small:?}"
            );
            match big {
                Some(Err(StoreError::Conflict(ref reason))) => assert!(
                    reason.contains("pre-append"),
                    "the trailing request never appended, so its refusal must say so: {reason}"
                ),
                ref other => panic!(
                    "a request that never joined the published group is pre-append, never \
                     poisoned, got {other:?}"
                ),
            }

            // The point of the test: the trailing request appended nothing and
            // holds nothing. Under the old order it was left `Pending` with no
            // owner, which no recovery resolves because recovery only ever sees
            // what reached the device.
            assert_eq!(
                engine
                    .transaction_status(namespace, OperationId([3; 16]))
                    .expect("status"),
                TransactionStatus::Unknown,
                "a request that never joined the published group leaves no reservation"
            );
            assert!(
                matches!(
                    engine
                        .transaction_status(namespace, OperationId([2; 16]))
                        .expect("status"),
                    TransactionStatus::Resolving { .. }
                ),
                "the group that was marked Resolving stays Resolving"
            );
            assert_eq!(
                engine.operation_status_metrics().occupancy,
                1,
                "exactly one operation — the one inside the poison window — is retained"
            );
        }

        /// P1-5 case 3. Scope 6.3 steps 9 and 10 cannot poison, so a panic
        /// there resolves every caller with the receipt it is owed and leaves
        /// the writer running.
        ///
        /// The fence succeeded and the root published: the transaction is
        /// committed and unwithdrawable. The old boundary catch unwound after
        /// the waiters had been drained out of writer-owned storage, so it
        /// could not reach them at all, and it killed the writer — which makes
        /// `later_append_allowed_before_recovery` false for a row the frozen
        /// oracle marks `shard_poisoned: false`.
        #[test]
        fn a_panic_after_publication_still_hands_back_the_receipt_and_keeps_the_writer() {
            let expectation = expectation(Failpoint::AfterRootCasBeforeWaiterWake);
            assert!(!expectation.shard_poisoned);
            assert!(expectation.acknowledgment_allowed);
            assert!(expectation.later_append_allowed_before_recovery);
            assert_eq!(expectation.immediate_status, ImmediateStatus::Committed);

            let serial = writer_serial();
            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0x1f; 32]);
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            arm(
                &serial,
                Failpoint::AfterRootCasBeforeWaiterWake,
                FailpointAction::Panic,
            );
            let outcome = block_on_until(
                engine.submit(push_transaction(namespace, 2, 0x2b, None)),
                Duration::from_secs(5),
            );
            disarm(&serial);
            match outcome {
                Some(Ok(receipt)) => assert_eq!(receipt.repo_sequence, 1),
                other => panic!(
                    "a published transaction is committed; steps 9-10 may not turn it into \
                     anything else, got {other:?}"
                ),
            }

            assert!(matches!(
                engine
                    .transaction_status(namespace, OperationId([2; 16]))
                    .expect("status"),
                TransactionStatus::Committed(_)
            ));
            let later = block_on(engine.submit(push_transaction(namespace, 3, 0x2c, None)))
                .expect("the writer survives a non-poisoning panic");
            assert_eq!(later.repo_sequence, 2);
        }

        /// Scope 6.3 step 2, as reclassified by contract review 2026-07-26-A:
        /// definitively absent, shard not poisoned, later append allowed. A
        /// routine `SignerError::Unavailable` must not take the shard down.
        #[test]
        fn an_evidence_handoff_failure_is_definitively_absent() {
            let expectation = expectation(Failpoint::EvidenceHandoffFailure);
            assert!(!expectation.shard_poisoned);
            assert!(!expectation.acknowledgment_allowed);
            assert!(expectation.later_append_allowed_before_recovery);
            assert_eq!(
                expectation.immediate_status,
                ImmediateStatus::DefinitiveAbsent
            );

            let serial = writer_serial();
            let temporary = tempfile::tempdir().expect("tempdir");
            let namespace = NamespaceId([0x18; 32]);
            let engine = open(&serial, temporary.path(), 1);
            block_on(engine.submit(create_transaction(namespace, 1))).expect("create");

            arm(
                &serial,
                Failpoint::EvidenceHandoffFailure,
                FailpointAction::Fail,
            );
            let refused = block_on(engine.submit(push_transaction(namespace, 2, 0x19, None)));
            disarm(&serial);
            assert!(matches!(
                refused,
                Err(StoreError::Signer(SignerError::Unavailable))
            ));

            assert_eq!(
                engine
                    .transaction_status(namespace, OperationId([2; 16]))
                    .expect("status"),
                TransactionStatus::Unknown,
                "a definitively absent operation releases its reservation"
            );

            // Not poisoned, and no sequence was consumed: the next append is
            // contiguous with the create rather than leaving a hole.
            let later = block_on(engine.submit(push_transaction(namespace, 3, 0x1a, None)))
                .expect("a later append is allowed");
            assert_eq!(later.repo_sequence, 1);
        }
    }
}

// ---------------------------------------------------------------------------
// Index maintenance (scope 3.6, deliverable 1)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod index_maintenance_tests {
    use std::future::Future;
    use std::path::Path;
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::Duration;

    use super::tests::*;
    use super::*;
    use crate::index::IndexKey;
    use crate::segment::{index_run_filename, read_current, read_manifest, RootLayout};
    use crate::{PrivilegedConstruction, StagedObject};

    /// A root whose index ceilings make sealing reachable in a few groups.
    ///
    /// `max_active_index_entries` is the lever the acceptance point names:
    /// crossing it is `DeltaPressure::SealRequired`. One object per transaction
    /// means one entry per group, so the ceiling is also the layer count that
    /// crosses it.
    fn sealing_options(serial: &WriterSerial, root: &Path, entries: u64) -> StoreOptions {
        let mut options = options(serial, root, 1);
        options.max_active_index_entries = entries;
        // Sequential submits must each close their own group, or "three groups"
        // is one group of three and no layer accumulates.
        options.max_group_transactions = 1;
        options
    }

    fn shard_paths(root: &Path, shard: u16) -> crate::segment::ShardPaths {
        RootLayout::new(root).shard(shard)
    }

    /// The checkpoint rows the manifest `CURRENT` names — the only list that
    /// makes a checkpoint on the device authoritative rather than residue.
    /// The checkpoint on the device at one sequence, read back through the
    /// reader recovery uses.
    #[cfg(feature = "failpoints")]
    fn load_checkpoint_at(root: &Path, shard: u16, sequence: u64) -> crate::checkpoint::Checkpoint {
        let directory = shard_paths(root, shard).checkpoints();
        let root_uuid = segment::read_format(&RootLayout::new(root))
            .expect("FORMAT")
            .root_uuid;
        match crate::checkpoint::load_newest_valid(&directory, &root_uuid, shard, 8)
            .expect("load the newest valid checkpoint")
        {
            crate::checkpoint::CheckpointLoad::Loaded {
                checkpoint, path, ..
            } => {
                assert_eq!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some(format!("{sequence}.checkpoint").as_str()),
                    "the newest valid checkpoint is not the one under test"
                );
                *checkpoint
            }
            other => panic!("expected a loadable checkpoint at {sequence}, got {other:?}"),
        }
    }

    #[cfg(feature = "failpoints")]
    fn manifest_checkpoints(root: &Path, shard: u16) -> Vec<(u64, String)> {
        let paths = shard_paths(root, shard);
        let root_uuid = segment::read_format(&RootLayout::new(root))
            .expect("FORMAT")
            .root_uuid;
        let Some(pointer) = read_current(&paths, &root_uuid).expect("read CURRENT") else {
            return Vec::new();
        };
        read_manifest(&paths, pointer.generation, &root_uuid)
            .expect("read the current manifest")
            .checkpoints
    }

    /// Every index run the manifest `CURRENT` names, which is the only list
    /// that makes a run authoritative.
    fn manifest_runs(root: &Path, shard: u16, root_uuid: [u8; 16]) -> Vec<String> {
        let paths = shard_paths(root, shard);
        let pointer = read_current(&paths, &root_uuid)
            .expect("read CURRENT")
            .expect("a root that has been opened has a CURRENT");
        read_manifest(&paths, pointer.generation, &root_uuid)
            .expect("read the current manifest")
            .index_runs
            .into_iter()
            .map(|(_, name)| name)
            .collect()
    }

    fn root_uuid_of(root: &Path) -> [u8; 16] {
        crate::segment::read_format(&RootLayout::new(root))
            .expect("FORMAT")
            .root_uuid
    }

    /// A push carrying two objects, for the projection tests.
    fn two_object_push(namespace: NamespaceId, blob: u8) -> ValidatedTransaction {
        let authority = genesis_object().id;
        ValidatedTransaction::builder(PrivilegedConstruction::internal())
            .namespace(namespace)
            .operation(OperationId([blob; 16]), ObjectId([blob; 32]), deadline())
            .objects(vec![
                StagedObject {
                    id: ObjectId([blob; 32]),
                    object_type: ObjectType::Blob,
                    raw: vec![blob; 64],
                },
                StagedObject {
                    id: ObjectId([blob.wrapping_add(1); 32]),
                    object_type: ObjectType::Blob,
                    raw: vec![blob.wrapping_add(1); 64],
                },
            ])
            .refs(Vec::new())
            .authority(Some(authority), Some(authority))
            .evidence(evidence())
            .build()
            .expect("a two-object push")
    }

    /// Commit `count` single-object pushes, each in its own group.
    fn push_groups(
        engine: &StoreEngine,
        namespace: NamespaceId,
        first: u8,
        count: u8,
    ) -> Vec<ObjectId> {
        let mut objects = Vec::new();
        for step in 0..count {
            let blob = first + step;
            block_on(engine.submit(push_transaction(namespace, blob, blob, None)))
                .unwrap_or_else(|error| panic!("push {blob} commits: {error:?}"));
            objects.push(ObjectId([blob; 32]));
        }
        objects
    }

    /// Drive two submissions with both in flight.
    ///
    /// The first is polled once before the second starts, which is what puts it
    /// in the writer's open group while the second is being admitted. Then both
    /// are polled to completion — the first cannot finish until the group
    /// publishes, so waiting on it alone would deadlock against a group the
    /// second submission is meant to be judged against.
    fn submit_together<A, B>(first: A, second: B) -> (A::Output, B::Output)
    where
        A: Future,
        B: Future,
    {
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
        let mut first = std::pin::pin!(first);
        let mut second = std::pin::pin!(second);
        let (mut first_out, mut second_out) = (None, None);

        // The order matters: the first submission must reach the writer before
        // the second is polled at all.
        if let Poll::Ready(output) = first.as_mut().poll(&mut context) {
            first_out = Some(output);
        }

        let start = std::time::Instant::now();
        loop {
            if second_out.is_none() {
                if let Poll::Ready(output) = second.as_mut().poll(&mut context) {
                    second_out = Some(output);
                }
            }
            if first_out.is_none() {
                if let Poll::Ready(output) = first.as_mut().poll(&mut context) {
                    first_out = Some(output);
                }
            }
            match (first_out.take(), second_out.take()) {
                (Some(first), Some(second)) => return (first, second),
                (first, second) => {
                    first_out = first;
                    second_out = second;
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "neither submission completed within the test deadline"
            );
            std::thread::park_timeout(Duration::from_millis(5));
        }
    }

    /// Two namespaces that route to different shards of a four-shard root.
    fn two_shards() -> Vec<(u16, NamespaceId)> {
        let mut namespaces = Vec::new();
        for byte in 0u8..64 {
            let candidate = NamespaceId([byte; 32]);
            let shard = StoreOptions::shard_of(&candidate, 4);
            if !namespaces.iter().any(|(s, _)| *s == shard) {
                namespaces.push((shard, candidate));
            }
            if namespaces.len() == 2 {
                break;
            }
        }
        namespaces
    }

    /// The acceptance point, and the discard it pays for.
    ///
    /// Three groups leave three layers at a ceiling of three. The fourth
    /// submission is admitted only after the seal — and is then refused by the
    /// replay ceiling, which a seal cannot relieve while every frame is still in
    /// `active/`.
    #[test]
    fn crossing_seal_required_seals_before_admitting_more_work() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 3))
            .expect("open a fresh root");
        let namespace = NamespaceId([0x41; 32]);
        block_on(engine.submit(create_transaction(namespace, 1))).expect("create");
        push_groups(&engine, namespace, 0x60, 2);

        let before = engine.index_maintenance();
        assert_eq!(
            (before.sealed_runs, before.unsealed_delta_layers),
            (0, 3),
            "three groups must leave three unsealed layers and no run"
        );

        let refused = block_on(engine.submit(push_transaction(namespace, 0x70, 0x70, None)))
            .expect_err("the shard is at the ceiling a reopen would have to rebuild");
        assert!(
            matches!(
                refused,
                StoreError::LimitExceeded {
                    limit: "max_active_index_entries",
                    ..
                }
            ),
            "expected the replay ceiling, got {refused:?}"
        );

        let after = engine.index_maintenance();
        assert_eq!(
            (after.sealed_runs, after.unsealed_delta_layers),
            (1, 0),
            "the seal must publish one run and discard exactly the three layers it covered"
        );
        assert_eq!(
            manifest_runs(temporary.path(), 0, root_uuid_of(temporary.path())),
            vec![index_run_filename(1)],
            "the run must be named by the current manifest"
        );
    }

    /// Sealing is only correct if the run answers what the layers answered.
    #[test]
    fn a_sealed_run_answers_every_covered_object_before_and_after_reopen() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x42; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };
        let mut covered = vec![genesis_object().id];
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            covered.extend(push_groups(&engine, namespace, 0x80, 2));
            // Three layers cross the fan-out ceiling, so this submission seals.
            block_on(engine.submit(push_transaction(namespace, 0x88, 0x88, None)))
                .expect("the group after the seal commits");
            assert_eq!(engine.index_maintenance().sealed_runs, 1, "the seal ran");

            let root = engine.committed_root();
            for object in &covered {
                let key = IndexKey::new(namespace, *object);
                // Without this the lookup below would pass on a store that
                // sealed nothing: a delta layer still holding the key answers
                // it, and the run is never consulted.
                assert!(
                    root.index()
                        .delta_layers()
                        .iter()
                        .all(|layer| layer.delta.get(&key).is_none()),
                    "{} is still answered by a delta layer, so this asserts nothing about the run",
                    object.to_hex()
                );
                let location = root
                    .index()
                    .get(&key)
                    .unwrap_or_else(|| panic!("{} is not in the sealed run", object.to_hex()));
                assert!(
                    root.object_source(0, location.segment_generation)
                        .expect("resolve")
                        .is_some(),
                    "the run's location must resolve to a file the root still pins"
                );
            }
        }

        let engine = StoreEngine::open(configure()).expect("reopen through production recovery");
        assert_eq!(
            engine.index_maintenance().sealed_runs,
            1,
            "a manifest-published run must be recovered"
        );
        let root = engine.committed_root();
        for object in &covered {
            assert!(
                root.index()
                    .get(&IndexKey::new(namespace, *object))
                    .is_some(),
                "{} did not survive the reopen",
                object.to_hex()
            );
        }
    }

    /// Nothing in the store removes a sealed run except compaction, so a
    /// workload that seals more runs than `max_open_index_runs` is only
    /// admissible if approaching the ceiling merges sealed runs instead of
    /// refusing. Every bound asserted here is the recovery-enforced one — a
    /// final manifest with more rows than the ceiling is a store that opens
    /// once — which is why the reopen at the end is part of the assertion.
    #[test]
    fn crossing_the_open_run_ceiling_compacts_instead_of_refusing() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x51; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };
        let mut covered = vec![genesis_object().id];
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            // Every third push crosses the fan-out ceiling and seals one more
            // run. Fifteen pushes are five seals' worth against a ceiling of
            // three: without compaction the fourth seal refuses with
            // `max_open_index_runs` and the push that triggered it fails.
            for round in 0u8..5 {
                covered.extend(push_groups(&engine, namespace, 0x60 + round * 3, 3));
            }

            // Manifest generations advance once per installed run and once per
            // retirement and never regress, so the pointer is the count the
            // reclamation sweep cannot erase: five fan-out seals alone reach
            // five, and anything past seven proves compaction both installed
            // and retired. Counting files stopped being vitality the moment
            // retired files began to be reclaimed.
            let pointer = read_current(
                &shard_paths(temporary.path(), 0),
                &root_uuid_of(temporary.path()),
            )
            .expect("read CURRENT")
            .expect("a sealed store has a CURRENT");
            assert!(
                pointer.generation >= 7,
                "manifest generation {} says the ceiling was never approached and this \
                 test asserts nothing",
                pointer.generation
            );
            assert!(
                engine.index_maintenance().sealed_runs <= 3,
                "compaction must keep the open-run count within the ceiling, found {}",
                engine.index_maintenance().sealed_runs
            );
            let rows = manifest_runs(temporary.path(), 0, root_uuid_of(temporary.path()));
            assert!(
                rows.len() <= 3,
                "the manifest names {} rows, more than recovery would accept",
                rows.len()
            );
            // Advance the replay horizon past every frame above, so the reopen
            // below cannot answer from replayed delta layers and the merged
            // run is the only index most of these objects have.
            drop(engine.checkpoint().expect("checkpoint"));
        }

        let engine = StoreEngine::open(configure()).expect("reopen through production recovery");
        let root = engine.committed_root();
        for object in &covered {
            let key = IndexKey::new(namespace, *object);
            assert!(
                root.index()
                    .delta_layers()
                    .iter()
                    .all(|layer| layer.delta.get(&key).is_none()),
                "{} is answered by a replayed delta layer, so this asserts nothing about \
                 the merged run",
                object.to_hex()
            );
            let location = root
                .index()
                .get(&key)
                .unwrap_or_else(|| panic!("{} is not answered by any sealed run", object.to_hex()));
            assert!(
                root.object_source(0, location.segment_generation)
                    .expect("resolve")
                    .is_some(),
                "{} must resolve to a file the recovered root still pins",
                object.to_hex()
            );
        }
    }

    /// One sealed run built in memory, for merge tests that need exact
    /// locations rather than whatever a live engine assigned.
    fn run_of(
        uuid: [u8; 16],
        generation: u64,
        entries: &[(NamespaceId, ObjectId, IndexLocation)],
    ) -> Arc<IndexRun> {
        let mut delta = IndexDelta::new(u64::MAX, u64::MAX);
        for (namespace, object, location) in entries {
            delta
                .insert(IndexKey::new(*namespace, *object), *location)
                .expect("insert");
        }
        Arc::new(
            IndexRun::from_vec(
                IndexRunBuilder::new(uuid, generation, generation)
                    .build(&delta)
                    .expect("encode"),
                &uuid,
            )
            .expect("reopen from bytes"),
        )
    }

    fn location_at(generation: u64, offset: u64, sequence: u64) -> IndexLocation {
        IndexLocation {
            segment_generation: generation,
            frame_offset: offset,
            frame_len: 8,
            object_type: ObjectType::Blob as u8,
            shard_sequence: sequence,
        }
    }

    /// The merge is only correct if it answers exactly what the source stack
    /// answered: every key present, and a key several sources carry answered
    /// by the newest — `LayeredObjectIndex::lookup`'s first-hit-wins rule.
    #[test]
    fn merging_sealed_runs_preserves_entries_and_newest_wins() {
        let uuid = [0x21; 16];
        let namespace = NamespaceId([0x52; 32]);
        let rewritten = ObjectId([0xA0; 32]);
        let only_new = ObjectId([0xA1; 32]);
        let only_old = ObjectId([0xA2; 32]);
        let newest_location = location_at(2, 4096, 9);
        let stale_location = location_at(1, 512, 3);
        let newer = run_of(
            uuid,
            2,
            &[
                (namespace, rewritten, newest_location),
                (namespace, only_new, location_at(2, 8192, 8)),
            ],
        );
        let older = run_of(
            uuid,
            1,
            &[
                (namespace, rewritten, stale_location),
                (namespace, only_old, location_at(1, 1024, 2)),
            ],
        );

        let merged = merge_index_runs_newest_wins(&[newer, older]).expect("merge");
        assert_eq!(merged.len(), 3, "every distinct key must survive the merge");
        assert_eq!(
            merged.get(&IndexKey::new(namespace, rewritten)),
            Some(newest_location),
            "a rewritten object must answer from the newest source, as the stack did"
        );
        assert_eq!(
            merged.get(&IndexKey::new(namespace, only_new)),
            Some(location_at(2, 8192, 8))
        );
        assert_eq!(
            merged.get(&IndexKey::new(namespace, only_old)),
            Some(location_at(1, 1024, 2))
        );
    }

    /// Journal runs are manifest rows this writer owns; band runs are
    /// staging-owned artifacts recovery re-derives. A merge across that line
    /// must refuse, never resolve.
    #[test]
    fn a_merge_crossing_the_projection_band_is_refused() {
        let uuid = [0x22; 16];
        let namespace = NamespaceId([0x53; 32]);
        let journal = run_of(
            uuid,
            1,
            &[(namespace, ObjectId([0xB0; 32]), location_at(1, 512, 1))],
        );
        let band = run_of(
            uuid,
            2,
            &[(
                namespace,
                ObjectId([0xB1; 32]),
                location_at(crate::staging::PROJECTION_GENERATION_BAND | (7 << 24), 0, 2),
            )],
        );

        let error = merge_index_runs_newest_wins(&[band, journal])
            .expect_err("a cross-domain merge must be refused");
        let StoreError::Corruption(message) = error else {
            panic!("expected a Corruption refusal, got {error:?}")
        };
        assert!(
            message.contains("projection generation band"),
            "the refusal must name the band it would have crossed: {message}"
        );
    }

    /// One candidate row as the planner would build it, from an in-memory run.
    fn candidate_of(
        uuid: [u8; 16],
        namespace: NamespaceId,
        generation: u64,
        location: IndexLocation,
    ) -> CompactionSource {
        CompactionSource {
            row_generation: generation,
            filename: index_run_filename(generation),
            run: run_of(
                uuid,
                generation,
                &[(namespace, ObjectId([generation as u8; 32]), location)],
            ),
        }
    }

    /// Two groups the encoder cannot bridge and one install of budget: the
    /// newest pair must be the one taken. A merged run answers above every
    /// remaining row, so promoting the older pair would put its stale answers
    /// above rows it never merged.
    #[test]
    fn selection_prefers_the_newest_group_under_budget() {
        let uuid = [0x23; 16];
        let namespace = NamespaceId([0x55; 32]);
        // A segment-generation gap the 16-bit section span cannot bridge sits
        // between the two pairs, so partitioning must split there.
        let far = 70_000;
        let candidates = [
            candidate_of(uuid, namespace, 4, location_at(far + 1, 512, 8)),
            candidate_of(uuid, namespace, 3, location_at(far, 512, 7)),
            candidate_of(uuid, namespace, 2, location_at(2, 512, 2)),
            candidate_of(uuid, namespace, 1, location_at(1, 512, 1)),
        ];

        let groups = span_partitioned_groups(uuid, 5, &candidates).expect("partition");
        assert_eq!(groups.len(), 2, "the span gap must split the candidates");
        let selected = select_compaction_groups(groups, 1);
        assert_eq!(selected.len(), 1, "one install of budget takes one group");
        assert_eq!(
            selected[0]
                .sources
                .iter()
                .map(|source| source.row_generation)
                .collect::<Vec<_>>(),
            vec![4, 3],
            "the newest pair merges; promoting the older pair above it would invert precedence"
        );
    }

    /// The partition takes the largest newest-prefix the encoder accepts. A
    /// midpoint split of this list produced three singletons and no install at
    /// all — even though the newest pair fits — and at the run ceiling that
    /// meant the next seal refused.
    #[test]
    fn a_mergeable_newest_prefix_is_not_stranded_by_an_over_span_tail() {
        let uuid = [0x25; 16];
        let namespace = NamespaceId([0x57; 32]);
        let candidates = [
            candidate_of(uuid, namespace, 3, location_at(70_000, 512, 5)),
            candidate_of(uuid, namespace, 2, location_at(69_999, 512, 4)),
            candidate_of(uuid, namespace, 1, location_at(1, 512, 1)),
        ];

        let groups = span_partitioned_groups(uuid, 4, &candidates).expect("partition");
        assert_eq!(
            groups
                .iter()
                .map(|group| group.sources.len())
                .collect::<Vec<_>>(),
            vec![2, 1],
            "the newest pair fits and must form a group; only the far tail stays alone"
        );
        let selected = select_compaction_groups(groups, 1);
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected[0]
                .sources
                .iter()
                .map(|source| source.row_generation)
                .collect::<Vec<_>>(),
            vec![3, 2],
            "the newest pair installs; the lone old run stays behind it"
        );
    }

    /// A lone run the encoder cannot merge with anything newer is a boundary:
    /// installing an older merge above it would let stale locations answer
    /// ahead of rows the pass never touched, so the pass installs nothing.
    #[test]
    fn an_unmergeable_newest_run_blocks_installs_behind_it() {
        let uuid = [0x24; 16];
        let namespace = NamespaceId([0x56; 32]);
        let candidates = [
            candidate_of(uuid, namespace, 3, location_at(70_000, 512, 5)),
            candidate_of(uuid, namespace, 2, location_at(2, 512, 2)),
            candidate_of(uuid, namespace, 1, location_at(1, 512, 1)),
        ];

        let groups = span_partitioned_groups(uuid, 4, &candidates).expect("partition");
        assert_eq!(
            groups
                .iter()
                .map(|group| group.sources.len())
                .collect::<Vec<_>>(),
            vec![1, 2],
            "the unmergeable newest run must survive as a visible singleton"
        );
        assert!(
            select_compaction_groups(groups, 2).is_empty(),
            "no install may answer above the unmerged newest run"
        );
    }

    /// Retired run files are orphans recovery ignores — but not ones it
    /// skips: the generation-artifact scan inspects and budgets every `.idx`
    /// on the device. A store that compacts forever and reclaims nothing
    /// stops reopening while its current manifest stays small, so the sweep
    /// is load-bearing for reopen, not tidiness.
    #[test]
    fn retired_run_files_are_reclaimed_before_the_artifact_scan_budget() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x59; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            // The artifact budget is max_manifest_candidates (equal to
            // manifest_retain) times (max_index_runs + checkpoint_retain + 16),
            // floored at 64. These minimums land exactly on the floor, so the
            // rounds below install more runs than a reopen may inspect.
            options.manifest_retain = 2;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            // Forty-eight fan-out seals plus the compaction passes between
            // them install over seventy runs against a budget of sixty-four
            // inspected artifacts.
            for round in 0u8..48 {
                push_groups(&engine, namespace, 0x10 + round * 3, 3);
            }
            let files = std::fs::read_dir(shard_paths(temporary.path(), 0).indexes())
                .expect("list run files")
                .filter_map(|entry| entry.expect("dir entry").file_name().into_string().ok())
                .filter(|name| name.ends_with(".idx"))
                .count();
            assert!(
                files <= 8,
                "the sweep left {files} run files behind; unreclaimed sources cross the \
                 reopen budget long before the manifest does"
            );
        }
        StoreEngine::open(configure())
            .expect("a long-compacting store must stay inside the artifact-scan budget");
    }

    /// How many sealed segments the shard's directory holds.
    fn segment_files(root: &Path, shard: u16) -> usize {
        std::fs::read_dir(shard_paths(root, shard).segments())
            .expect("list segments")
            .filter_map(|entry| entry.expect("dir entry").file_name().into_string().ok())
            .filter(|name| name.ends_with(".seg"))
            .count()
    }

    /// Every checkpoint that finds frames in the journal seals a segment, and
    /// Phase 1 retires none, so the segments a manifest names grow for the
    /// life of the shard. The generation-artifact scan counted each of them
    /// against a budget sized for unreclaimed garbage, and a store that had
    /// done nothing but checkpoint stopped reopening: seventy checkpoints
    /// here against the budget's floor of sixty-four. A segment the manifest
    /// names is not garbage, and the scan no longer budgets it.
    #[test]
    fn a_store_that_checkpoints_stays_reopenable_past_the_artifact_scan_budget() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x5B; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            // max_manifest_candidates (manifest_retain) times
            // (max_index_runs + checkpoint_retain + 16) is 52, under the
            // budget's floor of 64.
            options.max_index_runs = 8;
            options.max_open_index_runs = 8;
            options.manifest_retain = 2;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            for round in 0u8..70 {
                push_groups(&engine, namespace, 0x10 + round, 1);
                drop(engine.checkpoint().expect("checkpoint"));
            }
            let segments = segment_files(temporary.path(), 0);
            assert!(
                segments > 64,
                "{segments} segments: the budget was never approached and this test \
                 asserts nothing"
            );
        }
        StoreEngine::open(configure())
            .expect("a store that only checkpointed must reopen, however many segments it sealed");
    }

    fn assert_segment_ceiling(result: Result<CommitReceipt, StoreError>, allowed: u64) {
        match result {
            Err(StoreError::LimitExceeded {
                limit,
                observed,
                allowed: ceiling,
            }) => {
                assert_eq!(limit, "max_retained_segments");
                assert_eq!(ceiling, allowed);
                assert!(
                    observed > allowed,
                    "observed counts the segment the refused frame's journal would become"
                );
            }
            other => panic!("expected the segment ceiling's refusal, got {other:?}"),
        }
    }

    /// The writer is what keeps a shard within `max_retained_segments`: the
    /// first frame into an empty journal is refused once the manifest names
    /// that many segments, because that frame's journal would have to be
    /// sealed into one more. The refusal is the shard being full, it is clean,
    /// and the root reopens and still refuses.
    #[test]
    fn a_shard_at_its_segment_ceiling_refuses_the_first_frame_of_a_new_journal() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x5C; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_retained_segments = 3;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            drop(engine.checkpoint().expect("checkpoint"));
            for blob in [0x10u8, 0x11] {
                push_groups(&engine, namespace, blob, 1);
                drop(engine.checkpoint().expect("checkpoint"));
            }
            assert_eq!(segment_files(temporary.path(), 0), 3);
            assert_segment_ceiling(
                block_on(engine.submit(push_transaction(namespace, 0x12, 0x12, None))),
                3,
            );
            // Refused before anything was appended: a checkpoint has nothing
            // to seal and makes no fourth segment.
            drop(
                engine
                    .checkpoint()
                    .expect("a checkpoint with nothing to seal"),
            );
            assert_eq!(segment_files(temporary.path(), 0), 3);
        }
        let engine = StoreEngine::open(configure()).expect("a full shard reopens");
        assert_eq!(segment_files(temporary.path(), 0), 3);
        assert_segment_ceiling(
            block_on(engine.submit(push_transaction(namespace, 0x13, 0x13, None))),
            3,
        );
    }

    /// A journal's eventual segment is reserved when the journal takes its
    /// first frame, so nothing that seals later needs a refusal of its own.
    /// Here the last slot is taken by a journal that is never checkpointed;
    /// the reopen seals it, which brings the shard to its ceiling and not
    /// past it, and the reopen after that finds nothing to refuse.
    #[test]
    fn a_reopen_seals_the_journal_whose_segment_was_reserved() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x5D; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_retained_segments = 3;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            drop(engine.checkpoint().expect("checkpoint"));
            push_groups(&engine, namespace, 0x10, 1);
            drop(engine.checkpoint().expect("checkpoint"));
            assert_eq!(segment_files(temporary.path(), 0), 2);
            // The third slot is reserved by the first of these; the rest ride
            // in the same journal.
            push_groups(&engine, namespace, 0x20, 3);
        }
        {
            let engine = StoreEngine::open(configure()).expect("reopen seals the journal");
            assert_eq!(segment_files(temporary.path(), 0), 3);
            assert_segment_ceiling(
                block_on(engine.submit(push_transaction(namespace, 0x30, 0x30, None))),
                3,
            );
        }
        StoreEngine::open(configure()).expect("and reopens again");
        assert_eq!(segment_files(temporary.path(), 0), 3);
    }

    /// The ceiling binds the writer and never the reader. A root holding more
    /// segments than a lowered ceiling allows opens, and is full.
    #[test]
    fn lowering_the_segment_ceiling_leaves_a_shard_full_not_unopenable() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x5E; 32]);
        let configure = |ceiling: u32| {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_retained_segments = ceiling;
            options
        };
        {
            let engine = StoreEngine::open(configure(8)).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            drop(engine.checkpoint().expect("checkpoint"));
            for blob in 0x10u8..0x13 {
                push_groups(&engine, namespace, blob, 1);
                drop(engine.checkpoint().expect("checkpoint"));
            }
            assert_eq!(segment_files(temporary.path(), 0), 4);
        }
        let engine = StoreEngine::open(configure(2)).expect("opens under a lower ceiling");
        assert_segment_ceiling(
            block_on(engine.submit(push_transaction(namespace, 0x20, 0x20, None))),
            2,
        );
    }

    /// Compaction may not reclaim what a recovery reported. A reclaimed run's
    /// `.idx` is the only explanation-bearing artifact the report points at
    /// (contract review 2026-07-30-G), so the sweep excludes every file this
    /// session's reports name — while still taking retired sources, which is
    /// what the file-count bound at the end establishes.
    #[test]
    fn compaction_leaves_a_reported_reclaimed_run_inspectable() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x5A; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };
        // The displacement fixture of 2026-07-30-G: a published run whose only
        // identity an orphan `.seg` occupies, so the reopen reclaims it and
        // reports the file it left behind.
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            push_groups(&engine, namespace, 0x60, 2);
            block_on(engine.submit(push_transaction(namespace, 0x68, 0x68, None)))
                .expect("the group after the seal commits");
            assert_eq!(engine.index_maintenance().sealed_runs, 1, "the seal ran");
            orphan_segment_at(temporary.path(), 0, 1);
        }

        let engine = StoreEngine::open(configure()).expect("the reopen reclaims the run");
        let reported = engine.shared.recovery_reports[0]
            .reclaimed_index_runs
            .clone();
        assert_eq!(
            reported.len(),
            1,
            "the fixture must produce exactly one reclaimed run"
        );
        assert!(
            reported[0].exists(),
            "the reported file precedes compaction"
        );

        // Enough sealing to cross the trigger repeatedly, so the sweep runs.
        for round in 0u8..4 {
            push_groups(&engine, namespace, 0x70 + round * 3, 3);
        }

        assert!(
            reported[0].exists(),
            "the reclaimed run this session reported must stay inspectable through \
             compaction; the sweep takes retired sources, never forensic evidence"
        );
        // And the sweep genuinely ran: a dozen installs happened above, and
        // only the retained window plus the forensic file may remain.
        let files = std::fs::read_dir(shard_paths(temporary.path(), 0).indexes())
            .expect("list run files")
            .filter_map(|entry| entry.expect("dir entry").file_name().into_string().ok())
            .filter(|name| name.ends_with(".idx"))
            .count();
        assert!(
            files <= 6,
            "{files} run files remain, so the sweep never ran and the forensic assertion \
             above is vacuous"
        );
    }

    /// Compaction's newest-wins merge drops duplicate entries, which shrinks
    /// the `sealed - baseline` difference `replayable_index` admits against —
    /// while what a reopen actually replays does not shrink at all. The
    /// baseline must move with the merge, or enough rewrites let admission
    /// outrun recovery's own ceiling and the store commits work it cannot
    /// reopen. The property asserted at the end is the whole point: every
    /// store the writer admits must be a store that opens.
    #[test]
    fn compaction_keeps_admission_honest_about_replayable_entries() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x58; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 12);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            // Four keys below the horizon, then a checkpoint that sets the
            // baseline over the runs holding them.
            push_groups(&engine, namespace, 0x30, 4);
            drop(engine.checkpoint().expect("checkpoint"));
            // The same four objects rewritten above the horizon: fresh
            // operations, identical object ids. Their old locations sit in
            // baseline-covered runs, so compaction drops exactly these
            // duplicates — the case that used to shrink the estimate while
            // the replayed frames stayed.
            for step in 0u8..4 {
                block_on(engine.submit(push_transaction(
                    namespace,
                    0x40 + step,
                    0x30 + step,
                    None,
                )))
                .unwrap_or_else(|error| panic!("rewrite {step} commits: {error:?}"));
            }
            // New keys until the replay guard refuses. The bound is vitality:
            // a guard that never refuses would otherwise let this loop admit
            // arbitrarily far past what a reopen can rebuild.
            let mut refused = None;
            for step in 0u8..20 {
                match block_on(engine.submit(push_transaction(
                    namespace,
                    0x50 + step,
                    0x70 + step,
                    None,
                ))) {
                    Ok(_) => {}
                    Err(error) => {
                        refused = Some(error);
                        break;
                    }
                }
            }
            let refused = refused.expect("the replay guard must refuse within twenty pushes");
            assert!(
                matches!(
                    &refused,
                    StoreError::LimitExceeded {
                        limit: "max_active_index_entries",
                        ..
                    }
                ),
                "the refusal must be the replay guard, got {refused:?}"
            );
        }

        StoreEngine::open(configure())
            .expect("every admitted transaction must leave a store that reopens");
    }

    /// The one durable window compaction introduces: merged run installed and
    /// named, sources not yet retired. The manifest names a superset of the
    /// index, so a crash there must reopen and answer — never refuse, never
    /// lose a key.
    #[test]
    fn an_interrupted_compaction_leaves_a_superset_the_store_reopens() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x54; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };
        let mut covered = vec![genesis_object().id];
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            // Two seals' worth: every third push crosses the fan-out ceiling.
            covered.extend(push_groups(&engine, namespace, 0x70, 6));
        }

        // Exactly the crash window, constructed with the same installer the
        // pass uses: the merged run is manifest-named, and so are its sources.
        let uuid = root_uuid_of(temporary.path());
        let paths = shard_paths(temporary.path(), 0);
        let pointer = read_current(&paths, &uuid)
            .expect("read CURRENT")
            .expect("a sealed store has a CURRENT");
        let rows = read_manifest(&paths, pointer.generation, &uuid)
            .expect("read the current manifest")
            .index_runs;
        assert_eq!(rows.len(), 2, "two sealed runs precede the interruption");
        let sources: Vec<Arc<IndexRun>> = rows
            .iter()
            .rev()
            .map(|(_, filename)| {
                Arc::new(IndexRun::open(&paths.indexes().join(filename), &uuid).expect("open"))
            })
            .collect();
        let merged = merge_index_runs_newest_wins(&sources).expect("merge");
        let next = pointer.generation + 1;
        let bytes = IndexRunBuilder::new(uuid, next, next)
            .build(&merged)
            .expect("encode");
        crate::segment::install_index_run(
            &paths,
            &uuid,
            pointer.generation,
            next,
            &bytes,
            configure().manifest_retain,
            &DurabilityCounters::default(),
        )
        .expect("install the merged run without retiring its sources");

        let engine = StoreEngine::open(configure()).expect("a superset manifest must reopen");
        assert_eq!(
            engine.index_maintenance().sealed_runs,
            3,
            "recovery answers from sources and merge alike"
        );
        let root = engine.committed_root();
        for object in &covered {
            assert!(
                root.index()
                    .get(&IndexKey::new(namespace, *object))
                    .is_some(),
                "{} must survive the interrupted compaction",
                object.to_hex()
            );
        }
    }

    /// A run that reached the device but never a manifest is not a run.
    #[test]
    fn a_run_no_manifest_names_is_ignored_on_reopen() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x43; 32]);
        {
            let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 3))
                .expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 3))).expect("create");
        }

        // Exactly what an interrupted seal leaves: a complete, valid run at the
        // name the next generation would have used, with no manifest naming it.
        let uuid = root_uuid_of(temporary.path());
        let mut delta = IndexDelta::new(16, 1 << 20);
        delta
            .insert(
                IndexKey::new(namespace, ObjectId([0xEE; 32])),
                IndexLocation {
                    segment_generation: 1,
                    frame_offset: 0,
                    frame_len: 1,
                    object_type: ObjectType::Blob as u8,
                    shard_sequence: 1,
                },
            )
            .expect("one entry");
        let orphan = shard_paths(temporary.path(), 0)
            .indexes()
            .join(index_run_filename(9));
        std::fs::write(
            &orphan,
            IndexRunBuilder::new(uuid, 9, 9)
                .build(&delta)
                .expect("encode"),
        )
        .expect("write the orphan");

        let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 3))
            .expect("reopen with an orphan present");
        assert_eq!(
            engine.index_maintenance().sealed_runs,
            0,
            "an index run no manifest references must not become authoritative by existing"
        );
        assert!(
            engine
                .committed_root()
                .index()
                .get(&IndexKey::new(namespace, ObjectId([0xEE; 32])))
                .is_none(),
            "the orphan's entries must be invisible"
        );
        assert!(orphan.is_file(), "and it is left alone, not reclaimed here");
    }

    /// Link the live journal into `segments/` under `generation`.
    ///
    /// Scope 3.4 step 4 interrupted before step 5: the name is taken, and what
    /// holds it is not a readable segment, so recovery learns the generation is
    /// occupied from the name alone.
    fn orphan_segment_at(root: &Path, shard: u16, generation: u64) {
        let paths = shard_paths(root, shard);
        std::fs::hard_link(
            active_journal_path(&paths),
            paths
                .segments()
                .join(crate::segment::segment_filename(generation, 0, 9)),
        )
        .expect("link the orphan");
    }

    fn active_journal_path(paths: &crate::segment::ShardPaths) -> std::path::PathBuf {
        std::fs::read_dir(paths.active())
            .expect("active/")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.extension().and_then(|value| value.to_str()) == Some("journal"))
            .expect("an open root has an active journal")
    }

    /// A zero-length `.recovery-<journal>-<generation>.prefix`.
    ///
    /// An interrupted recovery that crashed just after creating its
    /// construction artifact, which is the state that fixes the identity a
    /// resumed recovery must reuse. Zero-length is a valid one: the seal
    /// compares the bytes that exist — none — and copies the rest.
    fn resumable_prefix_at(root: &Path, shard: u16, generation: u64) {
        use std::io::Read;

        let paths = shard_paths(root, shard);
        let mut bytes = [0u8; crate::format::JOURNAL_HEADER_LEN];
        std::fs::File::open(active_journal_path(&paths))
            .expect("open the journal")
            .read_exact(&mut bytes)
            .expect("read its header");
        let header = crate::format::JournalHeader::decode(&bytes).expect("decode its header");
        std::fs::write(
            paths.segments().join(format!(
                ".recovery-{}-{generation}.prefix",
                hex::encode(header.journal_id)
            )),
            [],
        )
        .expect("write the interrupted artifact");
    }

    /// Every path that names the frames something other than the identity they
    /// carry owes the same reclamation, so the tests assert it through one
    /// function rather than through copies that can drift apart the way the code
    /// did.
    ///
    /// Contract review 2026-07-30-B refused these roots; 2026-07-30-G reclaims
    /// them. "Reclaimed" is four claims and the test is worth nothing without
    /// all four: the open succeeds, the manifest stops naming the run, every
    /// object the run covered still resolves, and the `.idx` is still on the
    /// device. A store that merely opened would be indistinguishable from one
    /// that dropped the objects on the floor.
    fn assert_the_open_reclaims_the_run(
        options: StoreOptions,
        root: &Path,
        covered: IndexKey,
        resolvable: &[ObjectId],
    ) {
        let (run, displaced) = the_published_runs_generation(root, covered);
        let root_uuid = segment::read_format(&RootLayout::new(root))
            .expect("FORMAT")
            .root_uuid;

        let opened = StoreEngine::open(options).unwrap_or_else(|error| {
            panic!(
                "the displaced run {run} covers only the identity being displaced, so replay \
                 rebuilds every entry it held; refusing is an outage on a root that has lost \
                 nothing: {error:?}"
            )
        });

        assert!(
            !manifest_runs(root, 0, root_uuid).contains(&run),
            "the manifest still names {run}; a row is what makes a run authoritative, so \
             leaving it hands the unresolvable run to the next open"
        );
        assert_eq!(
            opened.shared.recovery_reports[0]
                .reclaimed_index_runs
                .iter()
                .filter_map(|path| path.file_name())
                .filter_map(|name| name.to_str())
                .collect::<Vec<_>>(),
            vec![run.as_str()],
            "a reclamation is invisible in the opened store, so it has to be reported"
        );

        let committed = opened.committed_root();
        for object in resolvable {
            let key = IndexKey::new(covered.namespace, *object);
            let location = committed.index().get(&key).unwrap_or_else(|| {
                panic!(
                    "{} was covered by the reclaimed run and is now in no index at all",
                    object.to_hex()
                )
            });
            assert!(
                committed
                    .object_source(0, location.segment_generation)
                    .expect("resolve the source of a reclaimed run's entry")
                    .is_some(),
                "{} resolves to generation {} and nothing pins it",
                object.to_hex(),
                location.segment_generation
            );
        }

        // The manifest governs the *next* open. This session must stop consulting
        // and stop pinning the run in the same breath, or a direct run consumer
        // — `StoreEngine::checkpoint` is one — reads locations that resolve to
        // nothing for as long as the process lives. A lookup would not show it:
        // the replay delta sits above the runs and answers first.
        assert!(
            committed
                .index()
                .sealed_runs()
                .iter()
                .all(|sealed| !sealed.references_segment_generation(displaced)),
            "a run this session still consults holds locations against the displaced \
             generation {displaced}, which now resolves to nothing"
        );
        assert!(
            committed
                .retained_generations()
                .values()
                .filter(|generation| generation.id.shard_index == 0)
                .flat_map(|generation| generation.index_runs.iter())
                .all(|retained| retained.path().file_name() != Some(std::ffi::OsStr::new(&run))),
            "{run} is still pinned by the retained generation, so it is still part of \
             what this generation claims to hold"
        );

        assert!(
            root.join("shards/00/indexes").join(&run).exists(),
            "the reclaimed {run} must be left on the device; recovery unlinking it would \
             destroy the evidence for a state this store has only just learned to handle"
        );
    }

    /// The generation the published run names for `covered` — read out of the
    /// entry rather than assumed, and rather than searched for.
    ///
    /// Which identity the frames ended up with is the thing under test, so a
    /// test that hard-codes it reports the number it expected instead of the one
    /// the store chose. That is how the fallback leaking onto a surviving
    /// journal stayed invisible.
    ///
    /// Probing generations in a range was the first attempt and had the same
    /// defect one level up: it could not report an identity outside the range it
    /// guessed, so a drift past it failed as "no generation found" before any
    /// assertion about the identity ran. It would also pick the lowest of
    /// several once a run spans generations. A named entry answers exactly.
    fn the_published_runs_generation(root: &Path, covered: IndexKey) -> (String, u64) {
        let uuid = root_uuid_of(root);
        let runs = manifest_runs(root, 0, uuid);
        assert_eq!(runs.len(), 1, "one published run is the whole premise");
        let run =
            crate::index::IndexRun::open(&shard_paths(root, 0).indexes().join(&runs[0]), &uuid)
                .expect("open the published run");
        let location = run.get(&covered).unwrap_or_else(|| {
            panic!(
                "{} is not in the published run, so this test is not measuring the identity \
                 of anything",
                covered.object.to_hex()
            )
        });
        (runs[0].clone(), location.segment_generation)
    }

    /// Contract reviews 2026-07-30-B and 2026-07-30-G: what an occupied identity
    /// costs.
    ///
    /// The tail's identity is generation 1 and a published run holds locations
    /// against it. An orphan `.seg` occupies that name, so recovery must seal
    /// the frames under a different one — and the run would then stay
    /// authoritative through the manifest while resolving to nothing. B refused
    /// the open. G reclaims the run instead, which is sound here and only here:
    /// every location it holds names the tail, and the tail's frames are above
    /// any checkpoint horizon, so replay rebuilds all of them.
    ///
    /// Replay masks the dangling state while a lookup goes through the delta
    /// above the run, which is why the assertion is what the *manifest* names
    /// rather than what a lookup answers. `StoreEngine::checkpoint` is a direct
    /// run consumer and would not be masked.
    #[test]
    fn an_orphan_holding_a_published_runs_identity_reclaims_it() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x4A; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            push_groups(&engine, namespace, 0x60, 2);
            block_on(engine.submit(push_transaction(namespace, 0x68, 0x68, None)))
                .expect("the group after the seal commits");
            assert_eq!(engine.index_maintenance().sealed_runs, 1, "the seal ran");
            orphan_segment_at(temporary.path(), 0, 1);
        }

        assert_the_open_reclaims_the_run(
            configure(),
            temporary.path(),
            IndexKey::new(namespace, ObjectId([0x60; 32])),
            &[ObjectId([0x60; 32]), ObjectId([0x61; 32])],
        );
    }

    /// The same displacement, one crash later, which is the case the first
    /// version of this guard let through.
    ///
    /// A previous recovery already fell back to generation 2 and left its
    /// construction artifact behind. Resuming reuses that identity — correctly,
    /// since finishing an interrupted seal must not orphan the artifact — but
    /// the identity it reuses is still not the one the frames carry, so the
    /// published run naming generation 1 is stranded exactly as it would be by a
    /// fresh fallback. Resumption is a reason to keep a choice, not a reason to
    /// skip the check on it — and under 2026-07-30-G the check reclaims rather
    /// than refuses, on the resumed path exactly as on the fresh one.
    #[test]
    fn a_resumed_fallback_reclaims_on_the_identity_it_resumes() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x4C; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            push_groups(&engine, namespace, 0x60, 2);
            block_on(engine.submit(push_transaction(namespace, 0x68, 0x68, None)))
                .expect("the group after the seal commits");
            assert_eq!(engine.index_maintenance().sealed_runs, 1, "the seal ran");
            orphan_segment_at(temporary.path(), 0, 1);
            resumable_prefix_at(temporary.path(), 0, 2);
        }

        assert_the_open_reclaims_the_run(
            configure(),
            temporary.path(),
            IndexKey::new(namespace, ObjectId([0x60; 32])),
            &[ObjectId([0x60; 32]), ObjectId([0x61; 32])],
        );
    }

    /// The identity a surviving journal is given must be one the next open can
    /// derive, or the guard searches for a generation nothing carries.
    ///
    /// Review's sequence. An empty journal seals nothing, so a fallback applied
    /// to it moved an identity that no `TailRange` recorded — the session went
    /// on to write frames and seal a run under the moved number while the next
    /// open recomputed the old one. The guard then looked for the wrong
    /// generation, found no run naming it, and let the store open with the run
    /// unresolvable.
    ///
    /// The assertion is deliberately about what the *store* names things: the
    /// run's generation is read out of the run rather than assumed, so this
    /// fails the same way whether the identity drifts by one or by a hundred.
    /// The distant orphan is there to make the difference unmistakable — a
    /// fallback reaching the surviving journal yields 101, which cannot be read
    /// as an off-by-one.
    #[test]
    fn a_surviving_journal_keeps_an_identity_the_next_open_can_derive() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x4E; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };

        // An empty tail, an orphan on the identity it carries, and a second one
        // far away so the fallback this must not take is a distinctive number.
        drop(StoreEngine::open(configure()).expect("open a fresh root"));
        orphan_segment_at(temporary.path(), 0, 1);
        orphan_segment_at(temporary.path(), 0, 100);

        // The session that keeps that journal writes frames into it and seals a
        // run over them. Whatever identity it kept, the run now names it.
        {
            let engine = StoreEngine::open(configure()).expect("a surviving empty tail opens");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            push_groups(&engine, namespace, 0x60, 2);
            block_on(engine.submit(push_transaction(namespace, 0x68, 0x68, None)))
                .expect("the group after the seal commits");
            assert_eq!(engine.index_maintenance().sealed_runs, 1, "the seal ran");
        }

        let (_, named) = the_published_runs_generation(
            temporary.path(),
            IndexKey::new(namespace, ObjectId([0x60; 32])),
        );
        assert_eq!(
            named, 1,
            "a journal that seals nothing keeps the identity the manifest implies; \
             a run naming anything else is an identity the next open cannot derive"
        );

        // Now occupy the identity the frames carry, so the next open must
        // displace them — and owes the reclamation for the run that names them.
        orphan_segment_at(temporary.path(), 0, 2);
        assert_the_open_reclaims_the_run(
            configure(),
            temporary.path(),
            IndexKey::new(namespace, ObjectId([0x60; 32])),
            &[ObjectId([0x60; 32]), ObjectId([0x61; 32])],
        );
    }

    /// The case reclamation must *not* reach, which is the whole reason it is
    /// conditional.
    ///
    /// A run may hold locations against more than one identity: a reopen replays
    /// what the previous session sealed into a segment and what its journal
    /// still holds, and a seal over that backlog covers both. Displacing the
    /// tail's identity strands only the entries naming the tail — the ones
    /// naming the segment are fine, and they may sit below a checkpoint horizon,
    /// which replay does not touch. Discarding a run like that would delete the
    /// only index those objects have.
    ///
    /// So recovery still refuses here, and the refusal is the good outcome: an
    /// operator gets a diagnosable outage on a root that has lost nothing,
    /// rather than a store that opens and has silently dropped an index. The
    /// precondition — that the run really does name two generations — is
    /// asserted, or this test would pass while proving only that something
    /// refused.
    #[test]
    fn a_run_naming_more_than_the_displaced_identity_is_refused_not_discarded() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x4F; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            // Fan-out, not entry pressure: the seal has to land once the replay
            // delta and a fresh layer are both present, so the run it writes
            // spans the segment recovery sealed and the journal above it.
            options.max_index_runs = 2;
            options.max_open_index_runs = 2;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            block_on(engine.submit(push_transaction(namespace, 0x60, 0x60, None)))
                .expect("a first object, which the next open seals into a segment");
        }
        {
            let engine = StoreEngine::open(configure()).expect("reopen over the sealed prefix");
            block_on(engine.submit(push_transaction(namespace, 0x61, 0x61, None)))
                .expect("a second layer above the replayed one");
            block_on(engine.submit(push_transaction(namespace, 0x62, 0x62, None)))
                .expect("crossing the fan-out ceiling, which seals across both");
            assert_eq!(engine.index_maintenance().sealed_runs, 1, "the seal ran");
        }

        let (run, older) = the_published_runs_generation(
            temporary.path(),
            IndexKey::new(namespace, ObjectId([0x60; 32])),
        );
        let (_, displaced) = the_published_runs_generation(
            temporary.path(),
            IndexKey::new(namespace, ObjectId([0x61; 32])),
        );
        assert_ne!(
            older, displaced,
            "{run} names one identity, so it is the reclaimable case and this test is not \
             exercising the refusal it claims to"
        );

        // Occupy the identity the journal's frames carry, so the next open must
        // displace it — and finds a run it cannot discard.
        orphan_segment_at(temporary.path(), 0, displaced);
        match StoreEngine::open(configure()) {
            Err(StoreError::Corruption(message)) => {
                assert!(
                    message.contains(&run) && message.contains("other generations"),
                    "the refusal must name the run and why it cannot be discarded: {message}"
                );
            }
            Err(other) => panic!("expected Corruption naming the run, got {other:?}"),
            Ok(opened) => {
                let committed = opened.committed_root();
                panic!(
                    "the open succeeded; {run} also names generation {older}, whose frames \
                     replay need not rebuild, and generation {older} now pins {:?}",
                    committed.object_source(0, older)
                );
            }
        }
    }

    /// Resumption itself is not the hazard, and a guard that treated it as one
    /// would refuse every interrupted recovery on a root that has ever sealed.
    ///
    /// Here the interrupted seal had chosen the identity the frames already
    /// carry, so resuming it displaces nothing and the published run resolves
    /// through the segment the resumed seal installs.
    #[test]
    fn a_resumed_seal_at_the_frames_own_identity_still_opens() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x4D; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 3;
            options.max_open_index_runs = 3;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            push_groups(&engine, namespace, 0x60, 2);
            block_on(engine.submit(push_transaction(namespace, 0x68, 0x68, None)))
                .expect("the group after the seal commits");
            assert_eq!(engine.index_maintenance().sealed_runs, 1, "the seal ran");
            resumable_prefix_at(temporary.path(), 0, 1);
        }

        let engine = StoreEngine::open(configure()).expect("resuming its own identity must open");
        let root = engine.committed_root();
        assert!(
            root.object_source(0, 1)
                .expect("resolve generation 1")
                .is_some(),
            "the resumed seal kept the identity the run names, so it must resolve"
        );
    }

    /// The other half, and the reason the refusal is conditioned on the run
    /// rather than on the orphan.
    ///
    /// Same occupied identity, nothing published against it. An orphan segment
    /// is a state in which the active journal remains the authority, and
    /// refusing here would turn a recoverable root into an outage.
    #[test]
    fn an_orphan_holding_no_published_identity_still_opens() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x4B; 32]);
        let mut objects = vec![genesis_object().id];
        {
            let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 4_000_000))
                .expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            objects.extend(push_groups(&engine, namespace, 0x70, 2));
            assert_eq!(
                engine.index_maintenance().sealed_runs,
                0,
                "nothing is published against the identity the orphan takes"
            );
            orphan_segment_at(temporary.path(), 0, 1);
        }

        let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 4_000_000))
            .expect("an orphan segment alone must not fail recovery");
        let root = engine.committed_root();
        for object in &objects {
            assert!(
                root.index()
                    .get(&IndexKey::new(namespace, *object))
                    .is_some(),
                "{} was acknowledged and must survive the reopen",
                object.to_hex()
            );
        }
    }

    /// The checkpoint acceptance point: nothing acknowledged may become
    /// unreachable by making it durable.
    ///
    /// Written **below** seal pressure on purpose, so no index run exists when
    /// the checkpoint begins. The checkpoint format carries no object index, and
    /// advancing `committed_shard_sequence` stops recovery replaying the frames
    /// it covers — so unless the checkpoint seals the delta layers into a run
    /// its own manifest names, every object committed here is on disk, named by
    /// a segment, and unreachable after the reopen.
    ///
    /// The post-reopen lookups are guarded against being answered by a replay
    /// delta, because a store that replayed the frames anyway would pass a bare
    /// lookup while proving nothing about the run.
    #[test]
    fn a_checkpoint_keeps_every_object_resolvable_through_a_reopen() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x51; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 8;
            options.max_open_index_runs = 8;
            options
        };
        let mut objects = vec![genesis_object().id];
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            objects.extend(push_groups(&engine, namespace, 0x60, 3));

            let before = engine.index_maintenance();
            assert_eq!(
                before.sealed_runs, 0,
                "this must checkpoint from below seal pressure, or the run it depends \
                 on was already there and the test proves nothing"
            );
            assert!(
                before.unsealed_delta_layers > 0,
                "there must be unsealed layers for the checkpoint to have to persist"
            );

            let lease = engine.checkpoint().expect("checkpoint");
            let after = engine.index_maintenance();
            assert_eq!(
                after.sealed_runs, 1,
                "the checkpoint must seal what it is about to stop replaying"
            );
            assert_eq!(
                after.unsealed_delta_layers, 0,
                "and discard it from the root, or the layers outlive the frames"
            );
            drop(lease);
        }

        let engine = StoreEngine::open(configure()).expect("reopen through production recovery");
        let root = engine.committed_root();
        for object in &objects {
            let key = IndexKey::new(namespace, *object);
            assert!(
                root.index()
                    .delta_layers()
                    .iter()
                    .all(|layer| layer.delta.get(&key).is_none()),
                "{} is answered by a replay delta, so this asserts nothing about the \
                 checkpointed run",
                object.to_hex()
            );
            let location = root.index().get(&key).unwrap_or_else(|| {
                panic!(
                    "{} was acknowledged before the checkpoint and is now unreachable",
                    object.to_hex()
                )
            });
            assert!(
                root.object_source(0, location.segment_generation)
                    .expect("resolve")
                    .is_some(),
                "{} resolves to a generation the reopened root does not pin",
                object.to_hex()
            );
        }
    }

    fn checkpoint_files(root: &Path, shard: u16) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(shard_paths(root, shard).checkpoints())
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|entry| entry.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    /// A shard with nothing committed has nothing to make durable.
    ///
    /// "No committed sequence" is not "committed through sequence 0" — the
    /// second is a real frame. Writing `0.checkpoint` for an empty shard would
    /// claim a frame that does not exist, and the next checkpoint at the real
    /// sequence 0 would then collide with it.
    #[test]
    fn an_empty_shard_is_skipped_rather_than_checkpointed_at_sequence_zero() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 4_000_000))
            .expect("open a fresh root");

        drop(
            engine
                .checkpoint()
                .expect("checkpointing an empty root is not an error"),
        );
        assert!(
            checkpoint_files(temporary.path(), 0).is_empty(),
            "an empty shard must install no checkpoint at all"
        );
    }

    /// Checkpointing twice with nothing in between must reuse, not collide.
    ///
    /// The installed name is derived from the committed sequence, so a second
    /// attempt at the same sequence renames onto a name that already exists —
    /// and `rename_noreplace` refuses. Reuse is also the honest answer: no new
    /// frame means no new durable state to record.
    #[test]
    fn checkpointing_again_with_no_new_work_reuses_rather_than_collides() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x52; 32]);
        let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 4_000_000))
            .expect("open a fresh root");
        block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
        push_groups(&engine, namespace, 0x60, 2);

        drop(engine.checkpoint().expect("first checkpoint"));
        let after_first = checkpoint_files(temporary.path(), 0);
        let runs_after_first = engine.index_maintenance().sealed_runs;

        drop(
            engine
                .checkpoint()
                .expect("a repeat checkpoint must not collide"),
        );
        assert_eq!(
            checkpoint_files(temporary.path(), 0),
            after_first,
            "a repeat with no new work must install nothing new"
        );
        assert_eq!(
            engine.index_maintenance().sealed_runs,
            runs_after_first,
            "and must not seal a run over an empty backlog either"
        );
    }

    /// A file at the checkpoint's name that describes different state is
    /// refused, not adopted.
    ///
    /// A checkpoint suppresses replay of the frames it covers, so publishing
    /// one that fails to describe them deletes logical state with nothing
    /// reporting a fault: an empty catalog at the live sequence makes the
    /// namespace disappear at the next open. Matching the name and the
    /// committed sequence is therefore not enough — adoption requires the file
    /// to be the checkpoint this call would itself have written.
    ///
    /// The assertion is the reopen. A refusal that still left the store
    /// readable is the whole point, so the store is closed and opened again and
    /// the catalog, refs and receipts are read back through the public API.
    #[test]
    fn a_checkpoint_naming_other_state_is_refused_and_costs_nothing() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x53; 32]);
        let configure = || sealing_options(&serial, temporary.path(), 4_000_000);
        let branch = "main";
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            let blob = ObjectId([0x60; 32]);
            block_on(engine.submit(push_transaction(
                namespace,
                0x60,
                0x60,
                Some(set_branch(branch, None, blob)),
            )))
            .expect("a push that binds a ref");
            let committed = engine
                .committed_root()
                .shard_committed_sequence(0)
                .expect("the shard has committed frames");

            // A valid, complete checkpoint at exactly the name this checkpoint
            // is about to use — and describing nothing.
            let counters = Arc::new(DurabilityCounters::default());
            let stranded = crate::checkpoint::Checkpoint {
                shard_committed_sequence: committed,
                ..crate::checkpoint::Checkpoint::empty(root_uuid_of(temporary.path()), 0)
            };
            crate::checkpoint::install(
                &shard_paths(temporary.path(), 0).checkpoints(),
                &stranded,
                &counters,
            )
            .expect("strand a finalized checkpoint");

            match engine.checkpoint() {
                Err(StoreError::Corruption(message)) => assert!(
                    message.contains("different state"),
                    "the refusal must say the file describes other state: {message}"
                ),
                Err(other) => panic!("expected a refusal naming the mismatch, got {other:?}"),
                Ok(_) => panic!(
                    "adopting an empty checkpoint at the live sequence publishes a manifest \
                     that suppresses replay of every frame it fails to describe"
                ),
            }

            // Refusing costs nothing: nothing durable moved, so the shard is
            // still writable rather than poisoned.
            block_on(engine.submit(push_transaction(namespace, 0x61, 0x61, None)))
                .expect("the shard is refused a checkpoint, not wedged");
        }

        let engine = StoreEngine::open(configure()).expect("reopen after the refusal");
        let root = engine.committed_root();
        let state = root
            .repositories()
            .get(&namespace)
            .expect("the namespace an empty catalog would have erased");
        assert_eq!(
            state
                .refs
                .get(&levcs_protocol::v2::RefTarget::Branch(branch.into()))
                .copied(),
            Some(ObjectId([0x60; 32])),
            "the ref the empty checkpoint would have erased with it"
        );
        assert!(
            matches!(
                engine
                    .transaction_status(namespace, OperationId([0x60; 16]))
                    .expect("status"),
                TransactionStatus::Committed(_)
            ),
            "and the receipt it would have erased with it"
        );
    }

    /// The point of checkpointing: it must relieve the pressure it exists to
    /// relieve.
    ///
    /// The replay ceiling bounds what a reopen would rebuild. A checkpoint moves
    /// the replay start past the frames it covers, so those entries stop
    /// counting — but the accounting summed every sealed-run entry and every
    /// namespace regardless of the horizon, so a shard at the ceiling
    /// checkpointed successfully and was then refused its next single-object
    /// transaction with `observed: 4, allowed: 3`.
    #[test]
    fn a_checkpoint_relieves_the_replay_ceiling_it_advances_past() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x55; 32]);
        let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 3))
            .expect("open a fresh root");
        block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
        push_groups(&engine, namespace, 0x60, 2);

        drop(engine.checkpoint().expect("checkpoint at the ceiling"));

        block_on(engine.submit(push_transaction(namespace, 0x70, 0x70, None))).expect(
            "a checkpoint that advanced the committed prefix must leave the shard able to \
             accept work; refusing here is the store telling an operator that checkpointing \
             did nothing",
        );
    }

    /// A namespace created *above* the checkpoint horizon is replayed, so the
    /// ceiling has to keep counting it.
    ///
    /// The writer took its "already durable" namespace count from the fully
    /// recovered catalog, which is the checkpoint's catalog with every replayed
    /// frame applied on top. A namespace born after the checkpoint therefore
    /// subtracted itself out of the accounting: admission measured a section
    /// that was not there, accepted a transaction on that basis, and the next
    /// reopen — rebuilding the section for real — refused the store it had just
    /// written. Unlike the run-entry baseline there is no backlog term to
    /// cancel against here, so the count must come from the checkpoint itself.
    #[test]
    fn replay_accounting_keeps_a_namespace_the_checkpoint_never_saw() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let below = NamespaceId([0x57; 32]);
        let above = NamespaceId([0x58; 32]);
        {
            let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 4_000_000))
                .expect("open a fresh root");
            block_on(engine.submit(create_transaction(below, 2))).expect("create the first");
            drop(
                engine
                    .checkpoint()
                    .expect("checkpoint, catalogue only the first"),
            );
            block_on(engine.submit(create_transaction(above, 3)))
                .expect("create the second above the horizon");
        }

        // Room for exactly the one entry replay rebuilds and the one section it
        // needs — so anything the accounting drops here shows up as a store that
        // accepts what it cannot reopen.
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_active_index_bytes = crate::index::encoded_bytes_for(1, 1);
            options
        };
        {
            let engine =
                StoreEngine::open(configure()).expect("reopen over the replayed namespace");
            let refused = block_on(engine.submit(push_transaction(above, 0x71, 0x71, None)))
                .expect_err(
                    "a second entry in the replayed namespace needs two entries and a section \
                     after the next reopen, which does not fit; accepting it writes a store \
                     that cannot be opened",
                );
            assert!(
                matches!(
                    refused,
                    StoreError::LimitExceeded {
                        limit: "max_active_index_bytes",
                        ..
                    }
                ),
                "expected the byte ceiling, got {refused:?}"
            );
        }
        StoreEngine::open(configure()).expect("a store must reopen whatever it accepted");
    }

    /// The pins a generation holds must be the rows its manifest publishes.
    ///
    /// The manifest trims to `checkpoint_retain`, so pruning unlinks the older
    /// names. Cloning the predecessor's pins and appending one more grew the set
    /// by a file per checkpoint, which kept the pruned inodes — and their disk
    /// space — alive for the life of the process while the directory showed two.
    #[test]
    fn a_checkpoints_pins_are_the_rows_its_manifest_keeps() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x56; 32]);
        let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
        options.checkpoint_retain = 2;
        let engine = StoreEngine::open(options).expect("open a fresh root");
        block_on(engine.submit(create_transaction(namespace, 2))).expect("create");

        for step in 0..4u8 {
            block_on(engine.submit(push_transaction(namespace, 0x60 + step, 0x60 + step, None)))
                .expect("a push between checkpoints, so each has new work");
            drop(engine.checkpoint().expect("checkpoint"));
        }

        let root = engine.committed_root();
        let newest = root
            .retained_generations()
            .values()
            .filter(|generation| generation.id.shard_index == 0)
            .max_by_key(|generation| generation.id.manifest_generation)
            .expect("a checkpointed shard has a retained generation");
        assert_eq!(
            newest.checkpoints.len(),
            checkpoint_files(temporary.path(), 0).len(),
            "the generation pins exactly the checkpoints that are still on the device; \
             anything more is a pruned inode this process is keeping alive"
        );
        assert_eq!(newest.checkpoints.len(), 2, "and retention is honoured");
    }

    /// The crash the replacement path exists for, produced by the fault that
    /// actually produces it.
    ///
    /// `checkpoint::install` fences the directory *after* the rename, so a
    /// failure there leaves the checkpoint at its published name — whole,
    /// validating, and referenced by no manifest. The name is derived from the
    /// committed sequence, so every later attempt at that sequence renames onto
    /// it, and at the replay ceiling no write can move the shard to a different
    /// sequence. Without a repair this is a permanent wedge.
    ///
    /// What the repair may not be is *adoption*. The retry runs after the
    /// recovery the crash forced, and the file on the device still carries
    /// pre-recovery receipt visibility and a resume point for the journal that
    /// recovery replaced. Publishing those walks retention backwards. So the
    /// assertions below are not only "the checkpoint succeeded" but "what is on
    /// the device afterwards is the image this shard built".
    ///
    /// Sealing the run first is load-bearing. With no unsealed backlog the
    /// checkpoint skips `seal_index`, so the first directory fsync it issues is
    /// `install`'s — which is what makes the one-shot fault land after the
    /// rename rather than somewhere harmless before it. The assertion below
    /// fails the test rather than silently proving nothing if that stops being
    /// true.
    #[cfg(feature = "failpoints")]
    #[test]
    fn a_checkpoint_stranded_by_a_crash_is_replaced_after_recovery() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x59; 32]);
        let configure = || sealing_options(&serial, temporary.path(), 2);

        let committed;
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 2))).expect("create");
            block_on(engine.submit(push_transaction(namespace, 0x62, 0x62, None)))
                .expect("a second object, which fills the entry ceiling");
            // Admission seals a due backlog *before* it checks the ceiling, so
            // this refusal leaves the run written and the layers discarded
            // without committing anything further — the one state that is
            // checkpointable, not yet checkpointed, and carries no backlog.
            block_on(engine.submit(push_transaction(namespace, 0x63, 0x63, None)))
                .expect_err("a third entry is over the replay ceiling");
            assert_eq!(
                engine.index_maintenance().unsealed_delta_layers,
                0,
                "entry pressure must have sealed the backlog already; with layers left the \
                 checkpoint seals first and the fault lands there instead of after the rename"
            );
            committed = engine
                .committed_root()
                .shard_committed_sequence(0)
                .expect("a shard that has committed work has a sequence");

            crate::sys::arm(&serial, crate::sys::Fault::DirSyncEio);
            let interrupted = engine.checkpoint();
            crate::sys::disarm(&serial);
            interrupted
                .err()
                .expect("the injected directory fsync failure did not stop the checkpoint");
        }

        let name = format!("{committed}.checkpoint");
        assert!(
            checkpoint_files(temporary.path(), 0).contains(&name),
            "the crash must leave a finalized checkpoint at its published name, or this \
             test exercises installation rather than the repair: {:?}",
            checkpoint_files(temporary.path(), 0)
        );
        assert!(
            !manifest_checkpoints(temporary.path(), 0)
                .iter()
                .any(|(sequence, _)| *sequence == committed),
            "and no manifest may reference it, or it is published rather than stranded"
        );
        let stranded = load_checkpoint_at(temporary.path(), 0, committed);
        assert!(
            !stranded.receipts.is_empty(),
            "the stranded image must carry receipts, or the retention assertions below \
             range over nothing"
        );

        {
            let engine =
                StoreEngine::open(configure()).expect("reopen over the stranded checkpoint");
            drop(engine.checkpoint().expect(
                "the stranded file describes exactly what this shard would checkpoint at this \
                 sequence; refusing it wedges the shard at a name it can never write again",
            ));
            assert!(
                manifest_checkpoints(temporary.path(), 0)
                    .iter()
                    .any(|(sequence, _)| *sequence == committed),
                "the repair must publish the checkpoint it wrote"
            );
        }

        // The heart of it. Recovery promoted these receipts on the way through,
        // and plan invariant 7 lets recovery extend a receipt's visibility and
        // never reduce it. Publishing the bytes the crash left behind would put
        // the pre-promotion deadline back on the device, and the *next* open
        // would anchor on it rather than re-promote.
        let published = load_checkpoint_at(temporary.path(), 0, committed);
        assert_ne!(
            published.active_journal_id, stranded.active_journal_id,
            "the published resume point must name the journal this checkpoint sealed, not \
             the one recovery already replaced"
        );
        let mut advanced = false;
        for (before, after) in stranded.receipts.iter().zip(published.receipts.iter()) {
            assert_eq!(
                before.operation_id, after.operation_id,
                "canonical ordering must hold, or these comparisons pair unrelated receipts"
            );
            assert!(
                after.receipt_visible_until_micros >= before.receipt_visible_until_micros,
                "operation {} lost retention: {} is earlier than the {} already on the device",
                before.operation_id.to_hex(),
                after.receipt_visible_until_micros,
                before.receipt_visible_until_micros
            );
            match (
                before.first_receipt_visibility_micros,
                after.first_receipt_visibility_micros,
            ) {
                (Some(before_first), Some(after_first)) => {
                    assert!(
                        after_first >= before_first,
                        "operation {} regressed its first-visibility anchor",
                        before.operation_id.to_hex()
                    );
                    advanced |= after_first > before_first;
                }
                (Some(_), None) => panic!(
                    "operation {} lost a durable first-visibility anchor",
                    before.operation_id.to_hex()
                ),
                (None, _) => {}
            }
            advanced |= after.receipt_visible_until_micros > before.receipt_visible_until_micros;
        }
        assert!(
            advanced,
            "no receipt moved across the recovery, so publishing the stranded bytes would \
             have passed these assertions too and they prove nothing"
        );

        // And what was published has to be the truth: the manifest now
        // suppresses replay of everything through this sequence, so anything the
        // published image failed to describe is gone.
        let engine = StoreEngine::open(configure()).expect("reopen after the repair");
        let root = engine.committed_root();
        for object in [genesis_object().id, ObjectId([0x62; 32])] {
            let key = IndexKey::new(namespace, object);
            assert!(
                root.index().get(&key).is_some(),
                "{} was acknowledged before the crash and is unreachable after the repair",
                object.to_hex()
            );
        }
        assert!(
            root.repositories().contains_key(&namespace),
            "the published checkpoint must still carry the namespace it catalogued"
        );
    }

    /// A receipt for a checkpoint under reconciliation, at a stated visibility.
    fn receipt_at(
        operation: u8,
        first: Option<i64>,
        until: i64,
    ) -> crate::checkpoint::ReceiptRecord {
        crate::checkpoint::ReceiptRecord {
            namespace: NamespaceId([0x5a; 32]),
            operation_id: OperationId([operation; 16]),
            operation_digest: ObjectId([operation; 32]),
            repo_sequence: 1,
            shard_sequence: 1,
            current_authority: genesis_object().id,
            refs: Vec::new(),
            objects_new: 1,
            retry_until_micros: 10_000,
            first_receipt_visibility_micros: first,
            receipt_visible_until_micros: until,
        }
    }

    fn checkpoint_carrying(
        journal: [u8; 16],
        offset: u64,
        receipts: Vec<crate::checkpoint::ReceiptRecord>,
    ) -> crate::checkpoint::Checkpoint {
        crate::checkpoint::Checkpoint {
            shard_committed_sequence: 7,
            active_journal_id: journal,
            active_journal_offset: offset,
            created_at_micros: 1_000,
            receipts,
            ..crate::checkpoint::Checkpoint::empty([7u8; 16], 0)
        }
    }

    /// The ordinary strand, which is the whole point of the path: the found
    /// image names the journal recovery replaced, and its receipts predate the
    /// promotion recovery performed.
    #[test]
    fn a_stranded_checkpoint_reconciles_across_the_recovery_that_follows_it() {
        let found = checkpoint_carrying([1u8; 16], 4_096, vec![receipt_at(0x71, None, 10_000)]);
        let ours =
            checkpoint_carrying([2u8; 16], 512, vec![receipt_at(0x71, Some(50_000), 90_000)]);
        crate::checkpoint::reconciles_with(&found, &ours)
            .expect("this is exactly what a crash leaves behind");
    }

    /// P1: the resume pair cannot be waved through unconditionally.
    ///
    /// Recovery does not re-derive the offset. When a checkpoint names the
    /// journal that is still live it trusts the recorded offset outright, so an
    /// image claiming the *surviving* journal at a different offset is making a
    /// claim about live state that this shard did not make. Publishing it
    /// reopens as `recovered through sequence N but its active journal resumes
    /// at N+1` — and at that point no write can move the shard to another name.
    #[test]
    fn a_found_checkpoint_may_not_redirect_the_journal_this_shard_is_writing() {
        let live = [3u8; 16];
        let ours = checkpoint_carrying(live, 512, vec![receipt_at(0x71, Some(50_000), 90_000)]);

        let forged = checkpoint_carrying(live, 8_192, vec![receipt_at(0x71, Some(50_000), 90_000)]);
        let refusal = crate::checkpoint::reconciles_with(&forged, &ours)
            .expect_err("a disagreeing offset on the live journal must not reconcile");
        assert!(
            refusal.contains("recovery trusts that offset without deriving it"),
            "the refusal must name why the offset matters: {refusal}"
        );

        let agreeing = checkpoint_carrying(live, 512, vec![receipt_at(0x71, Some(50_000), 90_000)]);
        crate::checkpoint::reconciles_with(&agreeing, &ours)
            .expect("naming the live journal is fine when the offset agrees");
    }

    /// P1: replacement may not walk receipt retention backwards.
    ///
    /// Plan invariant 7 lets recovery extend a receipt's first-visibility and
    /// deadline and never reduce them. A found image that is *ahead* of the
    /// candidate on either would be shortened by the replacement, so the
    /// checkpoint refuses rather than publishing the weaker pair.
    #[test]
    fn a_replacement_that_would_shorten_receipt_retention_is_refused() {
        let ours =
            checkpoint_carrying([2u8; 16], 512, vec![receipt_at(0x71, Some(50_000), 90_000)]);

        for ahead in [
            receipt_at(0x71, Some(60_000), 90_000),
            receipt_at(0x71, Some(50_000), 120_000),
        ] {
            let found = checkpoint_carrying([1u8; 16], 4_096, vec![ahead]);
            let refusal = crate::checkpoint::reconciles_with(&found, &ours)
                .expect_err("the found image is ahead, so replacing it shortens retention");
            assert!(
                refusal.contains("recovery may extend a receipt's visibility and never reduce it"),
                "the refusal must name the invariant it protects: {refusal}"
            );
        }

        // Losing a durable anchor altogether is the same regression in its
        // strongest form.
        let found = checkpoint_carrying([1u8; 16], 4_096, vec![receipt_at(0x71, Some(1), 0)]);
        let unpromoted = checkpoint_carrying([2u8; 16], 512, vec![receipt_at(0x71, None, 90_000)]);
        crate::checkpoint::reconciles_with(&found, &unpromoted)
            .expect_err("an unpromoted candidate must not replace a durably anchored receipt");
    }

    /// The installer became production-reachable, and with it the redirection
    /// family `segment.rs` closed.
    ///
    /// A symlink planted at the temporary name made `install` write through it,
    /// overwrite whatever it pointed at, and then publish the link as the
    /// checkpoint. The funnel refuses the open instead.
    #[test]
    fn a_checkpoint_will_not_be_built_through_a_symlink() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let directory = temporary.path().join("checkpoints");
        std::fs::create_dir_all(&directory).expect("checkpoints/");
        let victim = temporary.path().join("victim");
        std::fs::write(&victim, b"not a checkpoint").expect("write the victim");

        let checkpoint = crate::checkpoint::Checkpoint {
            shard_committed_sequence: 4242,
            ..crate::checkpoint::Checkpoint::empty([9u8; 16], 0)
        };
        std::os::unix::fs::symlink(&victim, directory.join("4242.checkpoint.tmp"))
            .expect("plant the symlink");

        let counters = Arc::new(DurabilityCounters::default());
        match crate::checkpoint::install(&directory, &checkpoint, &counters) {
            Err(StoreError::UnrecognizedLayout(message)) => {
                assert!(message.contains("4242.checkpoint.tmp"), "{message}")
            }
            other => panic!("installing through a symlink must be refused, got {other:?}"),
        }
        assert_eq!(
            std::fs::read(&victim).expect("the victim still exists"),
            b"not a checkpoint",
            "and the file the link pointed at is untouched"
        );
        assert!(
            !directory.join("4242.checkpoint").exists(),
            "nothing was published"
        );
    }

    /// A checkpoint may not advance past an open, unfenced group.
    ///
    /// The frames of an open group are sequenced but not yet fenced or
    /// published. A checkpoint that ran beside one would either commit through
    /// a sequence no segment holds, or seal a prefix while the writer was still
    /// appending to it. The boundary is structural rather than a lock: the
    /// checkpoint arrives on the same channel as submissions, and the writer
    /// loop publishes any open group before it runs one.
    ///
    /// Deterministic by construction. The submission is polled exactly once, so
    /// it is inside the writer's open group and nothing has closed it, and the
    /// checkpoint is issued from this thread while it sits there.
    #[test]
    fn a_checkpoint_publishes_the_open_group_it_finds_before_advancing() {
        struct ThreadWaker(std::thread::Thread);
        impl Wake for ThreadWaker {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.unpark();
            }
        }

        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x54; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            // Room for the group to stay open. The idle bound is what closes a
            // one-member group, so it is long relative to the microseconds
            // between polling the submission and issuing the checkpoint, and
            // short enough that the setup transaction still publishes.
            options.max_group_transactions = 8;
            options.max_group_idle = Duration::from_millis(250);
            options
        };
        let engine = StoreEngine::open(configure()).expect("open a fresh root");
        block_on(engine.submit(create_transaction(namespace, 2))).expect("create");

        let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
        let mut context = Context::from_waker(&waker);
        let pending = engine.submit(push_transaction(namespace, 0x61, 0x61, None));
        let mut pending = std::pin::pin!(pending);
        assert!(
            pending.as_mut().poll(&mut context).is_pending(),
            "the submission must still be in the writer's open group"
        );

        drop(
            engine
                .checkpoint()
                .expect("checkpoint beside an open group"),
        );

        let start = std::time::Instant::now();
        let receipt = loop {
            if let Poll::Ready(output) = pending.as_mut().poll(&mut context) {
                break output.expect("the open group publishes rather than being abandoned");
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the submission the checkpoint published never completed"
            );
            std::thread::park_timeout(Duration::from_millis(5));
        };
        assert_eq!(receipt.repo_sequence, 1);

        // The claim is that the group was published *into* the checkpoint, not
        // merely allowed to finish afterwards: the manifest commits through
        // exactly what the root does.
        let manifest = read_manifest(
            &shard_paths(temporary.path(), 0),
            read_current(
                &shard_paths(temporary.path(), 0),
                &root_uuid_of(temporary.path()),
            )
            .expect("CURRENT")
            .expect("a checkpointed root has a CURRENT")
            .generation,
            &root_uuid_of(temporary.path()),
        )
        .expect("read the checkpoint's manifest");
        assert_eq!(
            Some(manifest.committed_shard_sequence),
            engine.committed_root().shard_committed_sequence(0),
            "the checkpoint committed through the sequence the open group produced"
        );
    }

    /// The discard is scoped to the shard that sealed.
    #[test]
    fn only_the_sealing_shards_layers_are_discarded() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespaces = two_shards();
        let (sealing_shard, sealing_namespace) = namespaces[0];
        let (other_shard, other_namespace) = namespaces[1];
        let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
        options.shard_count = 4;
        options.max_index_runs = 1;
        options.max_open_index_runs = 1;
        let engine = StoreEngine::open(options).expect("open a fresh root");

        // One layer on the other shard and no further submission to it, so it
        // never reaches an admission that would seal.
        block_on(engine.submit(create_transaction(other_namespace, 0x11))).expect("create");
        let other_layers_before = engine
            .committed_root()
            .index()
            .delta_layers()
            .iter()
            .filter(|layer| layer.shard_index == other_shard)
            .count();
        assert!(
            other_layers_before > 0,
            "the other shard must have a backlog"
        );

        block_on(engine.submit(create_transaction(sealing_namespace, 0x12))).expect("create");
        // Its one layer crosses a fan-out ceiling of one, so this seals.
        block_on(engine.submit(push_transaction(sealing_namespace, 0xB0, 0xB0, None)))
            .expect("the group after the seal commits");

        let root = engine.committed_root();
        assert_eq!(
            root.index()
                .delta_layers()
                .iter()
                .filter(|layer| layer.shard_index == other_shard)
                .count(),
            other_layers_before,
            "shard {other_shard} lost layers to a seal on shard {sealing_shard}"
        );
        assert_eq!(
            root.index().sealed_run_count(),
            1,
            "exactly the sealing shard published a run"
        );
    }

    /// The ceilings recovery enforces are the ceilings the writer enforces.
    ///
    /// With room for one run, a second seal is refused as `LimitExceeded` naming
    /// the ceiling — not raised, not bypassed, and not the `NotImplemented` the
    /// unimplemented path used to answer. Nothing durable was attempted, so the
    /// shard stays usable.
    #[test]
    fn the_run_ceilings_are_enforced_rather_than_raised() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
        options.max_index_runs = 1;
        options.max_open_index_runs = 1;
        let engine = StoreEngine::open(options).expect("open a fresh root");
        let namespace = NamespaceId([0x44; 32]);

        block_on(engine.submit(create_transaction(namespace, 4))).expect("create");
        // One layer crosses the fan-out ceiling of one, so this seals.
        block_on(engine.submit(push_transaction(namespace, 0xC0, 0xC0, None)))
            .expect("the group after the seal commits");
        assert_eq!(engine.index_maintenance().sealed_runs, 1);

        // That group left a layer of its own, so the next admission is due a
        // second seal — which does not fit.
        let refused = block_on(engine.submit(push_transaction(namespace, 0xC5, 0xC5, None)))
            .expect_err("a second run does not fit under max_index_runs = 1");
        match refused {
            StoreError::LimitExceeded { limit, allowed, .. } => {
                assert_eq!(limit, "max_index_runs");
                assert_eq!(allowed, 1);
            }
            other => panic!("expected LimitExceeded, got {other:?}"),
        }
        assert_eq!(
            engine.index_maintenance().sealed_runs,
            1,
            "the refusal must not have installed a run"
        );
        assert_eq!(
            manifest_runs(temporary.path(), 0, root_uuid_of(temporary.path())).len(),
            1
        );
    }

    /// P1: admission must project the transaction it is deciding about.
    ///
    /// A root-only check reads the state *before* the incoming objects, so with
    /// room for two entries and one already present, a two-object transaction
    /// committed and the store then failed to open. The reopen is the assertion:
    /// a store must never be unable to read back what it accepted.
    #[test]
    fn admission_projects_the_incoming_transaction_into_the_replay_ceiling() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x46; 32]);
        {
            let engine = StoreEngine::open(sealing_options(&serial, temporary.path(), 2))
                .expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 6))).expect("one object");

            let refused = block_on(engine.submit(two_object_push(namespace, 0xE0)))
                .expect_err("two more objects do not fit under a ceiling of two");
            assert!(
                matches!(
                    refused,
                    StoreError::LimitExceeded {
                        limit: "max_active_index_entries",
                        ..
                    }
                ),
                "expected the replay ceiling to refuse, got {refused:?}"
            );
        }
        StoreEngine::open(sealing_options(&serial, temporary.path(), 2))
            .expect("a store must reopen whatever it accepted");
    }

    /// The same projection, for members already admitted into the open group.
    ///
    /// Both submissions are genuinely **in flight**. `submit` is an `async fn`,
    /// so its send happens on the first poll; awaiting one to completion before
    /// starting the other is two groups and not one, and a test written that way
    /// passes with the pending-group projection removed — the refusal follows
    /// from the published root alone. Here the first submission is polled once so
    /// that it reaches `pending`, and the second is decided while it is still
    /// there.
    #[test]
    fn admission_projects_the_open_group_into_the_replay_ceiling() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x47; 32]);
        let mut options = sealing_options(&serial, temporary.path(), 3);
        // The group must stay open across both submissions.
        options.max_group_transactions = 8;
        options.max_group_idle = Duration::from_millis(300);
        {
            let engine = StoreEngine::open(options).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 7))).expect("one object");

            let (first, second) = submit_together(
                engine.submit(two_object_push(namespace, 0xE4)),
                engine.submit(two_object_push(namespace, 0xE6)),
            );
            assert!(
                [&first, &second].iter().any(|outcome| matches!(
                    outcome,
                    Err(StoreError::LimitExceeded {
                        limit: "max_active_index_entries",
                        ..
                    })
                )),
                "five objects must not both be admitted under a ceiling of three: \
                 {first:?} / {second:?}"
            );
        }
        StoreEngine::open(sealing_options(&serial, temporary.path(), 3))
            .expect("a store must reopen whatever it accepted");
    }

    /// P1: the replayability check must not depend on there being a backlog.
    ///
    /// After a seal the layers are empty and everything a reopen would rebuild
    /// lives in the run. An early return on "no layers" therefore admitted work
    /// against a ceiling that was already full: the store accepted it and then
    /// could not reopen.
    #[test]
    fn an_emptied_backlog_does_not_reopen_the_replay_ceiling() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x4A; 32]);
        // Fan-out room to spare, so the seal is driven purely by entry pressure
        // at the third entry and not by the layer count part-way through.
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 3);
            options.max_index_runs = 8;
            options.max_open_index_runs = 8;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 0x0A))).expect("create");
            push_groups(&engine, namespace, 0x2A, 2);

            // Seals the three-entry backlog, then refuses this submission.
            let _ = block_on(engine.submit(push_transaction(namespace, 0x3A, 0x3A, None)));
            let maintenance = engine.index_maintenance();
            assert_eq!(
                (maintenance.sealed_runs, maintenance.unsealed_delta_layers),
                (1, 0),
                "the seal must leave one run and an empty backlog"
            );

            // The admission the early return used to skip entirely.
            let refused = block_on(engine.submit(push_transaction(namespace, 0x3B, 0x3B, None)))
                .expect_err("the run already holds everything the ceiling allows");
            assert!(
                matches!(
                    refused,
                    StoreError::LimitExceeded {
                        limit: "max_active_index_entries",
                        ..
                    }
                ),
                "expected the replay ceiling, got {refused:?}"
            );
        }
        StoreEngine::open(configure()).expect("a store must reopen whatever it accepted");
    }

    /// P1: the byte ceiling is a ceiling too.
    ///
    /// Sized so entries stay far below their own limit and only the encoded byte
    /// total crosses. Recovery rebuilds into one `IndexDelta::from_options`,
    /// which refuses on either.
    #[test]
    fn admission_projects_the_replay_byte_ceiling() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x48; 32]);
        let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
        // Room for a couple of entries and their one section header, and no more.
        options.max_active_index_bytes = crate::index::encoded_bytes_for(2, 1);
        {
            let engine = StoreEngine::open(options).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 8))).expect("one object");
            block_on(engine.submit(push_transaction(namespace, 0xE8, 0xE8, None)))
                .expect("a second object still fits");
            let refused = block_on(engine.submit(push_transaction(namespace, 0xE9, 0xE9, None)))
                .expect_err("a third object exceeds the encoded byte ceiling");
            assert!(
                matches!(
                    refused,
                    StoreError::LimitExceeded {
                        limit: "max_active_index_bytes",
                        ..
                    }
                ),
                "expected the byte ceiling, got {refused:?}"
            );
        }
        let mut reopen = sealing_options(&serial, temporary.path(), 4_000_000);
        reopen.max_active_index_bytes = crate::index::encoded_bytes_for(2, 1);
        StoreEngine::open(reopen).expect("a store must reopen whatever it accepted");
    }

    /// The property the generation split exists for: a run written against the
    /// **active tail** still resolves after recovery seals that tail away.
    ///
    /// This is the case that was unwritable before. Every location in the run
    /// names the tail's logical generation; recovery then moves those frames into
    /// a segment, and the segment inherits the identity rather than taking a
    /// fresh one. The run is queried directly out of the recovered root — not
    /// through the layered index, where the replay delta would shadow it — which
    /// is what a checkpoint reading through the run would do.
    #[test]
    fn a_recovered_runs_locations_still_resolve_to_a_pinned_source() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespace = NamespaceId([0x49; 32]);
        let configure = || {
            let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
            options.max_index_runs = 2;
            options.max_open_index_runs = 2;
            options
        };
        {
            let engine = StoreEngine::open(configure()).expect("open a fresh root");
            block_on(engine.submit(create_transaction(namespace, 9))).expect("create");
            push_groups(&engine, namespace, 0xF0, 1);
            // Two layers cross the fan-out ceiling, so this seals — over
            // locations that name the active tail.
            block_on(engine.submit(push_transaction(namespace, 0xF8, 0xF8, None)))
                .expect("the group after the seal commits");
            assert_eq!(engine.index_maintenance().sealed_runs, 1, "the seal ran");
        }

        let engine = StoreEngine::open(configure()).expect("reopen");
        let root = engine.committed_root();
        let run = root
            .index()
            .sealed_runs()
            .iter()
            .next()
            .expect("the manifest's run is recovered")
            .clone();
        let mut resolved = 0usize;
        for object in [genesis_object().id, ObjectId([0xF0; 32])] {
            let Some(location) = run.get(&IndexKey::new(namespace, object)) else {
                continue;
            };
            resolved += 1;
            assert!(
                root.object_source(0, location.segment_generation)
                    .expect("resolve")
                    .is_some(),
                "the recovered run points at logical generation {} which nothing pins: the \
                 sealed segment did not inherit the tail's identity",
                location.segment_generation
            );
        }
        assert!(
            resolved > 0,
            "the run must answer for the objects it covers"
        );
    }

    /// P2: the run ceilings are per shard, as recovery enforces them.
    #[test]
    fn the_run_ceilings_are_counted_per_shard() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let namespaces = two_shards();
        let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
        options.shard_count = 4;
        options.max_index_runs = 1;
        options.max_open_index_runs = 1;
        let engine = StoreEngine::open(options).expect("open a fresh root");

        for (index, (_, namespace)) in namespaces.iter().enumerate() {
            let tag = 0x20 + index as u8;
            block_on(engine.submit(create_transaction(*namespace, tag))).expect("create");
            block_on(engine.submit(push_transaction(
                *namespace,
                0x30 + index as u8,
                0x30 + index as u8,
                None,
            )))
            .expect("the group after the seal commits");
        }
        assert_eq!(
            engine.index_maintenance().sealed_runs,
            2,
            "each shard owns one run; a per-root count would refuse the second shard its first"
        );
    }

    /// A seal that fails after the device has moved leaves no usable writer.
    ///
    /// The fence inside the run's own write is made to fail. That is the first
    /// durable step of the seal and it happens at admission, before this
    /// transaction has appended anything — so the fault cannot be consumed by a
    /// group append and lands where the test means it to.
    #[cfg(feature = "failpoints")]
    #[test]
    fn a_failed_seal_never_lets_the_writer_continue() {
        let serial = writer_serial();
        let temporary = tempfile::tempdir().expect("tempdir");
        let mut options = sealing_options(&serial, temporary.path(), 4_000_000);
        options.max_index_runs = 1;
        options.max_open_index_runs = 1;
        let engine = StoreEngine::open(options).expect("open a fresh root");
        let namespace = NamespaceId([0x45; 32]);
        block_on(engine.submit(create_transaction(namespace, 5))).expect("create");

        crate::sys::arm(&serial, crate::sys::Fault::FenceEio);
        let failed = block_on(engine.submit(push_transaction(namespace, 0xD0, 0xD0, None)))
            .expect_err("a seal whose fence fails must not report success");
        crate::sys::disarm(&serial);
        assert!(
            matches!(failed, StoreError::ShardPoisoned { .. }),
            "expected the shard to poison, got {failed:?}"
        );

        let next = block_on(engine.submit(push_transaction(namespace, 0xD1, 0xD1, None)))
            .expect_err("a poisoned shard admits no further work");
        assert!(
            matches!(next, StoreError::ShardPoisoned { .. }),
            "expected ShardPoisoned, got {next:?}"
        );
        assert_eq!(
            engine.index_maintenance().sealed_runs,
            0,
            "a failed seal must publish nothing"
        );
    }
}

/// What a checkpoint sealed out of `active/`, when it sealed anything.
struct SealedPrefix {
    generation: u64,
    first: u64,
    filename: String,
    segment_path: PathBuf,
    active_path: PathBuf,
}

/// The manifest a generation names, or the empty one a shard that has never
/// published a manifest implies.
///
/// A root opened fresh has a retained generation and no manifest file: nothing
/// has been sealed and nothing published, so there is no generation to read.
/// The synthesized manifest says exactly that — no retained tail, no runs, a
/// committed prefix of zero — and only **absence** synthesizes. A manifest that
/// exists and does not decode is corrupt, and replacing it would erase the
/// predecessor recovery falls back to.
fn read_manifest_or_empty(
    paths: &crate::segment::ShardPaths,
    generation: u64,
    root_uuid: &[u8; 16],
) -> Result<Manifest, StoreError> {
    match segment::read_manifest(paths, generation, root_uuid) {
        Ok(manifest) => Ok(manifest),
        Err(StoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(Manifest {
                root_uuid: *root_uuid,
                generation,
                base_generation: 0,
                retained_tail_ranges: Vec::new(),
                index_runs: Vec::new(),
                checkpoints: Vec::new(),
                committed_shard_sequence: 0,
            })
        }
        Err(error) => Err(error),
    }
}

/// A journal identity for the journal a checkpoint opens.
///
/// Distinct domain from recovery's so the two cannot collide, and it carries
/// the sequence the journal begins at so a name in a crash image says which
/// checkpoint opened it.
fn fresh_checkpoint_journal_id(root_uuid: [u8; 16], shard: u16, committed: u64) -> [u8; 16] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"levcs-checkpoint-journal-id/v1\0");
    hasher.update(&root_uuid);
    hasher.update(&shard.to_le_bytes());
    hasher.update(&committed.to_le_bytes());
    hasher.update(&now_micros().to_le_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest.as_bytes()[..16]);
    id
}
