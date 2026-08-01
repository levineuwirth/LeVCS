//! `RepoSnapshot`: an immutable committed repository view sharing persistent
//! substructures with the committed root.
//!
//! **Shared file.** Lead owns the signatures (D0); **B1 NamespaceTxn** fills
//! the bodies (scope 2.1, 6-B1).
//!
//! A snapshot must not clone the index; plan §5.1 requires reads to retain the
//! committed generation and share structure, so a snapshot is cheap enough to
//! take per request.
//!
//! # What a snapshot owns
//!
//! Exactly three `Arc` clones and two scalars: the whole [`CommittedRoot`] it
//! was taken from, that root's [`RepoState`] for one namespace, the namespace
//! itself, and the shard topology needed to resolve a generation pin. Nothing
//! is copied out of the root and nothing is recomputed from it, so taking a
//! snapshot is O(1) in the size of the index and allocates nothing at all —
//! `snapshot_allocates_nothing_and_does_not_grow_with_the_index` measures both
//! halves of that claim rather than asserting it in a comment.
//!
//! Holding the whole root, rather than the pieces a reader seems to need, is
//! what makes the generation pins live: `retained_generations` is where the
//! open segment, tail, and projection-artifact file descriptors are owned, and
//! a snapshot that kept only the index would let reclamation unlink the bytes
//! its own locations name.

use std::sync::Arc;

use levcs_core::{ObjectId, ObjectType};

use crate::index::IndexKey;
use crate::options::StoreOptions;
use crate::roots::{CommittedRoot, RepoState};
use crate::types::{NamespaceId, StoreError};

/// One repository's committed logical state at one generation.
pub struct RepoSnapshot {
    /// The captured visibility boundary. Every answer this snapshot gives is
    /// derived from this one value, so two reads through one snapshot cannot
    /// straddle a publication (plan §5.3).
    root: Arc<CommittedRoot>,
    namespace: NamespaceId,
    /// `root.repo(&namespace)` resolved once at capture. Kept because the
    /// accessors below are infallible in the frozen signature: a snapshot may
    /// only exist for a bound repository, and binding is checked where the
    /// snapshot is taken rather than on every read.
    repo: Arc<RepoState>,
    /// Frozen for the life of the root (scope 2.5), so the shard owning this
    /// namespace is derivable and never stored per lookup.
    shard_count: u16,
}

/// Where an object lives, for a reader holding a snapshot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ObjectLocation {
    pub segment_generation: u64,
    pub offset: u64,
    pub len: u64,
    pub object_type: ObjectType,
    pub shard_sequence: u64,
}

impl RepoSnapshot {
    pub(crate) fn new(
        root: Arc<CommittedRoot>,
        namespace: NamespaceId,
        repo: Arc<RepoState>,
        shard_count: u16,
    ) -> Self {
        Self {
            root,
            namespace,
            repo,
            shard_count,
        }
    }

    pub fn namespace(&self) -> NamespaceId {
        self.namespace
    }

    /// The logical federation cursor value, never the physical
    /// `shard_sequence` (plan §4 transaction invariant 8).
    pub fn repo_sequence(&self) -> u64 {
        self.repo.repo_sequence
    }

    pub fn current_authority(&self) -> ObjectId {
        self.repo.current_authority
    }

    pub fn genesis_authority(&self) -> ObjectId {
        self.repo.genesis_authority
    }

    /// The captured root, so a test can prove two snapshots did or did not
    /// come from one publication.
    ///
    /// `#[cfg(test)]` deliberately: there is no reader that needs the root
    /// itself, and a crate-visible accessor with no caller is an invitation to
    /// pass the root around instead of the snapshot.
    #[cfg(test)]
    pub(crate) fn committed_root(&self) -> &Arc<CommittedRoot> {
        &self.root
    }

    /// Locate an object *within this namespace*. Namespace membership, not
    /// global object existence, controls reads: identical bytes in private
    /// repository A do not make an object readable through repository B
    /// (plan §4 resource invariants).
    ///
    /// The returned [`ObjectLocation`] names the **whole certified record**
    /// carrying the object — a complete journal frame, or a digest-bound
    /// staged chunk for an adopted projection — and never the object's bytes
    /// inside it. That is [`crate::index::IndexLocation`]'s contract, restated
    /// here because `offset`/`len` are the frozen field names and read like
    /// object extents: a reader validates the record first and only then
    /// extracts the object, and pointing straight at object bytes would let it
    /// return bytes from a record it never proved complete.
    ///
    /// A hit whose generation the same root does not pin is
    /// [`StoreError::Corruption`], not `Ok(None)`. Those two answers are not
    /// interchangeable: `Ok(None)` says the namespace does not contain the
    /// object, and a reader is entitled to act on that — refuse a fetch, admit
    /// a duplicate write. An index entry naming bytes the root cannot resolve
    /// is instead a root that contradicts itself, and reporting it as absence
    /// would let a retention defect present as ordinary non-membership.
    pub fn locate(&self, id: ObjectId) -> Result<Option<ObjectLocation>, StoreError> {
        let Some(location) = self.root.index().get(&IndexKey::new(self.namespace, id)) else {
            return Ok(None);
        };

        let shard = StoreOptions::shard_of(&self.namespace, self.shard_count);
        if self
            .root
            .object_source(shard, location.segment_generation)?
            .is_none()
        {
            return Err(StoreError::Corruption(format!(
                "namespace {} indexes object {} in shard {shard} generation {}, which the same \
                 committed root does not retain",
                self.namespace.to_hex(),
                hex::encode(id.0),
                location.segment_generation,
            )));
        }

        let object_type = ObjectType::from_u8(location.object_type).map_err(|e| {
            StoreError::Corruption(format!(
                "namespace {} indexes object {} with an unknown object type: {e}",
                self.namespace.to_hex(),
                hex::encode(id.0),
            ))
        })?;

        Ok(Some(ObjectLocation {
            segment_generation: location.segment_generation,
            offset: location.frame_offset,
            len: u64::from(location.frame_len),
            object_type,
            shard_sequence: location.shard_sequence,
        }))
    }
}

/// A counting global allocator, so "a snapshot allocates no index copy" is a
/// measured figure rather than a comment (scope 6-B1 deliverable 8).
///
/// No deployment ever routes an allocation through it: counting is armed per
/// thread and only inside [`measure`], which keeps every other test in this
/// binary — including the concurrent publication tests — on the unmodified
/// `System` path with nothing but an already-resident `Cell` read added.
///
/// Every thread-local here is `const`-initialized and holds no `Drop` type.
/// That is a requirement, not a style: a lazily initialized or droppable
/// thread-local registers a destructor, registration allocates, and an
/// allocator that allocates while recording an allocation recurses until the
/// stack ends.
#[cfg(test)]
pub(crate) mod alloc_probe {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static MEASURING: Cell<bool> = const { Cell::new(false) };
        static BYTES: Cell<u64> = const { Cell::new(0) };
        static BLOCKS: Cell<u64> = const { Cell::new(0) };
    }

    pub(crate) struct Counting;

    #[global_allocator]
    static GLOBAL: Counting = Counting;

    fn record(size: usize) {
        // `try_with`, not `with`: a thread already tearing down its
        // thread-locals still allocates, and panicking inside the allocator
        // would abort the process rather than fail a test.
        let _ = MEASURING.try_with(|measuring| {
            if measuring.get() {
                let _ = BYTES.try_with(|bytes| bytes.set(bytes.get() + size as u64));
                let _ = BLOCKS.try_with(|blocks| blocks.set(blocks.get() + 1));
            }
        });
    }

    // SAFETY: every method forwards to `System` with the same arguments it was
    // given and returns exactly what `System` returned. `record` reads and
    // writes only `Copy` thread-local cells and allocates nothing, so it can
    // neither invalidate a pointer nor re-enter the allocator.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record(layout.size());
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            record(layout.size());
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // A grow is a copy, which is the shape of the defect this whole
            // probe exists to catch, so it counts the destination size rather
            // than the delta.
            record(new_size);
            unsafe { System.realloc(ptr, layout, new_size) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    /// What one measured region allocated. Blocks as well as bytes, because a
    /// zero-sized allocation is still a heap round trip and still proves
    /// something was built rather than shared.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Measured {
        pub(crate) bytes: u64,
        pub(crate) blocks: u64,
    }

    /// Run `body` with allocation counting armed on this thread.
    ///
    /// Call it once and discard the result before measuring anything: the
    /// first pass through a code path pays for one-time lazy initialization
    /// (`arc_swap`'s per-thread debt slot, formatting machinery) that a later
    /// caller never pays and that has nothing to do with the property.
    pub(crate) fn measure<T>(body: impl FnOnce() -> T) -> (T, Measured) {
        BYTES.with(|bytes| bytes.set(0));
        BLOCKS.with(|blocks| blocks.set(0));
        MEASURING.with(|measuring| measuring.set(true));
        let value = body();
        MEASURING.with(|measuring| measuring.set(false));
        let measured = Measured {
            bytes: BYTES.with(Cell::get),
            blocks: BLOCKS.with(Cell::get),
        };
        (value, measured)
    }

    #[test]
    fn the_probe_sees_an_allocation_and_ignores_one_outside_the_window() {
        // Without this the whole deliverable-8 measurement could be vacuous:
        // a probe that counts nothing reports zero for every implementation,
        // including one that clones the entire index.
        let (vector, measured) = measure(|| vec![0u8; 4096]);
        assert_eq!(vector.len(), 4096);
        assert!(
            measured.bytes >= 4096 && measured.blocks >= 1,
            "the probe must observe a 4 KiB allocation inside the window: {measured:?}"
        );

        let ((), quiet) = measure(|| ());
        assert_eq!(
            quiet,
            Measured {
                bytes: 0,
                blocks: 0
            },
            "an empty window allocates nothing"
        );
    }
}
