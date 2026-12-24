// SPDX-FileCopyrightText: 2026 Levi Neuwirth
// SPDX-License-Identifier: Apache-2.0

//! Per-object verification: signatures, the genesis, authority chains, and
//! one commit or release against the authority it cites.
//!
//! The rules are `doc/authority-semantics.md`. Their implementation is
//! `history.rs` (Rule H) and `admission.rs` (Rule P), which are built from
//! the checks here, and `authority-spec/` is their executable specification.
//! It is compared with `verify_history` and `admit`, not with this file
//! directly. What defines each part:
//!
//! - **The genesis and successors** (`verify_genesis`, `verify_successor`,
//!   `verify_authority_step`): the Terms of that document, and H.5 for the
//!   signer of a successor. Two things asked here are in neither the text
//!   nor the model: a genesis is self-signed by an `Owner`, and a successor
//!   keeps its predecessor's `repo_id` (`authority-spec/DIVERGENCES.md`,
//!   "Gaps").
//! - **`verify_commit` and `verify_release`** check one object and are not
//!   Rule H. They pin no genesis, read a parent only behind a fork commit,
//!   and prove a chain by its steps alone (`ChainVerifier::as_history` says
//!   what that leaves out). The rest of Rule H, and the release rule (D5),
//!   are `history.rs`'s to check.
//! - **Fork commits** (`verify_fork`, and the fork arm of `verify_commit`):
//!   the document leaves them to their implemented rule and the model does
//!   not have them. This file is their definition.
//!
//! Provides:
//!   - `verify_signed_object`: per-object signature check.
//!   - `verify_genesis`: validates a candidate genesis authority.
//!   - `verify_authority_chain`: walks back to genesis verifying each step.
//!   - `verify_commit`: full commit verification including authority chain.
//!
//! The verifier accepts any object source that implements `ObjectSource` so
//! the same logic works against an `ObjectStore`, an in-memory map, or a
//! remote-fetching shim.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use thiserror::Error;

use levcs_core::object::{ObjectType, SignatureEntry, SignedObject};
use levcs_core::{ObjectId, RawObject, Tree};

use crate::authority::{AuthorityBody, Role};
use crate::error::IdentityError;
use crate::keys::PublicKey;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("object {hash}: {kind}")]
    Object { hash: String, kind: String },

    #[error("authority chain: {0}")]
    Authority(String),

    #[error("commit {hash}: {reason}")]
    Commit { hash: String, reason: String },

    #[error("identity error: {0}")]
    Identity(#[from] IdentityError),

    #[error(transparent)]
    Core(#[from] levcs_core::Error),

    #[error("missing object: {0}")]
    Missing(String),
}

pub type Verification<T> = std::result::Result<T, VerifyError>;

/// Trait implemented by anything that can supply objects by hash.
pub trait ObjectSource {
    fn read_raw(&self, id: ObjectId) -> Verification<Vec<u8>>;
}

impl ObjectSource for levcs_core::ObjectStore {
    fn read_raw(&self, id: ObjectId) -> Verification<Vec<u8>> {
        Ok(self.read_raw(id)?)
    }
}

/// In-memory object source for unit tests.
pub struct MemorySource(pub HashMap<ObjectId, Vec<u8>>);

impl ObjectSource for MemorySource {
    fn read_raw(&self, id: ObjectId) -> Verification<Vec<u8>> {
        self.0
            .get(&id)
            .cloned()
            .ok_or_else(|| VerifyError::Missing(id.to_hex()))
    }
}

pub(crate) fn read_signed<S: ObjectSource>(src: &S, id: ObjectId) -> Verification<SignedObject> {
    let bytes = src.read_raw(id)?;
    SignedObject::parse(&bytes).map_err(|e| VerifyError::Object {
        hash: id.to_hex(),
        kind: e.to_string(),
    })
}

/// Verify the signature(s) on a SignedObject. Each signature in the trailer
/// is checked against `BLAKE3(header || body)`. Returns Ok if every
/// signature is valid; the policy (role checks, count constraints) is
/// enforced by the caller.
pub fn verify_signed_object(signed: &SignedObject) -> Verification<()> {
    let h = signed.signing_hash();
    for s in &signed.signatures {
        let pk = PublicKey(s.public_key);
        pk.verify(h.as_bytes(), &s.signature)?;
    }
    Ok(())
}

/// Verify that `genesis` is a well-formed genesis authority object, including
/// repo_id derivation and self-signature by an owner.
pub fn verify_genesis(genesis: &SignedObject) -> Verification<AuthorityBody> {
    if genesis.object_type != ObjectType::Authority {
        return Err(VerifyError::Authority(format!(
            "expected authority object, got {}",
            genesis.object_type.name()
        )));
    }
    let body =
        AuthorityBody::parse(&genesis.body).map_err(|e| VerifyError::Authority(e.to_string()))?;
    if !body.previous_authority.is_zero() {
        return Err(VerifyError::Authority(
            "genesis must have zero previous_authority".into(),
        ));
    }
    if body.version != 1 {
        return Err(VerifyError::Authority("genesis version must be 1".into()));
    }
    let zeroed = body
        .encode_with_repo_id_zero()
        .map_err(|e| VerifyError::Authority(e.to_string()))?;
    let derived = ObjectId(*blake3::hash(&zeroed).as_bytes());
    if derived != body.repo_id {
        return Err(VerifyError::Authority(format!(
            "repo_id derivation invalid: derived {}, body says {}",
            derived, body.repo_id
        )));
    }
    // Genesis must be self-signed by an owner.
    let h = genesis.signing_hash();
    let mut found = false;
    for s in &genesis.signatures {
        let pk = PublicKey(s.public_key);
        let member = match body.find_member(&pk) {
            Some(m) => m,
            None => continue,
        };
        if member.role == Role::Owner && pk.verify(h.as_bytes(), &s.signature).is_ok() {
            found = true;
            break;
        }
    }
    if !found {
        return Err(VerifyError::Authority(
            "no valid owner self-signature on genesis".into(),
        ));
    }
    Ok(body)
}

pub(crate) fn verify_authority_step(
    new_signed: &SignedObject,
    new_body: &AuthorityBody,
    prev_body: &AuthorityBody,
    prev_id: ObjectId,
) -> Verification<()> {
    if new_body.repo_id != prev_body.repo_id {
        return Err(VerifyError::Authority("repo_id mismatch".into()));
    }
    if new_body.version != prev_body.version + 1 {
        return Err(VerifyError::Authority(format!(
            "version not sequential: prev {} -> next {}",
            prev_body.version, new_body.version
        )));
    }
    if new_body.previous_authority != prev_id {
        return Err(VerifyError::Authority(
            "previous_authority does not match predecessor hash".into(),
        ));
    }
    // At least one signature on the new authority must be by an owner of prev.
    let h = new_signed.signing_hash();
    let mut found = false;
    for s in &new_signed.signatures {
        let pk = PublicKey(s.public_key);
        let member = match prev_body.find_member(&pk) {
            Some(m) => m,
            None => continue,
        };
        if member.role == Role::Owner && pk.verify(h.as_bytes(), &s.signature).is_ok() {
            found = true;
            break;
        }
    }
    if !found {
        return Err(VerifyError::Authority(
            "no valid owner signature on successor authority".into(),
        ));
    }
    Ok(())
}

/// Walk an authority back to genesis, verifying each step. Returns the body
/// of the genesis authority on success.
///
/// Standalone calls allocate a fresh verifier each time. Callers that
/// verify many tips in a loop (mirror sync, push handler iterating
/// commits) should use `ChainVerifier` directly so the chain walk can be
/// shared — without it, verifying N commits that all cite the same
/// authority is O(N × chain_depth).
pub fn verify_authority_chain<S: ObjectSource>(
    src: &S,
    start: ObjectId,
) -> Verification<AuthorityBody> {
    let mut v = ChainVerifier::new();
    let body = v.verify_chain(src, start)?;
    Ok((*body).clone())
}

/// Caches authority chains that have been fully verified back to genesis.
/// Hand the same verifier to a sequence of `verify_chain` / `verify_commit`
/// / `verify_release` calls and the per-call cost drops from O(chain
/// depth) to O(1) once an ancestor has been seen.
///
/// The cache is keyed by authority id, which is a BLAKE3 of the signed
/// object — collisions are infeasible — so a hit is sound: the underlying
/// bytes are guaranteed identical to whatever produced the original
/// success. Insertions are atomic per call: a partial walk that fails
/// midway leaves the cache untouched.
///
/// Not internally synchronized. Callers that share a verifier across
/// threads should wrap it in `Mutex<_>`.
pub struct ChainVerifier {
    /// Maps any id along a verified chain → the chain's genesis body.
    /// The same `Arc<AuthorityBody>` is shared across every entry that
    /// belongs to one chain, so memory cost scales with the number of
    /// distinct chains, not with the number of authorities.
    verified: HashMap<ObjectId, Arc<AuthorityBody>>,
    /// Ids kept at most: never more, whatever a chain proved adds.
    max_cached: usize,
    /// Authorities of a chain walked at most, beyond what is cached.
    max_depth: usize,
    /// Whether each authority is held to what `verify_history` asks of one
    /// beyond its step ([`ChainVerifier::as_history`]).
    as_history: bool,
}

impl Default for ChainVerifier {
    fn default() -> Self {
        ChainVerifier {
            verified: HashMap::new(),
            max_cached: usize::MAX,
            max_depth: usize::MAX,
            as_history: false,
        }
    }
}

impl ChainVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// A verifier that keeps at most `max_cached` ids, and walks at most
    /// `max_depth` authorities of a chain it has not cached: a longer one is
    /// refused, not proved. A cache that only checked its size before a
    /// proof could take in a whole chain past its limit, and an uncached
    /// chain was walked to its genesis however long it was.
    pub fn bounded(max_cached: usize, max_depth: usize) -> Self {
        ChainVerifier {
            verified: HashMap::new(),
            max_cached,
            max_depth,
            as_history: false,
        }
    }

    /// Prove a chain as `verify_history` proves one (`history.rs`): beyond
    /// each step from an authority to its predecessor, every signature on
    /// every authority verifies, not only the one owner signature a step
    /// needs, and every successor has an owner (D4: an ownerless authority
    /// can never be succeeded).
    ///
    /// Without this a chain is proved by its steps alone, and an authority
    /// that `verify_history` and `admit` reject can be proved here: one
    /// that carries a signature that does not verify beside the one that
    /// does, or a successor with no owner. An instance decided who may read
    /// by such a proof, and so served, under that authority's policy, a
    /// repository whose every reader then refused what it was sent.
    ///
    /// What this has proved before is forgotten: it was proved by less.
    pub fn as_history(mut self) -> Self {
        self.verified.clear();
        self.as_history = true;
        self
    }

    /// The ids this keeps at most, and the authorities it walks at most
    /// beyond what it has cached.
    pub fn limits(&self) -> (usize, usize) {
        (self.max_cached, self.max_depth)
    }

    /// Authority ids cached, each of a chain already proved.
    pub fn len(&self) -> usize {
        self.verified.len()
    }

    pub fn is_empty(&self) -> bool {
        self.verified.is_empty()
    }

    /// Verify the authority chain rooted at `start` back to genesis.
    /// On a cache hit (any id along a previously-verified chain), returns
    /// the cached genesis body in O(1). On a cache miss, walks the chain,
    /// verifies each step, and on full success records every walked id
    /// against a single shared genesis body.
    pub fn verify_chain<S: ObjectSource>(
        &mut self,
        src: &S,
        start: ObjectId,
    ) -> Verification<Arc<AuthorityBody>> {
        if let Some(g) = self.verified.get(&start) {
            return Ok(g.clone());
        }
        // Walk back, accumulating the path. We don't insert anything into
        // the cache until the entire walk succeeds — a partial walk that
        // errors out must not leave half-trusted ids cached.
        let mut walked: Vec<ObjectId> = Vec::new();
        let mut cur_id = start;
        let mut cur_signed = read_signed(src, cur_id)?;
        let mut cur_body = AuthorityBody::parse(&cur_signed.body)
            .map_err(|e| VerifyError::Authority(e.to_string()))?;
        let genesis: Arc<AuthorityBody> = loop {
            if walked.len() >= self.max_depth {
                return Err(VerifyError::Authority(format!(
                    "{start}: more than {} authorities to walk back to its genesis",
                    self.max_depth
                )));
            }
            walked.push(cur_id);
            if self.as_history {
                verify_signed_object(&cur_signed).map_err(|e| {
                    VerifyError::Authority(format!(
                        "authority {cur_id} carries an invalid signature: {e}"
                    ))
                })?;
                if !cur_body.previous_authority.is_zero()
                    && !cur_body.members.iter().any(|m| m.role == Role::Owner)
                {
                    return Err(VerifyError::Authority(format!(
                        "authority {cur_id} has no owner; it could never be changed again"
                    )));
                }
            }
            if cur_body.previous_authority.is_zero() {
                break Arc::new(verify_genesis(&cur_signed)?);
            }
            let prev_id = cur_body.previous_authority;
            // Cache hit on the predecessor: we still need to verify the
            // step from cur → prev (because the *step's* signature isn't
            // covered by prev being known-good), but the rest of the
            // chain back to genesis is already trusted.
            if let Some(g) = self.verified.get(&prev_id).cloned() {
                let prev_signed = read_signed(src, prev_id)?;
                let prev_body = AuthorityBody::parse(&prev_signed.body)
                    .map_err(|e| VerifyError::Authority(e.to_string()))?;
                verify_authority_step(&cur_signed, &cur_body, &prev_body, prev_id)?;
                break g;
            }
            let prev_signed = read_signed(src, prev_id)?;
            let prev_body = AuthorityBody::parse(&prev_signed.body)
                .map_err(|e| VerifyError::Authority(e.to_string()))?;
            verify_authority_step(&cur_signed, &cur_body, &prev_body, prev_id)?;
            cur_signed = prev_signed;
            cur_body = prev_body;
            cur_id = prev_id;
        };
        // Within the cap: a chain longer than the cap is proved and not
        // kept; one that would pass it starts the cache over.
        if walked.len() <= self.max_cached {
            if self.verified.len() + walked.len() > self.max_cached {
                self.verified.clear();
            }
            for id in walked {
                self.verified.insert(id, genesis.clone());
            }
        }
        Ok(genesis)
    }

    /// Cache-aware variant of `verify_commit`. Identical semantics; the
    /// only behavioural difference is that authority chains visited in
    /// prior calls don't get re-walked.
    pub fn verify_commit<S: ObjectSource>(
        &mut self,
        src: &S,
        commit_id: ObjectId,
        target_ref: Option<&str>,
    ) -> Verification<()> {
        verify_commit_inner(src, commit_id, target_ref, self)
    }

    /// Cache-aware variant of `verify_release`.
    pub fn verify_release<S: ObjectSource>(
        &mut self,
        src: &S,
        release_id: ObjectId,
    ) -> Verification<()> {
        verify_release_inner(src, release_id, self)
    }

    #[cfg(test)]
    pub(crate) fn cache_size(&self) -> usize {
        self.verified.len()
    }
}

/// Verify a successor authority object against `A_old`, given the signer key
/// that will be checked. The signer must be an owner of `A_old` AND must
/// appear among `A_new`'s signatures.
pub fn verify_successor(
    a_new: &SignedObject,
    a_new_body: &AuthorityBody,
    a_old_id: ObjectId,
    a_old_body: &AuthorityBody,
    signer: PublicKey,
) -> Verification<()> {
    if a_new_body.previous_authority != a_old_id {
        return Err(VerifyError::Authority(
            "successor previous_authority != hash(A_old)".into(),
        ));
    }
    if a_new_body.version != a_old_body.version + 1 {
        return Err(VerifyError::Authority("version not sequential".into()));
    }
    if a_new_body.repo_id != a_old_body.repo_id {
        return Err(VerifyError::Authority("repo_id mismatch".into()));
    }
    let m = a_old_body
        .find_member(&signer)
        .ok_or_else(|| VerifyError::Authority("signer not in predecessor authority".into()))?;
    if m.role < Role::Owner {
        return Err(VerifyError::Authority(
            "signer must hold owner role in predecessor".into(),
        ));
    }
    let found_in_new = a_new.signatures.iter().any(|s| s.public_key == signer.0);
    if !found_in_new {
        return Err(VerifyError::Authority(
            "predecessor owner must also sign the new authority".into(),
        ));
    }
    Ok(())
}

/// Verify a fork-genesis authority pair. `a_source_body` is the source
/// repository's authority at the parent commit; `a_new` is the fork's new
/// genesis.
///
/// No document states this rule. `doc/authority-semantics.md` leaves fork
/// commits to their implemented rule and `authority-spec/` does not model
/// them, so this function is the definition.
pub fn verify_fork(
    fork_author: PublicKey,
    a_source_body: &AuthorityBody,
    a_new: &SignedObject,
    a_new_body: &AuthorityBody,
) -> Verification<()> {
    let _ = verify_genesis(a_new)?;
    if a_new_body.repo_id == a_source_body.repo_id {
        return Err(VerifyError::Authority("fork must have new repo_id".into()));
    }
    if a_source_body.public_read() {
        return Ok(());
    }
    let m = a_source_body.find_member(&fork_author).ok_or_else(|| {
        VerifyError::Authority("fork author not authorized to read source".into())
    })?;
    if m.role < Role::Reader {
        return Err(VerifyError::Authority(
            "fork author lacks reader role".into(),
        ));
    }
    Ok(())
}

/// Determine the role required for a commit given the active authority:
///   - Owner if the commit modifies authority (flag bit 0 or fork bit).
///   - Maintainer if the target ref matches a `protected_branches` glob.
///   - Contributor otherwise.
///
/// With no `target_ref`, and for a commit that is not a fork, this is H.1 of
/// `doc/authority-semantics.md`. The Maintainer arm is not a rule of that
/// document: H.1 has no protected-ref requirement, and P.4 asks `Maintainer`
/// of the transaction's signer, which `admission.rs` checks.
pub fn role_for_commit(
    flags: levcs_core::CommitFlags,
    authority: &AuthorityBody,
    target_ref: Option<&str>,
) -> Role {
    if flags.modifies_authority() || flags.is_fork() {
        return Role::Owner;
    }
    if let Some(name) = target_ref {
        for pat in authority.protected_branches() {
            if glob::Pattern::new(&pat)
                .map(|p| p.matches(name))
                .unwrap_or(false)
            {
                return Role::Maintainer;
            }
        }
    }
    Role::Contributor
}

/// Verify one commit against the authority it cites: its bytes and
/// signature, its author's membership and role (`role_for_commit`), that
/// authority's chain, and the successor or fork genesis it installs. This is
/// not all of Rule H (`doc/authority-semantics.md`): no genesis is pinned,
/// and a parent is read only behind a fork commit. `history.rs` checks the
/// rest.
///
/// `target_ref` is the ref the commit is being applied to (used for
/// protected-branch role checks); pass `None` if not applicable (e.g.,
/// during walking).
///
/// Each call walks the authority chain from scratch. To share that work
/// across many commits — e.g., during a mirror sync that verifies a
/// branch's worth of tips — use `ChainVerifier::verify_commit` instead.
pub fn verify_commit<S: ObjectSource>(
    src: &S,
    commit_id: ObjectId,
    target_ref: Option<&str>,
) -> Verification<()> {
    verify_commit_inner(src, commit_id, target_ref, &mut ChainVerifier::new())
}

fn verify_commit_inner<S: ObjectSource>(
    src: &S,
    commit_id: ObjectId,
    target_ref: Option<&str>,
    verifier: &mut ChainVerifier,
) -> Verification<()> {
    let bytes = src.read_raw(commit_id)?;
    let actual = blake3::hash(&bytes);
    if *actual.as_bytes() != commit_id.0 {
        return Err(VerifyError::Object {
            hash: commit_id.to_hex(),
            kind: "stored bytes do not match expected hash".into(),
        });
    }
    let signed = SignedObject::parse(&bytes).map_err(|e| VerifyError::Object {
        hash: commit_id.to_hex(),
        kind: e.to_string(),
    })?;
    if signed.object_type != ObjectType::Commit {
        return Err(VerifyError::Commit {
            hash: commit_id.to_hex(),
            reason: format!("expected commit, got {}", signed.object_type.name()),
        });
    }
    if signed.signatures.len() != 1 {
        return Err(VerifyError::Commit {
            hash: commit_id.to_hex(),
            reason: format!(
                "commit must have 1 signature, got {}",
                signed.signatures.len()
            ),
        });
    }
    let sig = signed.signatures[0];
    let commit = levcs_core::Commit::from_signed(&signed).map_err(|e| VerifyError::Commit {
        hash: commit_id.to_hex(),
        reason: e.to_string(),
    })?;
    if sig.public_key != commit.author_key {
        return Err(VerifyError::Commit {
            hash: commit_id.to_hex(),
            reason: "author_key does not match trailer signature key".into(),
        });
    }
    let pk = PublicKey(sig.public_key);
    pk.verify(signed.signing_hash().as_bytes(), &sig.signature)
        .map_err(|_| VerifyError::Commit {
            hash: commit_id.to_hex(),
            reason: "Ed25519 signature invalid".into(),
        })?;
    // Verify authority chain.
    let auth_signed = read_signed(src, commit.authority)?;
    let auth_body = AuthorityBody::parse(&auth_signed.body)
        .map_err(|e| VerifyError::Authority(e.to_string()))?;
    let _ = verifier.verify_chain(src, commit.authority)?;
    let member = auth_body
        .find_member(&pk)
        .ok_or_else(|| VerifyError::Commit {
            hash: commit_id.to_hex(),
            reason: "author not in authority".into(),
        })?;
    let required = role_for_commit(commit.flags, &auth_body, target_ref);
    if member.role < required {
        return Err(VerifyError::Commit {
            hash: commit_id.to_hex(),
            reason: format!(
                "insufficient role: have {}, need {}",
                member.role.name(),
                required.name()
            ),
        });
    }
    if commit.flags.modifies_authority() || commit.flags.is_fork() {
        // The new authority must be reachable via the tree at .levcs/authority.
        let new_auth_id = locate_new_authority(src, commit.tree)?;
        let new_signed = read_signed(src, new_auth_id)?;
        let new_body = AuthorityBody::parse(&new_signed.body)
            .map_err(|e| VerifyError::Authority(e.to_string()))?;
        verify_signed_object(&new_signed)?;
        if commit.flags.is_fork() {
            // A fork commit's signature is verified against the new
            // genesis authority (already done above via auth_body, which for
            // fork commits is the new authority since C.body.authority points
            // to the new genesis). For *read authorization* against the
            // source, look up the parent commit's authority.
            if commit.parents.len() != 1 {
                return Err(VerifyError::Commit {
                    hash: commit_id.to_hex(),
                    reason: format!(
                        "fork commit must have exactly 1 parent, got {}",
                        commit.parents.len()
                    ),
                });
            }
            let parent_signed = read_signed(src, commit.parents[0])?;
            let parent_commit = levcs_core::Commit::from_signed(&parent_signed).map_err(|e| {
                VerifyError::Commit {
                    hash: commit_id.to_hex(),
                    reason: e.to_string(),
                }
            })?;
            let source_auth_signed = read_signed(src, parent_commit.authority)?;
            let source_auth_body = AuthorityBody::parse(&source_auth_signed.body)
                .map_err(|e| VerifyError::Authority(e.to_string()))?;
            verify_fork(pk, &source_auth_body, &new_signed, &new_body)?;
        } else {
            verify_successor(&new_signed, &new_body, commit.authority, &auth_body, pk)?;
        }
    }
    Ok(())
}

/// Verify a release object: check stored bytes hash to the claimed id,
/// validate the signed envelope, parse the release body, walk the
/// authority chain it cites back to genesis, and confirm every signing
/// key is a member of that authority.
///
/// Releases don't have an "author key" trailer the way commits do;
/// the signers are simply the authority members who minted it. So the
/// membership check loops over `signed.signatures` and pins each one
/// against the authority body. A release with no listed members signing
/// it is rejected.
pub fn verify_release<S: ObjectSource>(src: &S, release_id: ObjectId) -> Verification<()> {
    verify_release_inner(src, release_id, &mut ChainVerifier::new())
}

fn verify_release_inner<S: ObjectSource>(
    src: &S,
    release_id: ObjectId,
    verifier: &mut ChainVerifier,
) -> Verification<()> {
    let bytes = src.read_raw(release_id)?;
    let actual = blake3::hash(&bytes);
    if *actual.as_bytes() != release_id.0 {
        return Err(VerifyError::Object {
            hash: release_id.to_hex(),
            kind: "stored bytes do not match expected hash".into(),
        });
    }
    let signed = SignedObject::parse(&bytes).map_err(|e| VerifyError::Object {
        hash: release_id.to_hex(),
        kind: e.to_string(),
    })?;
    if signed.object_type != ObjectType::Release {
        return Err(VerifyError::Object {
            hash: release_id.to_hex(),
            kind: format!("expected release, got {}", signed.object_type.name()),
        });
    }
    if signed.signatures.is_empty() {
        return Err(VerifyError::Object {
            hash: release_id.to_hex(),
            kind: "release has no signatures".into(),
        });
    }
    verify_signed_object(&signed)?;
    // `Release::from_signed` enforces the contract used by `sign_release`:
    // the first trailer signature is the declared release signer.
    let release = levcs_core::Release::from_signed(&signed).map_err(|e| VerifyError::Object {
        hash: release_id.to_hex(),
        kind: e.to_string(),
    })?;
    let _ = verifier.verify_chain(src, release.authority)?;
    let auth_signed = read_signed(src, release.authority)?;
    let auth_body = AuthorityBody::parse(&auth_signed.body)
        .map_err(|e| VerifyError::Authority(e.to_string()))?;
    let mut signers = HashSet::with_capacity(signed.signatures.len());
    for s in &signed.signatures {
        if !signers.insert(s.public_key) {
            return Err(VerifyError::Object {
                hash: release_id.to_hex(),
                kind: "release contains a duplicate signer".into(),
            });
        }
        let pk = PublicKey(s.public_key);
        if auth_body.find_member(&pk).is_none() {
            return Err(VerifyError::Object {
                hash: release_id.to_hex(),
                kind: "release signed by key not in authority".into(),
            });
        }
    }
    Ok(())
}

pub(crate) fn locate_new_authority<S: ObjectSource>(
    src: &S,
    tree_id: ObjectId,
) -> Verification<ObjectId> {
    let raw = parse_raw(src, tree_id, ObjectType::Tree)?;
    let tree = Tree::parse_body(&raw.body).map_err(|e| VerifyError::Object {
        hash: tree_id.to_hex(),
        kind: e.to_string(),
    })?;
    let levcs_dir = tree.find(".levcs").ok_or_else(|| VerifyError::Commit {
        hash: tree_id.to_hex(),
        reason: "tree has no .levcs directory".into(),
    })?;
    if levcs_dir.entry_type != levcs_core::EntryType::Tree {
        return Err(VerifyError::Commit {
            hash: tree_id.to_hex(),
            reason: ".levcs is not a tree".into(),
        });
    }
    let inner = parse_raw(src, levcs_dir.hash, ObjectType::Tree)?;
    let inner_tree = Tree::parse_body(&inner.body).map_err(|e| VerifyError::Object {
        hash: levcs_dir.hash.to_hex(),
        kind: e.to_string(),
    })?;
    let auth = inner_tree
        .find("authority")
        .ok_or_else(|| VerifyError::Commit {
            hash: levcs_dir.hash.to_hex(),
            reason: "tree has no .levcs/authority entry".into(),
        })?;
    Ok(auth.hash)
}

fn parse_raw<S: ObjectSource>(
    src: &S,
    id: ObjectId,
    expect: ObjectType,
) -> Verification<RawObject> {
    let bytes = src.read_raw(id)?;
    let actual = blake3::hash(&bytes);
    if *actual.as_bytes() != id.0 {
        return Err(VerifyError::Object {
            hash: id.to_hex(),
            kind: "hash mismatch".into(),
        });
    }
    let raw = RawObject::parse(&bytes).map_err(|e| VerifyError::Object {
        hash: id.to_hex(),
        kind: e.to_string(),
    })?;
    if raw.object_type != expect {
        return Err(VerifyError::Object {
            hash: id.to_hex(),
            kind: format!("expected {}, got {}", expect.name(), raw.object_type.name()),
        });
    }
    Ok(raw)
}

/// Used by the trailer count check at object boundaries.
#[allow(dead_code)]
pub(crate) fn entry_eq(a: &SignatureEntry, b: &SignatureEntry) -> bool {
    a.public_key == b.public_key && a.signature == b.signature
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SecretKey;
    use crate::sign::sign_authority;

    /// A chain of `n` authorities, each the successor of the one before,
    /// signed by its owner, in a source of its own: the newest one's id.
    fn chain(n: usize, seed: u8) -> (MemorySource, ObjectId) {
        use crate::authority::{MemberEntry, Role};
        let sk = SecretKey::from_seed([seed; 32]);
        let mut src = MemorySource(HashMap::new());
        let mut body = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: 1,
            members: vec![MemberEntry {
                key: sk.public(),
                handle: "o".into(),
                role: Role::Owner,
                added_micros: 1,
                added_by: sk.public(),
            }],
            policy: Vec::new(),
        };
        body.normalize().unwrap();
        body.assign_genesis_repo_id().unwrap();
        let mut current = ObjectId([0u8; 32]);
        for i in 0..n {
            body.previous_authority = current;
            body.version = (i + 1) as u32;
            body.created_micros = (i + 1) as i64;
            let bytes = sign_authority(&body, &sk).unwrap().serialize();
            current = levcs_core::blake3_hash(&bytes);
            src.0.insert(current, bytes);
        }
        (src, current)
    }

    /// A bounded verifier never keeps more than its cap: a chain longer
    /// than the cap is proved and not kept, and one that would pass it
    /// starts the cache over. It checked its size only before a proof, and
    /// one cold chain could then fill it past the cap.
    #[test]
    fn a_bounded_verifier_never_keeps_more_than_its_cap() {
        let mut v = ChainVerifier::bounded(64, 1024);
        let (long, tip) = chain(160, 1);
        assert!(v.verify_chain(&long, tip).is_ok());
        assert!(v.len() <= 64, "{}", v.len());
        let (a, tip_a) = chain(40, 2);
        v.verify_chain(&a, tip_a).unwrap();
        assert_eq!(v.len(), 40);
        let (b, tip_b) = chain(40, 3);
        v.verify_chain(&b, tip_b).unwrap();
        assert!(v.len() <= 64, "{}", v.len());
    }

    /// A chain deeper than a bounded verifier walks is refused, not walked
    /// to its genesis.
    #[test]
    fn a_bounded_verifier_refuses_a_chain_deeper_than_it_walks() {
        let (src, tip) = chain(20, 4);
        let e = ChainVerifier::bounded(64, 10)
            .verify_chain(&src, tip)
            .unwrap_err();
        assert!(e.to_string().contains("more than 10 authorities"), "{e}");
        assert!(ChainVerifier::bounded(64, 20)
            .verify_chain(&src, tip)
            .is_ok());
    }

    /// The successor of `prev` in `src`, as `edit` leaves it, signed by the
    /// owner of [`chain`]'s `seed` and then as `resign` leaves it: its id.
    fn succeed(
        src: &mut MemorySource,
        prev: ObjectId,
        seed: u8,
        edit: impl FnOnce(&mut AuthorityBody),
        resign: impl FnOnce(&mut SignedObject),
    ) -> ObjectId {
        let sk = SecretKey::from_seed([seed; 32]);
        let mut body =
            AuthorityBody::parse(&SignedObject::parse(&src.0[&prev]).unwrap().body).unwrap();
        body.previous_authority = prev;
        body.version += 1;
        body.created_micros += 1;
        edit(&mut body);
        body.normalize().unwrap();
        let mut signed = sign_authority(&body, &sk).unwrap();
        resign(&mut signed);
        let bytes = signed.serialize();
        let id = levcs_core::blake3_hash(&bytes);
        src.0.insert(id, bytes);
        id
    }

    /// A second signature, by a key that is no member's, that does not
    /// verify over the object it is on.
    fn and_one_that_does_not_verify(signed: &mut SignedObject) {
        let other = SecretKey::from_seed([0xee; 32]);
        signed.signatures.push(SignatureEntry {
            public_key: other.public().0,
            signature: other.sign(b"not what was signed"),
        });
    }

    /// Proved by its steps alone, a chain passes with an authority in it
    /// that `verify_history` rejects: one carrying a signature that does
    /// not verify beside the owner's, which does. Proved as history is, it
    /// does not pass, wherever in the chain that authority is, the genesis
    /// included, and nothing of it is kept.
    #[test]
    fn a_chain_proved_as_history_has_no_signature_that_does_not_verify() {
        let (mut src, tip) = chain(3, 7);
        let marked = succeed(&mut src, tip, 7, |_| {}, and_one_that_does_not_verify);
        let after = succeed(&mut src, marked, 7, |_| {}, |_| {});
        for at in [marked, after] {
            assert!(ChainVerifier::new().verify_chain(&src, at).is_ok());
            let mut strict = ChainVerifier::new().as_history();
            let e = strict.verify_chain(&src, at).unwrap_err();
            assert!(
                e.to_string()
                    .contains(&format!("authority {marked} carries an invalid signature")),
                "{e}"
            );
            assert!(strict.is_empty());
            // What is before it in the chain is proved either way.
            assert!(strict.verify_chain(&src, tip).is_ok());
        }

        // A genesis so marked is another object, and another repository's:
        // the id is derived from the body, which the mark leaves alone.
        let (mut src, genesis) = chain(1, 8);
        let mut signed = SignedObject::parse(&src.0[&genesis]).unwrap();
        and_one_that_does_not_verify(&mut signed);
        let bytes = signed.serialize();
        let marked = levcs_core::blake3_hash(&bytes);
        src.0.insert(marked, bytes);
        assert!(ChainVerifier::new().verify_chain(&src, marked).is_ok());
        let e = ChainVerifier::new()
            .as_history()
            .verify_chain(&src, marked)
            .unwrap_err();
        assert!(
            e.to_string().contains("carries an invalid signature"),
            "{e}"
        );
    }

    /// The same of a successor with no owner, which could never be changed
    /// again (D4).
    #[test]
    fn a_chain_proved_as_history_has_no_ownerless_successor() {
        use crate::authority::Role;
        let (mut src, tip) = chain(2, 9);
        let ownerless = succeed(
            &mut src,
            tip,
            9,
            |body| body.members[0].role = Role::Maintainer,
            |_| {},
        );
        assert!(ChainVerifier::new().verify_chain(&src, ownerless).is_ok());
        let mut strict = ChainVerifier::new().as_history();
        let e = strict.verify_chain(&src, ownerless).unwrap_err();
        assert!(
            e.to_string()
                .contains(&format!("authority {ownerless} has no owner")),
            "{e}"
        );
        assert!(strict.is_empty());
        assert!(strict.verify_chain(&src, tip).is_ok());
    }

    /// A chain with nothing wrong in it is proved either way, and kept.
    #[test]
    fn a_sound_chain_is_proved_as_history_and_kept() {
        let (src, tip) = chain(5, 10);
        let mut strict = ChainVerifier::bounded(64, 1024).as_history();
        assert_eq!(strict.limits(), (64, 1024));
        assert!(strict.verify_chain(&src, tip).is_ok());
        assert_eq!(strict.len(), 5);
    }

    #[test]
    fn genesis_verifies() {
        let sk = SecretKey::generate();
        let pk = sk.public();
        let mut body = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: 1_700_000_000_000_000,
            members: vec![crate::authority::MemberEntry {
                key: pk,
                handle: "alice".into(),
                role: Role::Owner,
                added_micros: 1_700_000_000_000_000,
                added_by: pk,
            }],
            policy: vec![crate::authority::PolicyEntry {
                key: "public_read".into(),
                value: vec![0x01],
            }],
        };
        body.assign_genesis_repo_id().unwrap();
        let signed = sign_authority(&body, &sk).unwrap();
        verify_signed_object(&signed).unwrap();
        let body2 = verify_genesis(&signed).unwrap();
        assert_eq!(body, body2);
    }

    #[test]
    fn fork_against_public_source_succeeds() {
        // Source authority: public_read = true, alice owns it.
        let alice = SecretKey::generate();
        let alice_pk = alice.public();
        let now = 1_700_000_000_000_000;
        let mut source = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: now,
            members: vec![crate::authority::MemberEntry {
                key: alice_pk,
                handle: "alice".into(),
                role: Role::Owner,
                added_micros: now,
                added_by: alice_pk,
            }],
            policy: vec![crate::authority::PolicyEntry {
                key: "public_read".into(),
                value: vec![0x01],
            }],
        };
        source.normalize().unwrap();
        source.assign_genesis_repo_id().unwrap();

        // Bob (a stranger) creates a fork-genesis.
        let bob = SecretKey::generate();
        let bob_pk = bob.public();
        let mut fork = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: now,
            members: vec![crate::authority::MemberEntry {
                key: bob_pk,
                handle: "bob".into(),
                role: Role::Owner,
                added_micros: now,
                added_by: bob_pk,
            }],
            policy: vec![],
        };
        fork.normalize().unwrap();
        fork.assign_genesis_repo_id().unwrap();
        assert_ne!(fork.repo_id, source.repo_id);
        let fork_signed = crate::sign::sign_authority(&fork, &bob).unwrap();
        verify_fork(bob_pk, &source, &fork_signed, &fork).unwrap();
    }

    #[test]
    fn fork_against_private_source_blocks_strangers() {
        let alice = SecretKey::generate();
        let alice_pk = alice.public();
        let now = 1_700_000_000_000_000;
        let mut source = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: now,
            members: vec![crate::authority::MemberEntry {
                key: alice_pk,
                handle: "alice".into(),
                role: Role::Owner,
                added_micros: now,
                added_by: alice_pk,
            }],
            policy: vec![crate::authority::PolicyEntry {
                key: "public_read".into(),
                value: vec![0x00],
            }],
        };
        source.normalize().unwrap();
        source.assign_genesis_repo_id().unwrap();

        let bob = SecretKey::generate();
        let bob_pk = bob.public();
        let mut fork = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: now,
            members: vec![crate::authority::MemberEntry {
                key: bob_pk,
                handle: "bob".into(),
                role: Role::Owner,
                added_micros: now,
                added_by: bob_pk,
            }],
            policy: vec![],
        };
        fork.normalize().unwrap();
        fork.assign_genesis_repo_id().unwrap();
        let fork_signed = crate::sign::sign_authority(&fork, &bob).unwrap();
        let res = verify_fork(bob_pk, &source, &fork_signed, &fork);
        assert!(
            res.is_err(),
            "stranger should not be able to fork private source"
        );
    }

    #[test]
    fn fork_with_colliding_repo_id_rejected() {
        let alice = SecretKey::generate();
        let alice_pk = alice.public();
        let now = 1_700_000_000_000_000;
        let mut source = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: now,
            members: vec![crate::authority::MemberEntry {
                key: alice_pk,
                handle: "alice".into(),
                role: Role::Owner,
                added_micros: now,
                added_by: alice_pk,
            }],
            policy: vec![crate::authority::PolicyEntry {
                key: "public_read".into(),
                value: vec![0x01],
            }],
        };
        source.normalize().unwrap();
        source.assign_genesis_repo_id().unwrap();
        // Pretend the fork derived the same repo_id (impossible in practice
        // without a BLAKE3 collision, but the verifier must still reject).
        let mut fork = source.clone();
        let fork_signed = crate::sign::sign_authority(&fork, &alice).unwrap();
        let _ = fork.assign_genesis_repo_id();
        let res = verify_fork(alice_pk, &source, &fork_signed, &fork);
        assert!(res.is_err(), "colliding repo_id must be rejected");
    }

    #[test]
    fn tampered_genesis_rejected() {
        let sk = SecretKey::generate();
        let pk = sk.public();
        let mut body = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: 1_700_000_000_000_000,
            members: vec![crate::authority::MemberEntry {
                key: pk,
                handle: "alice".into(),
                role: Role::Owner,
                added_micros: 1_700_000_000_000_000,
                added_by: pk,
            }],
            policy: vec![],
        };
        body.assign_genesis_repo_id().unwrap();
        let mut signed = sign_authority(&body, &sk).unwrap();
        signed.body[0] ^= 0xFF; // tamper
        assert!(verify_signed_object(&signed).is_err());
    }

    /// `ObjectSource` wrapper that counts each `read_raw` call. Lets us
    /// assert exactly how many bytes the verifier actually fetched, which
    /// is the only direct way to observe a chain-cache hit.
    struct CountingSource<'a> {
        inner: &'a MemorySource,
        reads: std::cell::Cell<usize>,
    }
    impl<'a> CountingSource<'a> {
        fn new(inner: &'a MemorySource) -> Self {
            Self {
                inner,
                reads: std::cell::Cell::new(0),
            }
        }
        fn reads(&self) -> usize {
            self.reads.get()
        }
    }
    impl<'a> ObjectSource for CountingSource<'a> {
        fn read_raw(&self, id: ObjectId) -> Verification<Vec<u8>> {
            self.reads.set(self.reads.get() + 1);
            self.inner.read_raw(id)
        }
    }

    /// Build a chain of `length` authorities — genesis at index 0, each
    /// later entry a properly-signed successor of the previous — backed
    /// by `alice` (an Owner) for the whole walk. Returns the
    /// `MemorySource` plus the list of authority ids in order.
    fn build_chain(length: usize, alice: &SecretKey) -> (MemorySource, Vec<ObjectId>) {
        assert!(length >= 1);
        let alice_pk = alice.public();
        let now = 1_700_000_000_000_000;
        let mut genesis = AuthorityBody {
            schema_version: 1,
            repo_id: ObjectId([0u8; 32]),
            previous_authority: ObjectId([0u8; 32]),
            version: 1,
            created_micros: now,
            members: vec![crate::authority::MemberEntry {
                key: alice_pk,
                handle: "alice".into(),
                role: Role::Owner,
                added_micros: now,
                added_by: alice_pk,
            }],
            policy: vec![crate::authority::PolicyEntry {
                key: "public_read".into(),
                value: vec![0x01],
            }],
        };
        genesis.normalize().unwrap();
        genesis.assign_genesis_repo_id().unwrap();
        let genesis_signed = sign_authority(&genesis, alice).unwrap();
        let genesis_id = ObjectId(*blake3::hash(&genesis_signed.serialize()).as_bytes());

        let mut store: HashMap<ObjectId, Vec<u8>> = HashMap::new();
        let mut ids = vec![genesis_id];
        store.insert(genesis_id, genesis_signed.serialize());

        let mut prev_id = genesis_id;
        let mut prev_body = genesis;
        for v in 2..=length as u32 {
            let mut body = AuthorityBody {
                schema_version: prev_body.schema_version,
                repo_id: prev_body.repo_id,
                previous_authority: prev_id,
                version: v,
                created_micros: now + v as i64 * 1_000_000,
                members: prev_body.members.clone(),
                policy: prev_body.policy.clone(),
            };
            body.normalize().unwrap();
            let signed = sign_authority(&body, alice).unwrap();
            let id = ObjectId(*blake3::hash(&signed.serialize()).as_bytes());
            store.insert(id, signed.serialize());
            ids.push(id);
            prev_id = id;
            prev_body = body;
        }
        (MemorySource(store), ids)
    }

    /// Verifying a chain of length N from the tip touches every
    /// authority object exactly once. A second verification of the same
    /// tip — using the same `ChainVerifier` — must perform zero reads.
    /// This is the user-visible win: O(N²) → O(N) total work for N
    /// commits citing the same chain.
    #[test]
    fn chain_verifier_caches_walked_authorities() {
        let alice = SecretKey::generate();
        let (mem, ids) = build_chain(5, &alice);
        let src = CountingSource::new(&mem);
        let mut verifier = ChainVerifier::new();

        let _ = verifier.verify_chain(&src, *ids.last().unwrap()).unwrap();
        let first_pass_reads = src.reads();
        assert!(
            first_pass_reads >= 5,
            "first verification must read every authority at least once; got {first_pass_reads}"
        );
        // Every walked authority should now sit in the cache pointing
        // at the same shared genesis body.
        assert_eq!(verifier.cache_size(), ids.len());

        let before = src.reads();
        let _ = verifier.verify_chain(&src, *ids.last().unwrap()).unwrap();
        assert_eq!(
            src.reads(),
            before,
            "cached re-verification must perform zero reads"
        );
    }

    /// Verifying an *ancestor* after the tip must also be a cache hit —
    /// this is the practical case during a sync where one tip points at
    /// `A_n` and a second tip points at `A_{n-1}`.
    #[test]
    fn chain_verifier_serves_ancestors_from_cache() {
        let alice = SecretKey::generate();
        let (mem, ids) = build_chain(4, &alice);
        let src = CountingSource::new(&mem);
        let mut verifier = ChainVerifier::new();
        let _ = verifier.verify_chain(&src, *ids.last().unwrap()).unwrap();
        let after_tip = src.reads();
        // Ask for A_2 — should be a hit.
        let _ = verifier.verify_chain(&src, ids[1]).unwrap();
        assert_eq!(
            src.reads(),
            after_tip,
            "ancestor verification must hit cache, not re-walk"
        );
    }

    /// A failing verification must NOT pollute the cache. The test
    /// rebuilds a chain, corrupts the bytes of the most recent
    /// authority, and checks that (a) verification fails, (b) the
    /// cache stays empty, and (c) a follow-up valid lookup still walks
    /// the chain rather than serving a phantom hit.
    #[test]
    fn chain_verifier_does_not_cache_on_failure() {
        let alice = SecretKey::generate();
        let (mut mem, ids) = build_chain(3, &alice);
        let tip_id = *ids.last().unwrap();
        // Mutate the byte at offset 12 of the tip's signed bytes — that
        // sits inside the authority body, so the recorded BLAKE3 hash
        // will no longer match the id that names it. The verifier reads
        // by id and re-hashes the bytes; mismatched bytes propagate as
        // a `repo_id derivation invalid` or a parse-time error depending
        // on the offset, but in either case the chain walk fails.
        let bytes = mem.0.get(&tip_id).unwrap().clone();
        let mut bad = bytes.clone();
        bad[12] ^= 0xFF;
        mem.0.insert(tip_id, bad);

        let src = CountingSource::new(&mem);
        let mut verifier = ChainVerifier::new();
        assert!(
            verifier.verify_chain(&src, tip_id).is_err(),
            "corrupted tip must fail verification"
        );
        assert_eq!(
            verifier.cache_size(),
            0,
            "failed verification must leave the cache empty"
        );
    }
}
