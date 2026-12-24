// SPDX-FileCopyrightText: 2026 Levi Neuwirth
// SPDX-License-Identifier: Apache-2.0

//! Repository: top-level structure that bundles object store, refs, index,
//! and working-tree access. The on-disk layout (`doc/format.md`, "Repository
//! on disk") is:
//!
//! ```text
//! .levcs/
//!   config
//!   HEAD
//!   index
//!   merge.toml
//!   objects/
//!   refs/
//!     branches/
//!     releases/
//!     remote/
//!     authority/
//!   cache/
//!   hooks/
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, IoExt, Result};
use crate::hash::{blake3_hash, ObjectId};
use crate::ignore::{always_ignored, Ignore};
use crate::index::{Index, IndexEntry, IndexEntryFlags};
use crate::lock::RepoLock;
use crate::object::{ObjectType, RawObject, SignedObject};
use crate::refs::{Head, Refs};
use crate::store::ObjectStore;
use crate::tree::{EntryType, FileMode, Tree, TreeEntry};
use crate::worktree::{self, Found, Perms, Worktree};

pub const LEVCS_DIR: &str = ".levcs";

/// A file a tree puts in a working tree: its checked repository-relative
/// path, its blob, and whether it is executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeFile {
    pub path: String,
    pub blob: ObjectId,
    pub executable: bool,
}

impl TreeFile {
    /// The permissions the tree gives this file.
    pub fn perms(&self) -> Perms {
        if self.executable {
            Perms::Executable
        } else {
            Perms::Regular
        }
    }
}

/// What a walk of the working tree found at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Walked {
    File,
    /// Never followed, never recorded.
    Symlink,
}

/// Work that is not committed, at `path`, which a move of the working tree
/// would destroy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsaved {
    pub path: String,
    pub why: &'static str,
}

/// A version only the index holds, as [`Repository::staged_only`] finds it:
/// its path, its blob, and why the working tree is not known to hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedOnly {
    pub path: String,
    pub blob: ObjectId,
    pub why: &'static str,
}

/// How the index differs from HEAD at a path: a change staged and not
/// committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Staged {
    /// Tracked, and not in HEAD.
    New,
    /// Tracked, and not as HEAD has it: other bytes, or another executable
    /// bit.
    Changed,
    /// In HEAD, and no longer tracked.
    Forgotten,
}

/// How a file differs from one tree to another: see
/// [`Repository::diff_trees`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeChange {
    Added,
    /// Other bytes, or another executable bit.
    Modified,
    Deleted,
}

impl TreeChange {
    /// `A`, `M` or `D`.
    pub fn letter(self) -> char {
        match self {
            TreeChange::Added => 'A',
            TreeChange::Modified => 'M',
            TreeChange::Deleted => 'D',
        }
    }
}

/// A move of the working tree from one tree to another, checked whole by
/// [`Repository::plan_checkout`] before anything is written.
#[derive(Clone, Debug, Default)]
pub struct CheckoutPlan {
    /// Files to write, in the target's version.
    pub write: Vec<TreeFile>,
    /// Files the target does not have, each still as committed.
    pub remove: Vec<String>,
    /// Staged changes to paths the move does not touch, carried into the
    /// index rebuilt from the target: an entry to keep, or `None` for a path
    /// no longer tracked.
    pub carry: Vec<(String, Option<IndexEntry>)>,
}

impl CheckoutPlan {
    /// Keep, in `index` (rebuilt from the target), the staged changes the
    /// move carried over.
    pub fn carry_into(&self, index: &mut Index) {
        for (path, entry) in &self.carry {
            match entry {
                Some(e) => index.upsert(e.clone()),
                None => {
                    index.remove(path);
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Repository {
    pub workdir: PathBuf,
    pub levcs_dir: PathBuf,
    pub objects: ObjectStore,
    pub refs: Refs,
}

impl Repository {
    /// Create a new empty repository skeleton at `workdir/.levcs/`. Does not
    /// write an authority object — that is the responsibility of the
    /// `levcs init` command in `levcs-cli` (which needs identity bits).
    pub fn init_skeleton(workdir: impl Into<PathBuf>) -> Result<Self> {
        let workdir = workdir.into();
        let levcs_dir = workdir.join(LEVCS_DIR);
        if levcs_dir.exists() {
            return Err(Error::RepositoryExists(levcs_dir));
        }
        for sub in [
            "objects",
            "refs/branches",
            "refs/releases",
            "refs/remote",
            "refs/authority",
            "cache/releases",
            "hooks",
        ] {
            let p = levcs_dir.join(sub);
            fs::create_dir_all(&p).ctx(p)?;
        }
        // Default config (empty TOML)
        let config_path = levcs_dir.join("config");
        if !config_path.exists() {
            fs::write(&config_path, b"# levcs repository config\n").ctx(config_path)?;
        }
        Ok(Self::open_at(workdir, levcs_dir))
    }

    /// Search upward from `start` for a `.levcs/` directory.
    pub fn discover(start: impl AsRef<Path>) -> Result<Self> {
        let start = start.as_ref();
        let mut cur = if start.is_absolute() {
            start.to_path_buf()
        } else {
            std::env::current_dir()?.join(start)
        };
        if let Ok(c) = cur.canonicalize() {
            cur = c;
        }
        loop {
            let candidate = cur.join(LEVCS_DIR);
            if candidate.is_dir() {
                let workdir = cur.clone();
                return Ok(Self::open_at(workdir, candidate));
            }
            if !cur.pop() {
                return Err(Error::NotARepository);
            }
        }
    }

    fn open_at(workdir: PathBuf, levcs_dir: PathBuf) -> Self {
        let objects = ObjectStore::new(levcs_dir.join("objects"));
        let refs = Refs::new(levcs_dir.clone());
        Self {
            workdir,
            levcs_dir,
            objects,
            refs,
        }
    }

    pub fn index_path(&self) -> PathBuf {
        self.levcs_dir.join("index")
    }
    pub fn config_path(&self) -> PathBuf {
        self.levcs_dir.join("config")
    }
    pub fn ignore_path(&self) -> PathBuf {
        self.workdir.join(".levcsignore")
    }

    /// Take the repository lock, waiting for any other holder. See
    /// [`crate::lock`] for what it covers and what it does not.
    pub fn lock(&self) -> Result<RepoLock> {
        RepoLock::acquire(&self.levcs_dir)
    }

    /// Take the repository lock if it is free.
    pub fn try_lock(&self) -> Result<Option<RepoLock>> {
        RepoLock::try_acquire(&self.levcs_dir)
    }

    pub fn read_index(&self) -> Result<Index> {
        Index::read_from(&self.index_path())
    }

    pub fn index_exists(&self) -> bool {
        self.index_path().is_file()
    }

    pub fn write_index(&self, idx: &Index) -> Result<()> {
        idx.write_to(&self.index_path())
    }

    pub fn read_ignore(&self) -> Ignore {
        match fs::read_to_string(self.ignore_path()) {
            Ok(s) => Ignore::parse(&s),
            Err(_) => Ignore::parse(""),
        }
    }

    /// Hash a working-tree file as a blob (without writing to the store).
    pub fn hash_blob(bytes: &[u8]) -> ObjectId {
        // Reproduces the framing logic without depending on Blob to avoid a
        // circular feel. Same logic as Blob::serialize().
        let blob = crate::blob::Blob::new(bytes.to_vec());
        blob.object_id()
    }

    /// Read the current authority hash from `refs/authority/current`.
    pub fn current_authority(&self) -> Result<Option<ObjectId>> {
        self.refs.read("refs/authority/current")
    }

    pub fn set_current_authority(&self, id: ObjectId) -> Result<()> {
        self.refs.write("refs/authority/current", id)
    }

    pub fn genesis_authority(&self) -> Result<Option<ObjectId>> {
        self.refs.read("refs/authority/genesis")
    }

    pub fn set_genesis_authority(&self, id: ObjectId) -> Result<()> {
        self.refs.write("refs/authority/genesis", id)
    }

    /// Every regular file and every symlink in the working tree, by
    /// repository-relative path, excluding `.levcs/` and ignored paths. A
    /// link is never followed, into a directory or otherwise. Anything
    /// else (a fifo, a socket) is passed over.
    ///
    /// Walked with a stack of directories, not by recursion: a checkout of
    /// a received tree can nest deeper than a thread's stack goes.
    pub fn walk_workdir_entries(&self) -> Result<Vec<(String, Walked)>> {
        let mut out = Vec::new();
        let ignore = self.read_ignore();
        let base = &self.workdir;
        let mut dirs = vec![base.clone()];
        while let Some(dir) = dirs.pop() {
            for ent in fs::read_dir(&dir).ctx(dir.clone())? {
                let ent = ent.ctx(dir.clone())?;
                let path = ent.path();
                let rel = path.strip_prefix(base).unwrap();
                if always_ignored(rel) {
                    continue;
                }
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if ignore.is_ignored(&rel_str) {
                    continue;
                }
                let ft = ent.file_type().ctx(path.clone())?;
                if ft.is_dir() {
                    dirs.push(path);
                } else if ft.is_symlink() {
                    out.push((rel_str, Walked::Symlink));
                } else if ft.is_file() {
                    out.push((rel_str, Walked::File));
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// The regular files of [`Self::walk_workdir_entries`], as absolute
    /// paths. Symlinks are not among them: they used to be, and every
    /// reader followed them, so a link to a file outside the repository
    /// put that file's bytes into history.
    pub fn walk_workdir(&self) -> Result<Vec<PathBuf>> {
        Ok(self
            .walk_workdir_entries()?
            .into_iter()
            .filter(|(_, k)| *k == Walked::File)
            .map(|(rel, _)| self.workdir.join(rel))
            .collect())
    }

    /// The tree of the files the index tracks, written with every tree
    /// beneath it; returns the root tree's id. Each directory's tree is
    /// written before its parent's, deepest first, from a map of every
    /// directory by path, not by recursion.
    pub fn build_tree_from_index(&self, idx: &Index) -> Result<ObjectId> {
        let mut dirs: BTreeMap<String, Tree> = BTreeMap::new();
        dirs.insert(String::new(), Tree::new());
        for e in &idx.entries {
            if !e.flags.is_tracked() {
                continue;
            }
            // Never commit a tree that checkout would refuse. `track` checks
            // too; this covers an index written before it did.
            worktree::components(&e.path)
                .map_err(|err| Error::Other(format!("cannot commit: {err}")))?;
            let (dir, name) = split_parent(&e.path);
            let mut d = dir;
            while !dirs.contains_key(d) {
                dirs.insert(d.to_string(), Tree::new());
                d = split_parent(d).0;
            }
            dirs.get_mut(dir).unwrap().entries.push(TreeEntry {
                name: name.to_string(),
                entry_type: EntryType::Blob,
                mode: mode_from_index(e.mode),
                hash: e.blob_hash,
            });
        }
        let mut deepest_first: Vec<String> = dirs.keys().cloned().collect();
        deepest_first.sort_by_key(|d| std::cmp::Reverse(d.matches('/').count() + 1));
        for d in deepest_first {
            if d.is_empty() {
                continue;
            }
            let id = write_tree(self, dirs.remove(&d).unwrap())?;
            let (parent, name) = split_parent(&d);
            dirs.get_mut(parent).unwrap().entries.push(TreeEntry {
                name: name.to_string(),
                entry_type: EntryType::Tree,
                mode: FileMode::REGULAR,
                hash: id,
            });
        }
        return write_tree(self, dirs.remove("").unwrap());

        fn write_tree(repo: &Repository, mut tree: Tree) -> Result<ObjectId> {
            tree.sort_and_validate()?;
            repo.objects.write_raw(&tree.serialize())
        }
    }

    /// Each entry of `tree_id` and of every tree beneath it, depth first in
    /// tree order, with its path below `prefix` ("" for none). `visit` says
    /// whether to go into an entry that is a tree. Refused before it is
    /// built: a path longer than [`worktree::MAX_PATH_BYTES`], and an entry
    /// past [`worktree::MAX_TREE_ENTRIES`], each place a shared subtree
    /// recurs counted.
    ///
    /// Walked with a stack of trees, not by recursion: a received tree can
    /// nest deeper than a thread's stack goes.
    pub fn walk_tree(
        &self,
        tree_id: ObjectId,
        prefix: &str,
        mut visit: impl FnMut(&str, &TreeEntry) -> Result<bool>,
    ) -> Result<()> {
        let entries = |id| -> Result<std::vec::IntoIter<TreeEntry>> {
            let raw = self.objects.read_typed(id, ObjectType::Tree)?;
            Ok(Tree::parse_body(&raw.body)?.entries.into_iter())
        };
        let mut stack = vec![(prefix.to_string(), entries(tree_id)?)];
        let mut visited = 0;
        while let Some((dir, rest)) = stack.last_mut() {
            let Some(e) = rest.next() else {
                stack.pop();
                continue;
            };
            visited += 1;
            if visited > worktree::MAX_TREE_ENTRIES {
                return Err(worktree::too_many_entries(tree_id));
            }
            let path = if dir.is_empty() {
                e.name.clone()
            } else if dir.len() + 1 + e.name.len() > worktree::MAX_PATH_BYTES {
                return Err(worktree::too_long(dir));
            } else {
                format!("{dir}/{}", e.name)
            };
            if visit(&path, &e)? && e.entry_type == EntryType::Tree {
                stack.push((path, entries(e.hash)?));
            }
        }
        Ok(())
    }

    /// Every file `tree_id` would put in a working tree, each path checked
    /// by [`worktree::components`]. `prefix` is where the tree goes,
    /// relative to the working tree; "" is its root. At the root, the
    /// tree's own `.levcs` entry is synthetic history (an authority, a merge
    /// record) and is skipped, so that it never overwrites the repository's
    /// metadata. Any other component named `.levcs` refuses the whole tree.
    pub fn tree_files(&self, tree_id: ObjectId, prefix: &str) -> Result<Vec<TreeFile>> {
        let mut out = Vec::new();
        if !prefix.is_empty() {
            worktree::components(prefix)?;
        }
        // Each name is checked where the walk reaches it, so every
        // component of a path has been checked by the time its file is.
        self.walk_tree(tree_id, prefix, |path, e| {
            if path == ".levcs" {
                return Ok(false);
            }
            if path.len() > worktree::MAX_PATH_BYTES {
                return Err(worktree::too_long(path));
            }
            worktree::component(&e.name, path)?;
            if e.entry_type == EntryType::Blob {
                out.push(TreeFile {
                    path: path.to_string(),
                    blob: e.hash,
                    executable: e.mode.is_executable(),
                });
            }
            Ok(true)
        })?;
        Ok(out)
    }

    /// Write every file of `tree_id` into the working tree at `dest`.
    ///
    /// The whole tree is listed and checked before the first write: its
    /// names, every blob read and checked against its hash, and no
    /// directory on the way a symlink.
    /// Each file is then written by [`Worktree`], which never follows a
    /// symlink and replaces rather than writes through a link. A failure
    /// therefore leaves nothing written, short of a working tree changed
    /// while the checkout runs. Callers move HEAD, refs and the index only
    /// after this returns.
    pub fn checkout_tree(&self, tree_id: ObjectId, dest: &Path) -> Result<()> {
        self.checkout_files(&self.tree_files(tree_id, "")?, dest)
    }

    /// Write `files` into the working tree at `dest`, as
    /// [`Self::checkout_tree`] does: every path and blob is checked before
    /// the first write. For a selection from several trees or subtrees (a
    /// path-restricted `construct`), which must be checked whole too.
    pub fn checkout_files(&self, files: &[TreeFile], dest: &Path) -> Result<()> {
        let wt = Worktree::open(dest)?;
        // Read twice rather than held: a tree can be larger than memory
        // should hold, and the second read is from the page cache. The
        // first is charged to the files' content, so a checkout of more
        // than a working tree may hold stops before it writes.
        let mut content = ContentBudget::default();
        for f in files {
            self.charge_blob(f.blob, &mut content)?;
        }
        wt.preflight(files.iter().map(|f| f.path.as_str()))?;
        for f in files {
            let blob = self.objects.read_typed(f.blob, ObjectType::Blob)?;
            wt.write_file(&f.path, &blob.body, f.perms())?;
        }
        Ok(())
    }

    /// The files of `tree` by path; none for no tree.
    fn files_by_path(&self, tree: Option<ObjectId>) -> Result<BTreeMap<String, TreeFile>> {
        Ok(match tree {
            Some(t) if !t.is_zero() => self
                .tree_files(t, "")?
                .into_iter()
                .map(|f| (f.path.clone(), f))
                .collect(),
            _ => BTreeMap::new(),
        })
    }

    /// Everything not committed: staged changes, and every path HEAD's tree
    /// or the index tracks whose working-tree state is not HEAD's. Each
    /// tracked path is read directly, ignored or not. A merge starts only
    /// over a clean tree.
    ///
    /// This used to compare the working tree with the index, so staged work
    /// counted as clean, and through the ignore-filtered walk, so a tracked
    /// file matching an ignore pattern counted as deleted.
    pub fn uncommitted(&self, head_tree: Option<ObjectId>, index: &Index) -> Result<Vec<Unsaved>> {
        let wt = Worktree::open(&self.workdir)?;
        let head = self.files_by_path(head_tree)?;
        let mut out: Vec<Unsaved> = staged(&head, index).into_iter().map(|(u, _)| u).collect();
        let mut seen: HashSet<String> = out.iter().map(|u| u.path.clone()).collect();
        for (path, f) in &head {
            if seen.contains(path) {
                continue;
            }
            let found = wt.read(path)?;
            if !holds(&found, f) {
                out.push(Unsaved {
                    path: path.clone(),
                    why: changed(&found),
                });
                seen.insert(path.clone());
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// The work not committed that writing `files` into the working tree
    /// would destroy, by path: a file whose bytes or executable bit are
    /// neither HEAD's (`head_tree`, or none) nor the ones to be written,
    /// and a link or a directory where a file would go. A missing file, one
    /// as HEAD has it, and one already as it is to be written lose nothing.
    /// The index is not read: writing a file does not change it.
    pub fn would_overwrite(
        &self,
        head_tree: Option<ObjectId>,
        files: &[TreeFile],
    ) -> Result<Vec<Unsaved>> {
        let wt = Worktree::open(&self.workdir)?;
        let head = self.files_by_path(head_tree)?;
        let mut lost = Vec::new();
        for f in files {
            if let Some(why) = unsaved_at(&wt, &head, &f.path, Some(f))? {
                lost.push(Unsaved {
                    path: f.path.clone(),
                    why,
                });
            }
        }
        Ok(lost)
    }

    /// The work not committed that removing `paths` from the working tree
    /// would destroy, by path: a file whose bytes or executable bit are not
    /// HEAD's (`head_tree`, or none), whether HEAD has the file or not, and
    /// a link or a directory there. A missing file and one as HEAD has it
    /// lose nothing; `levcs construct` brings the second back. A version
    /// only the index holds is not committed either, and is lost with it.
    pub fn would_remove(
        &self,
        head_tree: Option<ObjectId>,
        paths: &[String],
    ) -> Result<Vec<Unsaved>> {
        let wt = Worktree::open(&self.workdir)?;
        let head = self.files_by_path(head_tree)?;
        let mut lost = Vec::new();
        for path in paths {
            if let Some(why) = unsaved_at(&wt, &head, path, None)? {
                lost.push(Unsaved {
                    path: path.clone(),
                    why,
                });
            }
        }
        Ok(lost)
    }

    /// The versions only `index` holds at `paths`: a tracked path whose
    /// staged blob and executable bit are neither HEAD's (`head_tree`, or
    /// none) nor what the working tree holds there. Untracking such a path
    /// drops the one reference to that version, and a later `gc` removes
    /// it. A path not tracked holds none. A working file that cannot be
    /// read cannot be shown to hold the version, so its path is listed.
    pub fn staged_only(
        &self,
        head_tree: Option<ObjectId>,
        index: &Index,
        paths: &[String],
    ) -> Result<Vec<StagedOnly>> {
        let wt = Worktree::open(&self.workdir)?;
        let head = self.files_by_path(head_tree)?;
        let mut out = Vec::new();
        for path in paths {
            let Some(e) = index.find(path).filter(|e| e.flags.is_tracked()) else {
                continue;
            };
            let staged_as = (e.blob_hash, e.mode & 0o111 != 0);
            if head.get(path).map(|f| (f.blob, f.executable)) == Some(staged_as) {
                continue;
            }
            let why = match wt.read(path) {
                Ok(Found::File { bytes, executable }) => {
                    if (crate::blob::Blob::new(bytes).object_id(), executable) == staged_as {
                        continue;
                    }
                    "in neither HEAD nor the working file"
                }
                Ok(_) => "in neither HEAD nor the working file",
                Err(e) => match unreadable(e)? {
                    Unreadable::Permission => "the working file is unreadable (permission denied)",
                    Unreadable::Io => "the working file is unreadable (an I/O error)",
                },
            };
            out.push(StagedOnly {
                path: path.clone(),
                blob: e.blob_hash,
                why,
            });
        }
        Ok(out)
    }

    /// The changes staged in `index` against `head_tree` (HEAD's tree, or
    /// none), by path: the staged work a move refuses to overwrite, as
    /// `status` reports it.
    pub fn staged_changes(
        &self,
        head_tree: Option<ObjectId>,
        index: &Index,
    ) -> Result<Vec<(String, Staged)>> {
        let head = self.files_by_path(head_tree)?;
        let mut out: Vec<(String, Staged)> = staged(&head, index)
            .into_iter()
            .map(|(u, entry)| {
                let kind = match entry {
                    None => Staged::Forgotten,
                    Some(_) if head.contains_key(&u.path) => Staged::Changed,
                    Some(_) => Staged::New,
                };
                (u.path, kind)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// The files that differ from tree `from` to tree `to` (none, or the
    /// zero id, for an empty tree), sorted by path. A file that becomes a
    /// directory, or the reverse, is deleted at one path and added at the
    /// others. A subtree with the same id on both sides is not read, so a
    /// commit's changes cost what it changed, not the size of its tree. The
    /// top-level `.levcs` entry is history (an authority, a merge record),
    /// not a file, and is left out, as [`Self::tree_files`] leaves it out.
    pub fn diff_trees(
        &self,
        from: Option<ObjectId>,
        to: Option<ObjectId>,
    ) -> Result<Vec<(String, TreeChange)>> {
        let entries = |id: Option<ObjectId>| -> Result<BTreeMap<String, TreeEntry>> {
            Ok(match id {
                Some(id) if !id.is_zero() => {
                    let raw = self.objects.read_typed(id, ObjectType::Tree)?;
                    Tree::parse_body(&raw.body)?
                        .entries
                        .into_iter()
                        .map(|e| (e.name.clone(), e))
                        .collect()
                }
                _ => BTreeMap::new(),
            })
        };
        let blob = |e: Option<&TreeEntry>| {
            e.filter(|e| e.entry_type == EntryType::Blob)
                .map(|e| (e.hash, e.mode.is_executable()))
        };
        let subtree = |e: Option<&TreeEntry>| {
            e.filter(|e| e.entry_type == EntryType::Tree)
                .map(|e| e.hash)
        };
        let mut out = Vec::new();
        // Walked with a stack, as `walk_tree` is, and bounded as it is.
        let mut stack = vec![(String::new(), from, to)];
        let mut visited = 0;
        while let Some((dir, a, b)) = stack.pop() {
            let (a, b) = (entries(a)?, entries(b)?);
            let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for name in names {
                visited += 1;
                if visited > worktree::MAX_TREE_ENTRIES {
                    return Err(worktree::too_many_entries(to.unwrap_or_default()));
                }
                if dir.is_empty() && name == LEVCS_DIR {
                    continue;
                }
                let path = if dir.is_empty() {
                    name.clone()
                } else if dir.len() + 1 + name.len() > worktree::MAX_PATH_BYTES {
                    return Err(worktree::too_long(&dir));
                } else {
                    format!("{dir}/{name}")
                };
                let (ea, eb) = (a.get(name), b.get(name));
                match (blob(ea), blob(eb)) {
                    (Some(x), Some(y)) if x != y => out.push((path.clone(), TreeChange::Modified)),
                    (Some(_), None) => out.push((path.clone(), TreeChange::Deleted)),
                    (None, Some(_)) => out.push((path.clone(), TreeChange::Added)),
                    _ => {}
                }
                let (ta, tb) = (subtree(ea), subtree(eb));
                if ta != tb {
                    stack.push((path, ta, tb));
                }
            }
        }
        out.sort_by(|x, y| x.0.cmp(&y.0));
        Ok(out)
    }

    /// Plan moving the working tree from `from` (HEAD's tree, or none) to
    /// `to`, refusing anything that would destroy work not committed:
    /// staged changes, a file changed or deleted since HEAD that the move
    /// rewrites or removes, an untracked file or a link where the target has
    /// a file. A file both trees have alike is not touched, so changes to it
    /// are carried over. Nothing is written here.
    ///
    /// A switch and a fast-forward used to write the target over all of it,
    /// and leave behind the files the target does not have.
    pub fn plan_checkout(
        &self,
        from: Option<ObjectId>,
        to: ObjectId,
        index: &Index,
    ) -> Result<std::result::Result<CheckoutPlan, Vec<Unsaved>>> {
        let wt = Worktree::open(&self.workdir)?;
        let head = self.files_by_path(from)?;
        let target = self.files_by_path(Some(to))?;
        let mut lost = Vec::new();
        let mut plan = CheckoutPlan::default();
        // Staged work the move would overwrite is refused; on a path the
        // move does not touch it is carried into the rebuilt index.
        let touched = |p: &String| {
            head.get(p).map(|f| (f.blob, f.executable))
                != target.get(p).map(|f| (f.blob, f.executable))
        };
        for (unsaved, entry) in staged(&head, index) {
            if touched(&unsaved.path) {
                lost.push(unsaved);
            } else {
                plan.carry.push((unsaved.path, entry));
            }
        }
        let paths: BTreeSet<&String> = head.keys().chain(target.keys()).collect();
        for path in paths {
            let (h, t) = (head.get(path), target.get(path));
            if h.map(|f| (f.blob, f.executable)) == t.map(|f| (f.blob, f.executable)) {
                continue;
            }
            let found = wt.read(path)?;
            let clean = match h {
                Some(h) => holds(&found, h),
                None => found == Found::Missing,
            };
            match t {
                Some(t) if holds(&found, t) => {}
                Some(t) if clean => plan.write.push(t.clone()),
                Some(_) => lost.push(Unsaved {
                    path: path.clone(),
                    why: match (&found, h) {
                        (Found::File { .. }, None) => "untracked, and the target has a file there",
                        (f, _) => changed(f),
                    },
                }),
                None if found == Found::Missing => {}
                None if clean => plan.remove.push(path.clone()),
                None => lost.push(Unsaved {
                    path: path.clone(),
                    why: changed(&found),
                }),
            }
        }
        if !lost.is_empty() {
            lost.sort_by(|a, b| a.path.cmp(&b.path));
            lost.dedup_by(|a, b| a.path == b.path);
            return Ok(Err(lost));
        }
        Ok(Ok(plan))
    }

    /// Make a [`CheckoutPlan`]: every blob it writes read and checked, every
    /// path checked, then the files written and removed, without following
    /// links. It reads only the blobs it writes; a caller that rebuilds its
    /// index from the target builds it first, so that every blob of the
    /// target is checked before anything changes.
    pub fn apply_checkout(&self, plan: &CheckoutPlan) -> Result<()> {
        let wt = Worktree::open(&self.workdir)?;
        let mut content = ContentBudget::default();
        for f in &plan.write {
            self.charge_blob(f.blob, &mut content)?;
        }
        wt.preflight(
            plan.write
                .iter()
                .map(|f| f.path.as_str())
                .chain(plan.remove.iter().map(|p| p.as_str())),
        )?;
        for f in &plan.write {
            let blob = self.objects.read_typed(f.blob, ObjectType::Blob)?;
            wt.write_file(&f.path, &blob.body, f.perms())?;
        }
        for p in &plan.remove {
            wt.remove_file(p)?;
        }
        Ok(())
    }

    /// The size of blob `id`, charged to `content` for every place it
    /// recurs. It is read and checked the first time only, and one larger
    /// than what is left is refused before it is read.
    pub fn charge_blob(&self, id: ObjectId, content: &mut ContentBudget) -> Result<u64> {
        let size = match content.checked.get(&id) {
            Some(size) => *size,
            None => {
                let size = self.read_blob_within(id, content.left)?.body.len() as u64;
                content.checked.insert(id, size);
                size
            }
        };
        content.left = content
            .left
            .checked_sub(size)
            .ok_or_else(worktree::too_much_content)?;
        Ok(size)
    }

    /// Blob `id`, read, and charged to `content` as [`Self::charge_blob`]
    /// charges it: a blob that recurs is charged before it is read again.
    pub fn read_blob(&self, id: ObjectId, content: &mut ContentBudget) -> Result<RawObject> {
        if content.checked.contains_key(&id) {
            self.charge_blob(id, content)?;
            return self.objects.read_typed(id, ObjectType::Blob);
        }
        let raw = self.read_blob_within(id, content.left)?;
        content.checked.insert(id, raw.body.len() as u64);
        content.left -= raw.body.len() as u64;
        Ok(raw)
    }

    /// Blob `id`, if it is no larger than `max` bytes.
    fn read_blob_within(&self, id: ObjectId, max: u64) -> Result<RawObject> {
        let raw = match self.objects.read_object_within(id, max) {
            Err(Error::TooLarge { .. }) => return Err(worktree::too_much_content()),
            r => r?,
        };
        if raw.object_type != ObjectType::Blob {
            return Err(Error::MalformedObject(format!(
                "expected blob, got {}",
                raw.object_type.name()
            )));
        }
        Ok(raw)
    }

    pub fn read_signed(&self, id: ObjectId) -> Result<SignedObject> {
        let bytes = self.objects.read_raw(id)?;
        SignedObject::parse(&bytes)
    }

    pub fn read_raw_object(&self, id: ObjectId) -> Result<RawObject> {
        self.objects.read_object(id)
    }

    pub fn write_signed(&self, signed: &SignedObject) -> Result<ObjectId> {
        let bytes = signed.serialize();
        let id = blake3_hash(&bytes);
        self.objects.write_at(id, &bytes)?;
        Ok(id)
    }

    /// Find the path within a tree and return (entry_type, hash).
    pub fn lookup_path(
        &self,
        tree_id: ObjectId,
        path: &str,
    ) -> Result<Option<(EntryType, ObjectId)>> {
        Ok(self
            .lookup_entry(tree_id, path)?
            .map(|e| (e.entry_type, e.hash)))
    }

    /// The tree entry at `path` within a tree, found one component at a time.
    pub fn lookup_entry(&self, tree_id: ObjectId, path: &str) -> Result<Option<TreeEntry>> {
        let mut comps = path.split('/').filter(|c| !c.is_empty()).peekable();
        let mut tree_id = tree_id;
        loop {
            let raw = self.objects.read_typed(tree_id, ObjectType::Tree)?;
            let tree = Tree::parse_body(&raw.body)?;
            let Some(name) = comps.next() else {
                return Ok(None);
            };
            let Some(entry) = tree.find(name) else {
                return Ok(None);
            };
            if comps.peek().is_none() {
                return Ok(Some(entry.clone()));
            }
            match entry.entry_type {
                EntryType::Tree => tree_id = entry.hash,
                EntryType::Blob => return Ok(None),
            }
        }
    }

    pub fn current_branch(&self) -> Result<Option<String>> {
        match self.refs.read_head()? {
            Some(Head::Branch(name)) => Ok(Some(name)),
            _ => Ok(None),
        }
    }
}

/// Whether what is found is `f`'s file, with its executable bit.
fn holds(found: &Found, f: &TreeFile) -> bool {
    match found {
        Found::File { bytes, executable } => {
            *executable == f.executable
                && crate::blob::Blob::new(bytes.clone()).object_id() == f.blob
        }
        _ => false,
    }
}

/// Why what the working tree holds at `path` is work that writing `to` there
/// (or, for `None`, removing it) would destroy; `None` if nothing would be
/// lost. Nothing is lost if the file is missing, holds what HEAD (`head`)
/// has, or already holds `to`. A file that cannot be read cannot be shown
/// to hold either, so it counts as work: refused without `--force`, and
/// overwritten or removed with it. Its read error used to stop the command
/// before `--force` was looked at.
fn unsaved_at(
    wt: &Worktree,
    head: &BTreeMap<String, TreeFile>,
    path: &str,
    to: Option<&TreeFile>,
) -> Result<Option<&'static str>> {
    let found = match wt.read(path) {
        Ok(found) => found,
        Err(e) => {
            return Ok(Some(match unreadable(e)? {
                Unreadable::Permission => {
                    "unreadable (permission denied), so not known to be committed"
                }
                Unreadable::Io => "unreadable (an I/O error), so not known to be committed",
            }))
        }
    };
    Ok(Some(match found {
        Found::Missing => return Ok(None),
        Found::File { bytes, executable } => {
            let held = (crate::blob::Blob::new(bytes).object_id(), executable);
            let holds = |t: &TreeFile| (t.blob, t.executable) == held;
            if to.is_some_and(holds) || head.get(path).is_some_and(holds) {
                return Ok(None);
            }
            if head.contains_key(path) {
                "changed and not committed"
            } else {
                "not in HEAD, so not committed"
            }
        }
        found => changed(&found),
    }))
}

/// What stopped a read of the working tree, when the file stopped it.
enum Unreadable {
    Permission,
    Io,
}

/// A read error that is the file's doing, permission or I/O, as
/// [`Unreadable`]. Any other, such as a path refused as such, is returned
/// as the error it is.
fn unreadable(e: Error) -> Result<Unreadable> {
    match e {
        Error::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied => {
            Ok(Unreadable::Permission)
        }
        Error::Io { .. } => Ok(Unreadable::Io),
        other => Err(other),
    }
}

/// How a path that is not as committed differs.
fn changed(found: &Found) -> &'static str {
    match found {
        Found::Missing => "deleted and not committed",
        Found::File { .. } => "changed and not committed",
        Found::Symlink => "a symlink (levcs neither follows nor records links)",
        Found::Other => "a directory or special file where a file is tracked",
    }
}

/// Changes staged in the index and not committed: tracked entries that are
/// not HEAD's, and HEAD's files no longer tracked. Each with the entry the
/// index holds for it, if any.
fn staged(head: &BTreeMap<String, TreeFile>, index: &Index) -> Vec<(Unsaved, Option<IndexEntry>)> {
    let mut out = Vec::new();
    let mut indexed = HashSet::new();
    for e in index.entries.iter().filter(|e| e.flags.is_tracked()) {
        indexed.insert(e.path.as_str());
        // The executable bit too: a staged `chmod +x` is a staged change,
        // and was discarded as none.
        let staged_as = (e.blob_hash, e.mode & 0o111 != 0);
        if head.get(&e.path).map(|f| (f.blob, f.executable)) != Some(staged_as) {
            let why = "staged and not committed";
            out.push((
                Unsaved {
                    path: e.path.clone(),
                    why,
                },
                Some(e.clone()),
            ));
        }
    }
    for path in head.keys() {
        if !indexed.contains(path.as_str()) {
            let why = "no longer tracked, and not committed";
            out.push((
                Unsaved {
                    path: path.clone(),
                    why,
                },
                None,
            ));
        }
    }
    out
}

fn mode_from_index(m: u8) -> FileMode {
    let mut bits = 0u8;
    if m & 0o111 != 0 {
        bits |= 0b01;
    }
    FileMode(bits)
}

/// What is left of [`worktree::MAX_TREE_BYTES`] for one tree's files, and
/// the size of each blob already read and checked: see
/// [`Repository::charge_blob`].
pub struct ContentBudget {
    left: u64,
    checked: HashMap<ObjectId, u64>,
}

impl Default for ContentBudget {
    fn default() -> Self {
        ContentBudget {
            left: worktree::MAX_TREE_BYTES,
            checked: HashMap::new(),
        }
    }
}

/// `path`'s directory and last component: `("", path)` at the top.
fn split_parent(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

#[allow(dead_code)]
fn _index_entry_keep(_: &IndexEntry, _: IndexEntryFlags) {}
