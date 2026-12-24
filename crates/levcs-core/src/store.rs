// SPDX-FileCopyrightText: 2026 Levi Neuwirth
// SPDX-License-Identifier: Apache-2.0

//! Filesystem object store, sharded by the first two hex characters of the
//! object hash. Objects with hash `abcd1234...` live at
//! `.levcs/objects/ab/cd1234...`.

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;

use crate::error::{Error, IoExt, Result};
use crate::hash::{blake3_hash, ObjectId};
use crate::object::{ObjectType, RawObject};

#[derive(Clone, Debug)]
pub struct ObjectStore {
    pub root: PathBuf,
}

impl ObjectStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.root).ctx(self.root.clone())?;
        Ok(())
    }

    pub fn path_for(&self, id: ObjectId) -> PathBuf {
        let hex = id.to_hex();
        self.root.join(&hex[0..2]).join(&hex[2..])
    }

    pub fn contains(&self, id: ObjectId) -> bool {
        self.path_for(id).is_file()
    }

    /// Persist raw object bytes. Returns the BLAKE3 hash of the bytes.
    /// Verifies that the bytes are at least a parseable object before
    /// writing.
    pub fn write_raw(&self, bytes: &[u8]) -> Result<ObjectId> {
        // Validate framing.
        let _ = RawObject::parse(bytes)?;
        let id = blake3_hash(bytes);
        self.write_at(id, bytes)
    }

    /// Persist raw bytes at a known hash. The caller asserts that
    /// `blake3(bytes) == id`; this is checked.
    pub fn write_at(&self, id: ObjectId, bytes: &[u8]) -> Result<ObjectId> {
        let actual = blake3_hash(bytes);
        if actual != id {
            return Err(Error::HashMismatch {
                expected: id.to_hex(),
                actual: actual.to_hex(),
            });
        }
        let path = self.path_for(id);
        if path.is_file() {
            return Ok(id);
        }
        let parent = path.parent().expect("sharded path has parent");
        crate::fsutil::create_dir_all_durable(parent)?;
        // Write to a temp file unique to this call, then atomically rename.
        // A shared `tmp.<id>` let two writers of the same object truncate and
        // rename each other's file, failing one of them with ENOENT.
        let tmp = crate::fsutil::unique_tmp(parent, &id.to_hex());
        let written = (|| -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e).ctx(tmp);
        }
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            // Content addressing: if another writer installed the object
            // first, the bytes are the same and the write has succeeded.
            if path.is_file() {
                return Ok(id);
            }
            return Err(e).ctx(path.clone());
        }
        // The object's directory entry must be durable before any ref that
        // depends on it is published; the file's own fsync does not cover it.
        crate::fsutil::fsync_dir(parent)?;
        Ok(id)
    }

    pub fn read_raw(&self, id: ObjectId) -> Result<Vec<u8>> {
        self.read_raw_within(id, u64::MAX)
    }

    /// Like `read_raw`, but only if the object is at most `max` bytes: its
    /// size is checked before anything is allocated for it, and no more than
    /// `max` bytes are read even if the file grows meanwhile. A reader that
    /// serves objects to others bounds what each one can make it hold.
    pub fn read_raw_within(&self, id: ObjectId, max: u64) -> Result<Vec<u8>> {
        let too_large = |size| Error::TooLarge {
            id: id.to_hex(),
            size,
            max,
        };
        let path = self.path_for(id);
        let mut f = fs::File::open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::NotFound(id.to_hex())
            } else {
                Error::Io {
                    path: Some(path.clone()),
                    source: e,
                }
            }
        })?;
        let size = f.metadata().ctx(path.clone())?.len();
        if size > max {
            return Err(too_large(size));
        }
        let mut buf = Vec::with_capacity(size as usize);
        (&mut f)
            .take(max.saturating_add(1))
            .read_to_end(&mut buf)
            .ctx(path.clone())?;
        if buf.len() as u64 > max {
            return Err(too_large(buf.len() as u64));
        }
        // Verify integrity.
        let actual = blake3_hash(&buf);
        if actual != id {
            return Err(Error::HashMismatch {
                expected: id.to_hex(),
                actual: actual.to_hex(),
            });
        }
        Ok(buf)
    }

    pub fn read_object(&self, id: ObjectId) -> Result<RawObject> {
        let bytes = self.read_raw(id)?;
        RawObject::parse(&bytes)
    }

    /// Like `read_object`, but only if the object is at most `max` bytes
    /// (`read_raw_within`).
    pub fn read_object_within(&self, id: ObjectId, max: u64) -> Result<RawObject> {
        let bytes = self.read_raw_within(id, max)?;
        RawObject::parse(&bytes)
    }

    pub fn read_typed(&self, id: ObjectId, expected: ObjectType) -> Result<RawObject> {
        let obj = self.read_object(id)?;
        if obj.object_type != expected {
            return Err(Error::MalformedObject(format!(
                "expected {}, got {}",
                expected.name(),
                obj.object_type.name()
            )));
        }
        Ok(obj)
    }

    /// Loose object ids whose hex starts with `prefix` (lowercase hex, at
    /// least two characters, since the first two name the shard directory).
    /// Reads one shard rather than the whole store.
    pub fn ids_with_prefix(&self, prefix: &str) -> Result<Vec<ObjectId>> {
        let mut out = Vec::new();
        if prefix.len() < 2 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(out);
        }
        let shard = self.root.join(&prefix[0..2]);
        if !shard.is_dir() {
            return Ok(out);
        }
        for ent in fs::read_dir(&shard).ctx(shard.clone())? {
            let ent = ent.ctx(shard.clone())?;
            let Some(name) = ent.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with("tmp.") {
                continue;
            }
            let full = format!("{}{}", &prefix[0..2], name);
            if full.starts_with(prefix) {
                if let Ok(id) = ObjectId::from_hex(&full) {
                    out.push(id);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Iterate all object IDs currently on disk (used by gc/verify). Returns
    /// loose objects only.
    pub fn iter_ids(&self) -> Result<Vec<ObjectId>> {
        let mut out = Vec::new();
        if !self.root.is_dir() {
            return Ok(out);
        }
        for shard in fs::read_dir(&self.root).ctx(self.root.clone())? {
            let shard = shard.ctx(self.root.clone())?;
            let shard_name = shard.file_name();
            let shard_str = match shard_name.to_str() {
                Some(s) if s.len() == 2 => s.to_string(),
                _ => continue,
            };
            for ent in fs::read_dir(shard.path()).ctx(shard.path())? {
                let ent = ent.ctx(shard.path())?;
                let name = ent.file_name();
                let name_str = match name.to_str() {
                    Some(s) => s,
                    None => continue,
                };
                if name_str.starts_with("tmp.") {
                    continue;
                }
                let full = format!("{}{}", shard_str, name_str);
                if let Ok(id) = ObjectId::from_hex(&full) {
                    out.push(id);
                }
            }
        }
        Ok(out)
    }
}

/// Convenience: clean up any orphan tmp.* files left by interrupted writes.
pub fn cleanup_temp(store: &ObjectStore) -> Result<()> {
    if !store.root.is_dir() {
        return Ok(());
    }
    for shard in fs::read_dir(&store.root).ctx(store.root.clone())? {
        let shard = shard.ctx(store.root.clone())?;
        for ent in fs::read_dir(shard.path()).ctx(shard.path())? {
            let ent = ent.ctx(shard.path())?;
            let name = ent.file_name();
            if name.to_string_lossy().starts_with("tmp.") {
                let _ = fs::remove_file(ent.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The store takes in an object's exact bytes or nothing. A blob with a
    /// byte appended is not a second object with the same content.
    #[test]
    fn an_object_with_bytes_after_its_framing_is_not_stored() {
        let dir = std::env::temp_dir().join(format!(
            "levcs-store-trailing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = ObjectStore::new(&dir);
        let blob = crate::object::frame_unsigned(ObjectType::Blob, b"content");
        let id = store.write_raw(&blob).unwrap();
        assert_eq!(store.read_object(id).unwrap().body, b"content");

        let mut padded = blob.clone();
        padded.push(b'x');
        assert!(
            store.write_raw(&padded).is_err(),
            "the same blob with a byte appended was stored under a second id"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An object larger than a read may take is refused from its size,
    /// before it is read: here a sparse file of a terabyte, which a read
    /// of the whole would not finish.
    #[test]
    fn a_read_within_a_limit_refuses_a_larger_object_unread() {
        let dir = std::env::temp_dir().join(format!(
            "levcs-store-within-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = ObjectStore::new(dir.join("objects"));
        let bytes = crate::Blob::new(vec![7u8; 100]).serialize();
        let id = store.write_raw(&bytes).unwrap();
        let n = bytes.len() as u64;
        assert_eq!(store.read_raw_within(id, n).unwrap(), bytes);
        assert!(matches!(
            store.read_raw_within(id, n - 1),
            Err(Error::TooLarge { size, max, .. }) if size == n && max == n - 1
        ));

        let huge = ObjectId([0xEE; 32]);
        let path = store.path_for(huge);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::File::create(&path)
            .unwrap()
            .set_len(1 << 40)
            .unwrap();
        let started = std::time::Instant::now();
        assert!(matches!(
            store.read_raw_within(huge, 1 << 20),
            Err(Error::TooLarge { .. })
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        std::fs::remove_dir_all(dir).unwrap();
    }
    use crate::blob::Blob;

    fn tempdir() -> PathBuf {
        let mut p = std::env::temp_dir();
        let n: u64 = blake3::hash(
            format!("{:?}-{}", std::time::SystemTime::now(), std::process::id()).as_bytes(),
        )
        .as_bytes()
        .iter()
        .take(8)
        .fold(0u64, |acc, b| (acc << 8) | *b as u64);
        p.push(format!("levcs-store-test-{n}"));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn roundtrip_blob() {
        let dir = tempdir();
        let store = ObjectStore::new(dir.join("objects"));
        store.ensure_dirs().unwrap();
        let blob = Blob::new(b"hello".to_vec());
        let bytes = blob.serialize();
        let id = store.write_raw(&bytes).unwrap();
        assert!(store.contains(id));
        let read = store.read_raw(id).unwrap();
        assert_eq!(read, bytes);
        let _ = std::fs::remove_dir_all(dir);
    }
}
