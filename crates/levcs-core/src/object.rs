// SPDX-FileCopyrightText: 2026 Levi Neuwirth
// SPDX-License-Identifier: Apache-2.0

//! Generic LeVCS on-disk object framing.
//!
//! Every object on disk is laid out as follows (`doc/format.md`, "Object
//! framing"):
//!
//! ```text
//! Offset      Size     Field
//! 0           4        Magic: "LVCS"
//! 4           1        Object type
//! 5           1        Format version (1)
//! 6           2        Reserved (zero)
//! 8           8        Body length (LE uint64)
//! 16          body_len Body
//! 16+body_len 1        Signature count (uint8)   -- signed objects only
//! 17+body_len 96*N     Signature entries         -- signed objects only
//! ```
//!
//! Blobs and trees are *not* signed objects (Commit, Release, and Authority
//! are the signed object types) and have no trailer. For uniformity the
//! parser exposes both header and trailer; the trailer is always zero-length
//! for blobs and trees.

use byteorder::{ByteOrder, LittleEndian};

use crate::error::Error;
use crate::hash::{blake3_hash, ObjectId};

pub const MAGIC: [u8; 4] = *b"LVCS";
pub const FORMAT_VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 16;
pub const SIGNATURE_ENTRY_SIZE: usize = 96;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectType {
    Blob = 1,
    Tree = 2,
    Commit = 3,
    Release = 4,
    Authority = 5,
}

impl ObjectType {
    pub fn from_u8(b: u8) -> Result<Self, Error> {
        Ok(match b {
            1 => Self::Blob,
            2 => Self::Tree,
            3 => Self::Commit,
            4 => Self::Release,
            5 => Self::Authority,
            n => return Err(Error::UnknownObjectType(n)),
        })
    }

    pub fn is_signed(self) -> bool {
        matches!(self, Self::Commit | Self::Release | Self::Authority)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Release => "release",
            Self::Authority => "authority",
        }
    }
}

/// Decoded fixed-size object header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ObjectHeader {
    pub object_type: ObjectType,
    pub format_version: u8,
    pub body_len: u64,
}

impl ObjectHeader {
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4] = self.object_type as u8;
        buf[5] = self.format_version;
        // bytes 6..8 reserved (zero)
        LittleEndian::write_u64(&mut buf[8..16], self.body_len);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_SIZE {
            return Err(Error::MalformedObject(format!(
                "header truncated: got {} bytes, need {}",
                bytes.len(),
                HEADER_SIZE
            )));
        }
        if &bytes[0..4] != MAGIC.as_ref() {
            return Err(Error::MalformedObject("bad magic".into()));
        }
        let object_type = ObjectType::from_u8(bytes[4])?;
        let format_version = bytes[5];
        if format_version != FORMAT_VERSION {
            return Err(Error::UnsupportedFormatVersion(format_version));
        }
        if bytes[6] != 0 || bytes[7] != 0 {
            return Err(Error::MalformedObject("reserved bytes nonzero".into()));
        }
        let body_len = LittleEndian::read_u64(&bytes[8..16]);
        Ok(Self {
            object_type,
            format_version,
            body_len,
        })
    }
}

/// One entry in a signature trailer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SignatureEntry {
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
}

impl SignatureEntry {
    pub fn encode(&self) -> [u8; SIGNATURE_ENTRY_SIZE] {
        let mut buf = [0u8; SIGNATURE_ENTRY_SIZE];
        buf[0..32].copy_from_slice(&self.public_key);
        buf[32..96].copy_from_slice(&self.signature);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < SIGNATURE_ENTRY_SIZE {
            return Err(Error::InvalidSignatureTrailer);
        }
        let mut pk = [0u8; 32];
        let mut sg = [0u8; 64];
        pk.copy_from_slice(&bytes[0..32]);
        sg.copy_from_slice(&bytes[32..96]);
        Ok(Self {
            public_key: pk,
            signature: sg,
        })
    }
}

/// A `SignedObject` is an object whose body has been augmented with a
/// signature trailer. The signature is computed over `BLAKE3(header || body)`
/// and stored after the body. Object hashes cover the entire signed object.
#[derive(Clone, Debug)]
pub struct SignedObject {
    pub object_type: ObjectType,
    pub body: Vec<u8>,
    pub signatures: Vec<SignatureEntry>,
}

impl SignedObject {
    pub fn new(object_type: ObjectType, body: Vec<u8>) -> Self {
        Self {
            object_type,
            body,
            signatures: Vec::new(),
        }
    }

    /// The 32-byte hash that signers sign: BLAKE3(header || body).
    pub fn signing_hash(&self) -> ObjectId {
        let header = ObjectHeader {
            object_type: self.object_type,
            format_version: FORMAT_VERSION,
            body_len: self.body.len() as u64,
        }
        .encode();
        let mut hasher = blake3::Hasher::new();
        hasher.update(&header);
        hasher.update(&self.body);
        ObjectId(*hasher.finalize().as_bytes())
    }

    /// Serialize to the on-disk representation including signature trailer.
    pub fn serialize(&self) -> Vec<u8> {
        let header = ObjectHeader {
            object_type: self.object_type,
            format_version: FORMAT_VERSION,
            body_len: self.body.len() as u64,
        }
        .encode();
        let n = self.signatures.len();
        assert!(n <= 255, "too many signatures");
        let mut out =
            Vec::with_capacity(HEADER_SIZE + self.body.len() + 1 + n * SIGNATURE_ENTRY_SIZE);
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.body);
        out.push(n as u8);
        for s in &self.signatures {
            out.extend_from_slice(&s.encode());
        }
        out
    }

    /// Content hash (over the entire serialized object).
    pub fn object_id(&self) -> ObjectId {
        blake3_hash(&self.serialize())
    }

    /// Parse a signed object from its on-disk bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let header = ObjectHeader::decode(bytes)?;
        if !header.object_type.is_signed() {
            return Err(Error::MalformedObject(format!(
                "object type {} is not a signed object",
                header.object_type.name()
            )));
        }
        let (body, signatures) = decode_frame(&header, bytes)?;
        Ok(Self {
            object_type: header.object_type,
            body,
            signatures,
        })
    }
}

/// The body and signatures of the object `bytes` holds, whose header is
/// `header`. The one reading of the framing, for every object type: an
/// object is its header, its body, for a signed type its trailer, and
/// nothing after. `RawObject::parse` had its own copy of this without the
/// last rule, so a blob or tree with bytes appended parsed as a second
/// object with another id and the same body.
fn decode_frame(
    header: &ObjectHeader,
    bytes: &[u8],
) -> Result<(Vec<u8>, Vec<SignatureEntry>), Error> {
    // Bounds-check every offset arithmetic step. A hostile peer can set
    // body_len or the trailer count to values that, when cast to usize and
    // summed, overflow, turning what should be a graceful "body truncated"
    // error into a panic. Use `checked_*` throughout.
    let body_start = HEADER_SIZE;
    let body_len = usize::try_from(header.body_len)
        .map_err(|_| Error::MalformedObject("body_len exceeds usize".into()))?;
    let body_end = body_start
        .checked_add(body_len)
        .ok_or_else(|| Error::MalformedObject("body offset overflow".into()))?;
    if bytes.len() < body_end {
        return Err(Error::MalformedObject("body truncated".into()));
    }
    let mut signatures = Vec::new();
    let end = if header.object_type.is_signed() {
        // The count byte after the body. Written `body_end + 1`, the bound
        // overflowed for a body ending at usize::MAX, and a 16-byte header
        // panicked the parser: in release builds as well, at the slice.
        if bytes.len() <= body_end {
            return Err(Error::MalformedObject("missing signature trailer".into()));
        }
        let count = bytes[body_end] as usize;
        let trailer_start = body_end
            .checked_add(1)
            .ok_or_else(|| Error::MalformedObject("trailer offset overflow".into()))?;
        let trailer_size = count
            .checked_mul(SIGNATURE_ENTRY_SIZE)
            .ok_or(Error::InvalidSignatureTrailer)?;
        let trailer_end = trailer_start
            .checked_add(trailer_size)
            .ok_or(Error::InvalidSignatureTrailer)?;
        if bytes.len() < trailer_end {
            return Err(Error::InvalidSignatureTrailer);
        }
        signatures.reserve(count);
        for i in 0..count {
            let off = trailer_start + i * SIGNATURE_ENTRY_SIZE;
            signatures.push(SignatureEntry::decode(
                &bytes[off..off + SIGNATURE_ENTRY_SIZE],
            )?);
        }
        trailer_end
    } else {
        body_end
    };
    if bytes.len() != end {
        return Err(Error::MalformedObject(format!(
            "trailing garbage after {} object: {} extra byte(s)",
            header.object_type.name(),
            bytes.len() - end
        )));
    }
    Ok((bytes[body_start..body_end].to_vec(), signatures))
}

/// A `RawObject` is a parsed but un-typed object. Useful when reading an
/// object from disk and dispatching by type.
#[derive(Clone, Debug)]
pub struct RawObject {
    pub object_type: ObjectType,
    pub body: Vec<u8>,
    pub signatures: Vec<SignatureEntry>,
}

impl RawObject {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let header = ObjectHeader::decode(bytes)?;
        let (body, signatures) = decode_frame(&header, bytes)?;
        Ok(Self {
            object_type: header.object_type,
            body,
            signatures,
        })
    }

    /// Serialize a raw object (with empty trailer for unsigned types).
    pub fn serialize(&self) -> Vec<u8> {
        let header = ObjectHeader {
            object_type: self.object_type,
            format_version: FORMAT_VERSION,
            body_len: self.body.len() as u64,
        }
        .encode();
        let signed = self.object_type.is_signed();
        let n = self.signatures.len();
        // As `SignedObject::serialize`: the count is one byte, and writing
        // `n as u8` for more would produce an object that names fewer
        // signatures than it carries.
        assert!(n <= 255, "too many signatures");
        let trailer_size = if signed {
            1 + n * SIGNATURE_ENTRY_SIZE
        } else {
            0
        };
        let mut out = Vec::with_capacity(HEADER_SIZE + self.body.len() + trailer_size);
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.body);
        if signed {
            out.push(n as u8);
            for s in &self.signatures {
                out.extend_from_slice(&s.encode());
            }
        }
        out
    }

    pub fn object_id(&self) -> ObjectId {
        blake3_hash(&self.serialize())
    }
}

/// Helper used by unsigned object types (Blob, Tree) to wrap a body in the
/// fixed object framing.
pub fn frame_unsigned(object_type: ObjectType, body: &[u8]) -> Vec<u8> {
    debug_assert!(!object_type.is_signed());
    let header = ObjectHeader {
        object_type,
        format_version: FORMAT_VERSION,
        body_len: body.len() as u64,
    }
    .encode();
    let mut out = Vec::with_capacity(HEADER_SIZE + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = ObjectHeader {
            object_type: ObjectType::Blob,
            format_version: 1,
            body_len: 42,
        };
        let bytes = h.encode();
        let h2 = ObjectHeader::decode(&bytes).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn signed_object_roundtrip() {
        let mut so = SignedObject::new(ObjectType::Commit, b"hello".to_vec());
        so.signatures.push(SignatureEntry {
            public_key: [7u8; 32],
            signature: [9u8; 64],
        });
        let bytes = so.serialize();
        let so2 = SignedObject::parse(&bytes).unwrap();
        assert_eq!(so.object_type, so2.object_type);
        assert_eq!(so.body, so2.body);
        assert_eq!(so.signatures, so2.signatures);
    }

    /// A header alone, claiming a body that ends at or near the end of the
    /// address space, is refused, never a panic: the audit's
    /// `audit_signed_object_rejects_body_end_at_usize_max_without_panicking`.
    #[test]
    fn a_body_ending_at_the_end_of_the_address_space_is_refused() {
        for body_len in [
            (usize::MAX - HEADER_SIZE) as u64,
            (usize::MAX - HEADER_SIZE - 1) as u64,
            u64::MAX,
        ] {
            for object_type in [ObjectType::Commit, ObjectType::Blob] {
                let bytes = ObjectHeader {
                    object_type,
                    format_version: FORMAT_VERSION,
                    body_len,
                }
                .encode();
                let signed = std::panic::catch_unwind(|| SignedObject::parse(&bytes));
                assert!(matches!(signed, Ok(Err(_))), "{object_type:?} {body_len}");
                let raw = std::panic::catch_unwind(|| RawObject::parse(&bytes));
                assert!(matches!(raw, Ok(Err(_))), "{object_type:?} {body_len}");
            }
        }
    }

    /// An object is its framing and nothing after it, for every type and
    /// through both parsers. `RawObject::parse` used to stop reading at the
    /// end of the framing, so a blob or tree with bytes appended was a
    /// second valid object, with another id and the same body.
    #[test]
    fn bytes_after_an_object_are_refused_by_both_parsers() {
        for object_type in [
            ObjectType::Blob,
            ObjectType::Tree,
            ObjectType::Commit,
            ObjectType::Release,
            ObjectType::Authority,
        ] {
            let mut bytes = RawObject {
                object_type,
                body: b"body".to_vec(),
                signatures: Vec::new(),
            }
            .serialize();
            assert!(RawObject::parse(&bytes).is_ok(), "{object_type:?}");
            bytes.push(0);
            assert!(
                RawObject::parse(&bytes).is_err(),
                "{object_type:?} with one byte appended"
            );
            if object_type.is_signed() {
                assert!(SignedObject::parse(&bytes).is_err(), "{object_type:?}");
            }
        }
    }

    /// The two parsers read one framing: on any input a signed type's bytes
    /// parse through both or through neither, to the same fields.
    #[test]
    fn the_two_parsers_agree_on_signed_objects() {
        let mut so = SignedObject::new(ObjectType::Release, b"release body".to_vec());
        so.signatures.push(SignatureEntry {
            public_key: [1u8; 32],
            signature: [2u8; 64],
        });
        let whole = so.serialize();
        for len in 0..=whole.len() + 1 {
            let mut bytes = whole.clone();
            bytes.resize(len, 0xAA);
            match (SignedObject::parse(&bytes), RawObject::parse(&bytes)) {
                (Ok(signed), Ok(raw)) => {
                    assert_eq!(len, whole.len());
                    assert_eq!(signed.body, raw.body);
                    assert_eq!(signed.signatures, raw.signatures);
                }
                (Err(_), Err(_)) => assert_ne!(len, whole.len()),
                (signed, raw) => panic!(
                    "at {len} of {} bytes the parsers disagree: signed {:?}, raw {:?}",
                    whole.len(),
                    signed.map(|_| ()),
                    raw.map(|_| ())
                ),
            }
        }
    }

    /// A signed object cut off right after its body, before the count
    /// byte, is refused; with the count byte it parses.
    #[test]
    fn a_signed_object_without_its_count_byte_is_refused() {
        let bytes = SignedObject::new(ObjectType::Commit, b"hello".to_vec()).serialize();
        assert!(SignedObject::parse(&bytes).is_ok());
        let cut = &bytes[..bytes.len() - 1];
        assert!(std::panic::catch_unwind(|| SignedObject::parse(cut))
            .unwrap()
            .is_err());
        assert!(std::panic::catch_unwind(|| RawObject::parse(cut))
            .unwrap()
            .is_err());
    }

    #[test]
    fn unknown_type_rejected() {
        let mut bytes = vec![0u8; HEADER_SIZE];
        bytes[0..4].copy_from_slice(&MAGIC);
        bytes[4] = 99;
        bytes[5] = 1;
        assert!(ObjectHeader::decode(&bytes).is_err());
    }
}
