// SPDX-FileCopyrightText: 2026 Levi Neuwirth
// SPDX-License-Identifier: Apache-2.0

//! Robustness/fuzz tests for identity deserializers.
//!
//! Mirror of `levcs-core/tests/fuzz.rs`, scoped to authority parsing
//! (binary and TOML) and key string parsers. Same panic-catching
//! discipline: nothing in this crate may panic on hostile bytes.

use std::panic::{catch_unwind, AssertUnwindSafe};

use levcs_core::ObjectId;
use levcs_identity::authority::{
    parse_toml_authority, AuthorityBody, MemberEntry, PolicyEntry, Role, AUTHORITY_SCHEMA_VERSION,
};
use levcs_identity::keys::{PublicKey, SecretKey};

const ITERS: u32 = 5_000;

fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state
}

fn rand_bytes(seed: &mut u64, n: usize) -> Vec<u8> {
    (0..n).map(|_| (lcg(seed) >> 33) as u8).collect()
}

fn rand_size(seed: &mut u64) -> usize {
    match lcg(seed) % 5 {
        0 => 0,
        1 => (lcg(seed) % 16) as usize,
        2 => (lcg(seed) % 256) as usize,
        3 => 256 + (lcg(seed) % 4096) as usize,
        _ => 4096 + (lcg(seed) % 16384) as usize,
    }
}

fn assert_no_panic<F, T>(label: &str, seed: u64, input: &[u8], parser: F)
where
    F: FnOnce(&[u8]) -> T,
{
    let r = catch_unwind(AssertUnwindSafe(|| parser(input)));
    if r.is_err() {
        panic!(
            "{label} panicked on seed {seed:#x}, input len {}: {:02x?}",
            input.len(),
            &input[..input.len().min(64)]
        );
    }
}

#[test]
fn authority_body_parse_does_not_panic_on_random_bytes() {
    let mut seed = 0x1111_2222_3333_4444u64;
    for _ in 0..ITERS {
        let n = rand_size(&mut seed);
        let bytes = rand_bytes(&mut seed, n);
        assert_no_panic("AuthorityBody::parse", seed, &bytes, |b| {
            let _ = AuthorityBody::parse(b);
        });
    }
}

/// Authority bodies have many length-prefixed fields (member count,
/// handle length, policy count, key length, value length). Each is a
/// classic place for a parser to fail to bounds-check. Build inputs with
/// a *valid* prefix (so the parser advances past schema version checks)
/// and then random nonsense — that exercises the inner offset arithmetic.
#[test]
fn authority_body_parse_survives_crafted_length_prefixes() {
    let mut seed = 0xfeed_face_8888_1234u64;
    for _ in 0..ITERS {
        let mut buf = Vec::new();
        // schema_version = 1 (so we get past the version check).
        buf.extend_from_slice(&1u16.to_le_bytes());
        // repo_id (32 bytes), previous_authority (32 bytes).
        buf.extend(rand_bytes(&mut seed, 32));
        buf.extend(rand_bytes(&mut seed, 32));
        // version (u32), created_micros (i64).
        buf.extend(rand_bytes(&mut seed, 4));
        buf.extend(rand_bytes(&mut seed, 8));
        // Crafted member_count: pick a value that may or may not match
        // the bytes we'll append.
        let mc = (lcg(&mut seed) & 0xff) as u16;
        buf.extend_from_slice(&mc.to_le_bytes());
        // Append random bytes (probably not enough to satisfy mc members).
        let pad = (lcg(&mut seed) % 4096) as usize;
        buf.extend(rand_bytes(&mut seed, pad));
        assert_no_panic("AuthorityBody::parse(crafted)", seed, &buf, |b| {
            let _ = AuthorityBody::parse(b);
        });
    }
}

/// A body `AuthorityBody::parse` accepts, with members and policy entries
/// so that the length-prefixed fields a mutation can reach are all present.
fn valid_authority_body() -> AuthorityBody {
    let owner = SecretKey::from_seed([7u8; 32]).public();
    let member = SecretKey::from_seed([9u8; 32]).public();
    let mut body = AuthorityBody {
        schema_version: AUTHORITY_SCHEMA_VERSION,
        repo_id: ObjectId::from_bytes([3u8; 32]),
        previous_authority: ObjectId::from_bytes([0u8; 32]),
        version: 1,
        created_micros: 1_700_000_000_000_000,
        members: vec![
            MemberEntry {
                key: owner,
                handle: "owner".into(),
                role: Role::Owner,
                added_micros: 1,
                added_by: owner,
            },
            MemberEntry {
                key: member,
                handle: "member".into(),
                role: Role::Contributor,
                added_micros: 2,
                added_by: owner,
            },
        ],
        policy: vec![
            PolicyEntry {
                key: "alpha".into(),
                value: b"one".to_vec(),
            },
            PolicyEntry {
                key: "beta".into(),
                value: b"two".to_vec(),
            },
        ],
    };
    body.normalize().expect("a valid body normalizes");
    body
}

/// What re-encoding an accepted body does, as `doc/format.md` states it.
/// The writer sorts members and policy entries and the parser does not
/// require the order, so:
///
/// - a body already in the writer's order encodes back to the same bytes;
/// - one that is only out of order encodes to the sorted form, and parses
///   back to the sorted body;
/// - one with a key twice, which the parser also accepts, cannot be encoded.
///
/// The inputs are a valid encoding with a few bits flipped. Uniform random
/// bytes, which this test used before, almost never pass the schema version
/// and the member counts, so its assertions were never reached and it passed
/// for a parser that rejected everything. The floors below keep that from
/// coming back.
#[test]
fn authority_body_round_trip_when_parse_succeeds() {
    let valid = valid_authority_body().encode().expect("encode");
    let mut seed = 0xbeef_dead_4321_8765u64;
    let mut hits = 0u32;
    let mut identical = 0u32;
    let mut reordered = 0u32;
    for _ in 0..ITERS {
        let mut bytes = valid.clone();
        for _ in 0..(lcg(&mut seed) % 3 + 1) {
            let index = (lcg(&mut seed) as usize) % bytes.len();
            bytes[index] ^= 1 << (lcg(&mut seed) % 8);
        }
        let Ok(parsed) = AuthorityBody::parse(&bytes) else {
            continue;
        };
        hits += 1;
        let mut sorted = parsed.clone();
        if sorted.normalize().is_err() {
            assert!(
                parsed.encode().is_err(),
                "a body the writer refuses was encoded, seed {seed:#x}"
            );
            continue;
        }
        let re = parsed.encode().expect("re-encode");
        assert_eq!(
            AuthorityBody::parse(&re).expect("re-parse"),
            sorted,
            "the re-encoded body is not the sorted one, seed {seed:#x}"
        );
        if sorted == parsed {
            assert_eq!(re, bytes, "round-trip mismatch on seed {seed:#x}");
            identical += 1;
        } else {
            reordered += 1;
        }
    }
    // At this seed: 4,233 parse, 4,164 in the writer's order, 69 out of it,
    // and none with a key twice, so that branch is here and is not reached.
    assert!(
        identical >= ITERS / 2 && reordered > 0,
        "of {ITERS} mutated bodies {hits} parsed, {identical} in the writer's order and \
         {reordered} out of it, so the round trip was barely checked"
    );
}

#[test]
fn parse_toml_authority_does_not_panic() {
    let mut seed = 0xface_fade_1357_2468u64;
    for _ in 0..ITERS {
        let n = rand_size(&mut seed);
        let bytes = rand_bytes(&mut seed, n);
        // Coerce to UTF-8 best-effort — non-UTF-8 input must still not
        // panic, just return an error to the caller.
        let text = String::from_utf8_lossy(&bytes);
        assert_no_panic("parse_toml_authority", seed, text.as_bytes(), |b| {
            let _ = parse_toml_authority(std::str::from_utf8(b).unwrap_or(""));
        });
    }
}

#[test]
fn key_parsers_do_not_panic_on_random_input() {
    let mut seed = 0xa1b2_c3d4_e5f6_0789u64;
    for _ in 0..ITERS {
        let n = (lcg(&mut seed) % 256) as usize;
        let bytes = rand_bytes(&mut seed, n);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        assert_no_panic("PublicKey::parse_levcs", seed, text.as_bytes(), |b| {
            let _ = PublicKey::parse_levcs(std::str::from_utf8(b).unwrap_or(""));
        });
        assert_no_panic("SecretKey::parse_levcs", seed, text.as_bytes(), |b| {
            let _ = SecretKey::parse_levcs(std::str::from_utf8(b).unwrap_or(""));
        });
    }
}

/// Build inputs that *look* like ed25519:<hex> strings but with various
/// hex-content corruptions. These are realistic adversarial shapes — a
/// peer might produce strings in the right syntactic form but with bad
/// length, odd nibble counts, non-hex characters in the middle, etc.
#[test]
fn key_parsers_handle_almost_valid_inputs() {
    let mut seed = 0x0011_2233_4455_6677u64;
    for _ in 0..ITERS {
        let len = (lcg(&mut seed) % 80) as usize;
        let mut hex_part = String::new();
        for _ in 0..len {
            // Mix valid hex chars with garbage.
            let pick = lcg(&mut seed) % 16;
            let c = match pick {
                0 => '!',
                1 => 'g',
                2 => 'Z',
                3 => ' ',
                _ => "0123456789abcdef"
                    .chars()
                    .nth((lcg(&mut seed) % 16) as usize)
                    .unwrap(),
            };
            hex_part.push(c);
        }
        let s = format!("ed25519:{hex_part}");
        assert_no_panic("PublicKey::parse_levcs(almost)", seed, s.as_bytes(), |b| {
            let _ = PublicKey::parse_levcs(std::str::from_utf8(b).unwrap_or(""));
        });
    }
}
