# Object and repository formats

**Status: written down from the code on 2026-12-08.** This is a
description, not a ratified text. The code is the definition: where this
note and the code disagree, the code is right and the note has a defect.
Each section names the file it was read from.

It replaces, for the formats, the protocol specification the code
comments used to cite by section number (the "v1.1 trust-root
revision"). That document is lost and has been ruled superseded.

**What is here.** The bytes of the five object types, and the files a
repository keeps under `.levcs/`.

**What is not.**
- **The rules** for who may write history, and what makes an authority,
  a commit or a release valid: `doc/authority-semantics.md`, with its
  executable specification in `authority-spec/`.
- **Pack files and the wire protocol.** For v1 no document describes
  them: `crates/levcs-protocol` is the definition. The v2 contract is
  `doc/instance-throughput-rewrite-plan.md`, section 6.
- **The rewrite's storage journal:**
  `doc/phase1-storage-spine-scope.md`, section 3.

Where a parser accepts something no writer produces, this note says so
and does not choose between them.

## 1. Conventions

- **Integers** are little-endian. Sizes below are in bytes.
- **An object id** is 32 bytes: the BLAKE3 hash of the whole object as
  stored (section 2). In text it is written as 64 lowercase hex
  characters. The id of 32 zero bytes means "none".
- **A key** is a 32-byte Ed25519 public key. **A signature** is 64 bytes.
- **A timestamp** is a signed 64-bit count of microseconds since the
  Unix epoch. It is whatever the writer says it is.
- **A string** is UTF-8 with a length prefix and no terminator. A parser
  refuses bytes that are not UTF-8.

## 2. Object framing

Source: `crates/levcs-core/src/object.rs`.

Every object is a header, a body, and for signed types a signature
trailer.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic: `LVCS` |
| 4 | 1 | Object type |
| 5 | 1 | Format version: 1 |
| 6 | 2 | Reserved: zero |
| 8 | 8 | Body length, `u64` |
| 16 | body length | Body |
| 16 + body length | 1 | Signature count, `u8` (signed types only) |
| 17 + body length | 96 × count | Signature entries (signed types only) |

**Object types.**

| Code | Type | Signed |
|---|---|---|
| 1 | Blob | no |
| 2 | Tree | no |
| 3 | Commit | yes |
| 4 | Release | yes |
| 5 | Authority | yes |

**A signature entry** is the signer's key (32 bytes) followed by the
signature (64 bytes).

**Two hashes.**
- **The signing hash** is BLAKE3 of the header and the body. It is what
  each signer signs, with Ed25519. It does not cover the trailer.
- **The object id** is BLAKE3 of the whole object: header, body and
  trailer. So one signed body with a different set of signatures, or the
  same signatures in a different order, is a different object.

**What the header parser refuses:** fewer than 16 bytes, any other
magic, a type code outside 1 to 5, a format version other than 1, and a
reserved byte that is not zero.

**Two object parsers, which differ.**
- **`SignedObject::parse`** takes only the three signed types. It
  refuses a truncated body or trailer, and any byte after the trailer.
  It accepts a signature count of zero. How many signatures an object
  needs, and by whom, is for the object's type and the rules to say.
- **`RawObject::parse`** takes all five types, and is what the object
  store checks an object with before writing it. It refuses a truncated
  body or trailer. It does not refuse bytes after the end of the object:
  they are ignored when the object is read, and they are part of the
  bytes that are hashed, so they change the id.

## 3. Blob

Source: `crates/levcs-core/src/blob.rs`.

The body is the file's contents, byte for byte. There is no trailer.

## 4. Tree

Source: `crates/levcs-core/src/tree.rs`.

The body is a sequence of entries with nothing between or after them.
An empty body is the empty tree. There is no trailer.

| Size | Field |
|---|---|
| 2 | Name length, `u16` |
| name length | Name, UTF-8 |
| 1 | Entry type: 1 blob, 2 tree |
| 1 | Mode: bit 0 executable, bit 1 symlink |
| 32 | Id of the object named |

**Order.** Entries are sorted by name, compared as bytes, and no name
appears twice. The parser refuses entries that are not strictly
ascending.

**Names.** One to 255 bytes. Not `.` or `..`, and no `/` or NUL byte.
The parser refuses any other name, so a tree cannot name a path outside
the directory it describes.

**Mode.** The parser refuses any bit beyond the two. The symlink bit is
accepted, and no command writes it: the working-tree code neither
follows nor records links.

**The authority entry.** A commit that changes authority, and a fork
commit, carry the new authority in their tree at `.levcs/authority`:
the root tree has a tree entry `.levcs`, and that tree has an entry
`authority`. The entry is typed blob, and its id is the id of the
authority object itself, not of a blob holding it. It is the one blob
entry that names an object of another type. `put_authority_in_tree` in
`crates/levcs-cli/src/tree_helpers.rs` writes it, and
`locate_new_authority` in `crates/levcs-identity/src/verify.rs` reads
it. What the installed authority must be is H.5 of
`doc/authority-semantics.md`, and for a fork commit `verify_fork` in
the same file.

## 5. Commit

Source: `crates/levcs-core/src/commit.rs`.

| Size | Field |
|---|---|
| 32 | `tree`: id of the root tree |
| 1 | `parent_count`, `u8` |
| 32 × parent count | `parents`: ids of the parent commits |
| 32 | `authority`: id of the authority the commit cites |
| 32 | `author_key` |
| 8 | `timestamp`, `i64` microseconds |
| 1 | `flags`: bit 0 modifies authority, bit 1 fork commit |
| 4 | `message_len`, `u32` |
| message length | `message`, UTF-8 |

**Limits.** At most 255 parents. The parser refuses a flag bit beyond
the two, and any byte after the message.

**Signature.** A commit carries exactly one signature, by `author_key`.
`Commit::from_signed` refuses any other count, and a signature entry
whose key is not `author_key`.

## 6. Release

Source: `crates/levcs-core/src/release.rs`.

| Size | Field |
|---|---|
| 32 | `tree`: id of the released tree |
| 32 | `parent_release`: id of the release before this one, or zero |
| 32 | `predecessor`: id of the commit being released |
| 32 | `authority`: id of the authority the release cites |
| 32 | `declarer_key` |
| 8 | `timestamp`, `i64` microseconds |
| 2 | `label_len`, `u16` |
| label length | `label`, UTF-8 |
| 4 | `notes_len`, `u32` |
| notes length | `notes`, UTF-8 |

**Limits.** The writer refuses a label of more than 256 bytes. The
parser does not: it accepts any length the field can hold. The parser
refuses any byte after the notes.

**Signatures.** A release carries at least one signature, and the first
is by `declarer_key`. `Release::from_signed` refuses a release with
none, and one whose first entry has another key. Further entries are
cosigners. `verify_release` refuses a key that signs twice.

## 7. Authority

Source: `crates/levcs-identity/src/authority.rs`.

What an authority means (genesis, successor, roles, policy) is the
Terms of `doc/authority-semantics.md`. This section is only its bytes.

| Size | Field |
|---|---|
| 2 | `schema_version`, `u16`: 1 |
| 32 | `repo_id` |
| 32 | `previous_authority`: id of the predecessor, or zero for a genesis |
| 4 | `version`, `u32` |
| 8 | `created`, `i64` microseconds |
| 2 | `member_count`, `u16` |
| … | Member entries |
| 2 | `policy_count`, `u16` |
| … | Policy entries |

**A member entry.**

| Size | Field |
|---|---|
| 32 | `key` |
| 2 | `handle_len`, `u16` |
| handle length | `handle`, UTF-8 |
| 1 | `role`: 1 reader, 2 contributor, 3 maintainer, 4 owner |
| 8 | `added`, `i64` microseconds |
| 32 | `added_by`: key of the member who added this one |

**A policy entry.**

| Size | Field |
|---|---|
| 1 | Key length, `u8` |
| key length | Key, UTF-8 |
| 2 | Value length, `u16` |
| value length | Value, bytes |

**What the writer produces** (`AuthorityBody::normalize`, which
`encode` always applies):
- members sorted by key, compared as bytes, with no key twice;
- policy entries sorted by key, compared as bytes, with no key twice;
- no handle longer than 64 bytes;
- no policy key longer than 255 bytes, and no value longer than 65535.

**What the parser refuses:** a `schema_version` other than 1, a role
code outside 1 to 4, a handle or policy key that is not UTF-8, a
truncated entry, and any byte after the last policy entry.

**What the parser accepts and the writer never produces:** members or
policy entries out of order, a key that appears twice, and a handle
longer than 64 bytes. An authority with a member or policy key twice,
or with a longer handle, cannot be encoded again, so it fails wherever
it is re-encoded. One that is only out of order can be.

**Policy values.** The value is bytes; its meaning depends on the key.
- **`public_read`, `require_signed_releases`:** one byte. `0x01` is
  true. Anything else, an absent key included, reads as false.
- **`protected_branches`:** UTF-8, the patterns joined by commas. An
  empty pattern is dropped when the value is read, and a value that is
  not UTF-8 reads as no patterns.
- **Any other key** is carried and not interpreted here. From the TOML
  form, a boolean is one byte (`0x01` or `0x00`), a string is its
  bytes, a number is its decimal text, and an array is its items joined
  by commas.

**`repo_id`.** For a genesis, `repo_id` is the BLAKE3 hash of the body
with the `repo_id` field set to zero. The hash is of the body alone,
with no header. The body is encoded again before it is hashed, so it is
the sorted form that is hashed, whatever order the stored bytes have.
A genesis with its members out of order therefore has the same
`repo_id` as the same genesis sorted, and a different object id.
A successor carries its predecessor's `repo_id`.

**Signatures.** The format sets no number of signatures for an
authority. Which keys must sign, and that every signature carried must
verify, are the Terms and H.5 of `doc/authority-semantics.md`.

**The TOML form.** `levcs` shows and reads an authority as TOML
(`render_toml_authority`, `parse_toml_authority`). It is for people.
Nothing hashes it: ids, `repo_id` and signatures are all over the
binary form. In it an id is written `blake3:<hex>`, a key
`ed25519:<hex>`, and a timestamp as RFC 3339 in UTC.

## 8. Repository on disk

Sources: `crates/levcs-core/src/repo.rs`, `store.rs`, `refs.rs`,
`index.rs`, `lock.rs`.

A repository is a working directory with a `.levcs/` directory in it.
`Repository::init_skeleton` creates the directories below and `config`.
The other files appear when something writes them.

```text
.levcs/
  config            TOML
  HEAD
  index
  repo.lock
  merge.toml        merge configuration, when the repository has one
  merge.local.toml  one user's merge configuration, when there is one
  MERGE_HEAD        while a merge is in progress
  MERGE_BASE        while a merge is in progress
  merge-record      while a merge is in progress
  objects/
  refs/
    branches/
    releases/
    remote/
    authority/
  cache/
    releases/
  hooks/
  tmp/              staging for files replaced atomically
```

**Objects.** Each object is one file holding the bytes of section 2,
uncompressed. The file for id `abcd12…` is `objects/ab/cd12…`: the first
two hex characters name a directory and the other 62 the file. An
object is checked with `RawObject::parse` before it is written, and its
bytes are hashed and compared with its id every time it is read.

**Refs.** A ref is a file under `refs/` holding one object id as 64 hex
characters and a newline. Its name is its path from `.levcs/`, with `/`
between components: `refs/branches/main`. A reader trims white space
around the id.
- **`refs/branches/<name>`** names a commit, and
  **`refs/releases/<name>`** a release. A name may have several
  components.
- **`refs/authority/genesis`** and **`refs/authority/current`** name
  authorities.
- **`refs/remote/origin/branches/<name>`** and
  **`refs/remote/origin/releases/<name>`** record what a source was
  seen to hold. They are no part of the repository's authoritative
  state (`doc/authority-semantics.md`, Terms).
- **A ref name** has no empty component, no component `.` or `..`, and
  no NUL byte.

**`HEAD`** is one line: `ref: <ref name>` when a branch is checked out,
or 64 hex characters when HEAD is detached.

**The index.** `.levcs/index` records the files `levcs` tracks.

| Size | Field |
|---|---|
| 4 | Magic: `LVIX` |
| 4 | Version, `u32`: 1 |
| 4 | Entry count, `u32` |
| … | Entries |

An entry:

| Size | Field |
|---|---|
| 2 | Path length, `u16` |
| path length | Path, UTF-8, relative to the working directory, `/` between components |
| 32 | Id of the blob |
| 1 | Mode |
| 1 | Flags: bit 0 tracked, bit 1 cached, bit 2 conflicted |
| 8 | Modification time, `i64` microseconds |
| 8 | Size, `u64` |

The parser refuses another magic or version, a truncated entry, a path
that is not UTF-8, and any byte after the last entry. It does not check
a path, a mode or the flag bits. The mode is executable when any of the
bits `0o111` is set; writers store `0o111` or 0. Writers keep the
entries sorted by path. A missing index file reads as an empty index.

**The lock.** `.levcs/repo.lock` is the file every command that changes
the index, a ref or the working tree holds an exclusive `flock` on.
Its contents mean nothing.
