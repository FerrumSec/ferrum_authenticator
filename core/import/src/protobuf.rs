//! A minimal, read-only protobuf wire-format decoder — just enough to
//! parse Google Authenticator's `MigrationPayload` message (see
//! `google_migration`), not a general-purpose protobuf library.
//!
//! Deliberately hand-rolled rather than pulling in a real protobuf crate
//! (`prost` and friends bring code generation and a much larger dependency
//! footprint for one message shape we don't own and that never changes
//! shape by surprise) — see this crate's module docs and the S5 task brief
//! for why. This module only understands the three wire types protobuf's
//! "varint", "length-delimited", and "fixed32/64" encodings use, and only
//! enough to skip past the ones a message doesn't need (so unknown fields
//! in a newer migration payload are silently skipped, not a hard error —
//! Google's own producer is free to add fields we don't read).
//!
//! Every function here returns `Result`/`Option`, never panics, on
//! malformed or truncated input — this decodes untrusted, scanned QR data
//! (invariant I3's "never panic on untrusted input" bar).

/// One decoded top-level field: its field number, and either its varint
/// value or its length-delimited byte slice (fixed32/fixed64 fields are
/// recognized and skipped but not surfaced — `MigrationPayload` and
/// `OtpParameters` use only varint and length-delimited fields).
#[derive(Debug, Clone, Copy)]
pub struct Field<'a> {
    pub number: u32,
    pub varint: Option<u64>,
    pub bytes: Option<&'a [u8]>,
}

/// Reads one protobuf varint starting at `*pos`, advancing `*pos` past it.
/// Returns `None` on truncated input or a varint longer than 10 bytes (64
/// bits) — a malformed/malicious input, not a panic.
fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if shift >= 64 {
            return None;
        }
        let byte = *buf.get(*pos)?;
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

/// The top-level fields of `buf`, **one at a time, as they are asked for**.
///
/// Nothing is decoded ahead: a caller that stops asking — because it has
/// read as many records as an import may hold — has not paid for the rest,
/// in time or in memory. (Until 2026-12-11 this module handed back a list
/// of every field, and its caller a list of every record made from them,
/// before anything was counted: 7.6 MiB of two-byte empty records became
/// 589 MiB of heap before the import was refused.) There is deliberately no
/// function here that returns all the fields at once.
///
/// Each item fails closed (`Err`, never a panic) on truncation or an
/// unsupported wire type, and after an `Err` there are no more items.
/// Unknown *field numbers* (as opposed to unknown wire types) are yielded,
/// not dropped — the caller decides which field numbers it cares about.
///
/// The error is one of a dozen texts written here and nothing else — not a
/// byte, a length or a number from `buf`, which is every account's seed.
/// Its type says so.
pub fn fields(buf: &[u8]) -> Fields<'_> {
    Fields { buf, pos: 0, failed: false }
}

/// See [`fields`].
pub struct Fields<'a> {
    buf: &'a [u8],
    pos: usize,
    failed: bool,
}

impl<'a> Fields<'a> {
    /// The next field that carries something, skipping the fixed-width
    /// ones this message shape does not use. `Ok(None)` at the end.
    fn read_next(&mut self) -> Result<Option<Field<'a>>, &'static str> {
        let buf = self.buf;
        while self.pos < buf.len() {
            let tag = read_varint(buf, &mut self.pos).ok_or("truncated field tag")?;
            let field_number = (tag >> 3) as u32;
            let wire_type = (tag & 0x7) as u8;
            if field_number == 0 {
                return Err("invalid field number 0");
            }
            match wire_type {
                0 => {
                    let v = read_varint(buf, &mut self.pos).ok_or("truncated varint field")?;
                    return Ok(Some(Field { number: field_number, varint: Some(v), bytes: None }));
                }
                2 => {
                    let len = read_varint(buf, &mut self.pos).ok_or("truncated length-delimited header")?;
                    let len: usize = len.try_into().map_err(|_| "length-delimited field too long")?;
                    let end = self.pos.checked_add(len).ok_or("length-delimited field length overflow")?;
                    if end > buf.len() {
                        return Err("truncated length-delimited field body");
                    }
                    let bytes = &buf[self.pos..end];
                    self.pos = end;
                    return Ok(Some(Field { number: field_number, varint: None, bytes: Some(bytes) }));
                }
                1 => {
                    // Fixed64 — not used by this message shape, but skipped
                    // rather than rejected so an unknown/newer field doesn't
                    // fail the whole payload.
                    let end = self.pos.checked_add(8).ok_or("fixed64 overflow")?;
                    if end > buf.len() {
                        return Err("truncated fixed64 field");
                    }
                    self.pos = end;
                }
                5 => {
                    // Fixed32 — same reasoning as fixed64 above.
                    let end = self.pos.checked_add(4).ok_or("fixed32 overflow")?;
                    if end > buf.len() {
                        return Err("truncated fixed32 field");
                    }
                    self.pos = end;
                }
                _ => return Err("unsupported wire type"),
            }
        }
        Ok(None)
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<Field<'a>, &'static str>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.read_next() {
            Ok(field) => field.map(Ok),
            Err(why) => {
                self.failed = true;
                Some(Err(why))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every field of `buf`, or the first error — what a caller gets that
    /// asks for all of them.
    fn read_fields(buf: &[u8]) -> Result<Vec<Field<'_>>, &'static str> {
        fields(buf).collect()
    }

    fn write_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            } else {
                out.push(byte | 0x80);
            }
        }
    }

    #[test]
    fn decodes_a_simple_varint_field() {
        let mut buf = Vec::new();
        // field 4, wire type 0 (varint), value 300
        write_varint(&mut buf, 4u64 << 3);
        write_varint(&mut buf, 300);
        let fields = read_fields(&buf).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].number, 4);
        assert_eq!(fields[0].varint, Some(300));
    }

    #[test]
    fn decodes_a_length_delimited_field() {
        let mut buf = Vec::new();
        write_varint(&mut buf, (2u64 << 3) | 2);
        write_varint(&mut buf, 5);
        buf.extend_from_slice(b"hello");
        let fields = read_fields(&buf).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].bytes, Some(&b"hello"[..]));
    }

    #[test]
    fn truncated_tag_fails_cleanly() {
        // A lone continuation byte with the high bit set, no terminator.
        let buf = vec![0x80];
        assert!(read_fields(&buf).is_err());
    }

    #[test]
    fn truncated_length_delimited_body_fails_cleanly() {
        let mut buf = Vec::new();
        write_varint(&mut buf, (2u64 << 3) | 2);
        write_varint(&mut buf, 100); // claims 100 bytes follow
        buf.extend_from_slice(b"short");
        assert!(read_fields(&buf).is_err());
    }

    #[test]
    fn unsupported_wire_type_fails_cleanly() {
        let mut buf = Vec::new();
        write_varint(&mut buf, (1u64 << 3) | 6); // wire type 6 doesn't exist
        assert!(read_fields(&buf).is_err());
    }

    #[test]
    fn an_error_is_one_of_this_modules_own_texts_and_holds_nothing_of_the_payload() {
        // The payload is every account's seed. What is wrong with it is said
        // in fixed words: not the wire type that was found (three bits of
        // the payload), not a length, not a byte.
        let record = |tag: u64, rest: &[u8]| {
            let mut buf = Vec::new();
            write_varint(&mut buf, tag);
            buf.extend_from_slice(rest);
            buf
        };
        let seed = b"JBSWY3DPEHPK3PXP";

        let cases: Vec<(Vec<u8>, &'static str)> = vec![
            (vec![0x80], "truncated field tag"),
            (record(6, seed), "invalid field number 0"),
            (record(1 << 3, &[0x80]), "truncated varint field"),
            (record((1 << 3) | 2, &[0x80]), "truncated length-delimited header"),
            (record((1 << 3) | 2, &[0x40, b'J', b'B', b'S', b'W']), "truncated length-delimited field body"),
            (record((1 << 3) | 1, seed.get(..4).unwrap()), "truncated fixed64 field"),
            (record((1 << 3) | 5, seed.get(..2).unwrap()), "truncated fixed32 field"),
            // Each wire type that does not exist (or is not read): the same
            // words for all of them.
            (record((1 << 3) | 3, seed), "unsupported wire type"),
            (record((1 << 3) | 4, seed), "unsupported wire type"),
            (record((1 << 3) | 6, seed), "unsupported wire type"),
            (record((1 << 3) | 7, seed), "unsupported wire type"),
            // The seed's own bytes read as a payload: `J` is a tag for a
            // length-delimited field, `B` says 66 bytes follow, and they
            // do not.
            (seed.to_vec(), "truncated length-delimited field body"),
        ];
        for (buf, expected) in cases {
            // (A compile error here if the error stops being a `&'static
            // str`.)
            let error: &'static str = read_fields(&buf).unwrap_err();
            assert_eq!(error, expected, "{buf:?}");
        }
    }

    #[test]
    fn garbage_bytes_never_panic() {
        for sample in [
            &b""[..],
            &b"\x00"[..],
            &b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"[..],
            &[0u8; 1][..],
        ] {
            let _ = read_fields(sample);
        }
    }
}
