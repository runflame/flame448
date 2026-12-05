//! A reader for the test vector files in `tests/vectors/`.
//!
//! A vector file is UTF-8 text.  Lines that start with `#` are comments and
//! blank lines are ignored; every other line is one test case.  The fields of
//! a case are separated by single spaces, and each is either a short ASCII
//! tag or the lowercase hex of a byte string (integers are little-endian).
//! The comment header of each file names its fields.
//!
//! The reader panics on anything malformed, naming the line, so that a
//! damaged file fails its tests instead of shortening them.

// Each integration test is its own crate and uses its own part of this module.
#![allow(dead_code)]

/// One test case: the fields of one line of a vector file.
pub struct Case<'a> {
    line: usize,
    fields: Vec<&'a str>,
}

/// Iterates over the test cases of a vector file, given its text.
///
/// ```ignore
/// for case in common::cases(include_str!("vectors/scalar_add.txt")) { ... }
/// ```
pub fn cases(text: &str) -> impl Iterator<Item = Case<'_>> {
    text.lines().enumerate().filter_map(|(index, line)| {
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let case = Case {
            line: index + 1,
            fields: line.split(' ').collect(),
        };
        for field in &case.fields {
            assert!(
                !field.is_empty() && field.bytes().all(|b| b.is_ascii_graphic()),
                "line {}: fields must be separated by single spaces",
                case.line
            );
        }
        Some(case)
    })
}

impl Case<'_> {
    /// The 1-based line number of the case, for failure messages.
    pub fn line(&self) -> usize {
        self.line
    }

    /// The number of fields.
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Panics unless the case has exactly `count` fields.
    pub fn expect_fields(&self, count: usize) {
        assert_eq!(
            self.fields.len(),
            count,
            "line {}: expected {} fields",
            self.line,
            count
        );
    }

    /// The field at `index`, as the ASCII tag it is.
    pub fn tag(&self, index: usize) -> &str {
        match self.fields.get(index) {
            Some(field) => field,
            None => panic!("line {}: no field {}", self.line, index),
        }
    }

    /// The field at `index`, hex-decoded into exactly `N` bytes.
    pub fn bytes<const N: usize>(&self, index: usize) -> [u8; N] {
        let field = self.tag(index);
        let mut bytes = [0u8; N];
        if field.bytes().any(|b| b.is_ascii_uppercase())
            || hex::decode_to_slice(field, &mut bytes).is_err()
        {
            panic!(
                "line {}: field {} is not the lowercase hex of {} bytes",
                self.line, index, N
            );
        }
        bytes
    }

    /// The field at `index`, hex-decoded into however many bytes it holds.
    pub fn bytes_vec(&self, index: usize) -> Vec<u8> {
        let field = self.tag(index);
        match hex::decode(field) {
            Ok(bytes) if !field.bytes().any(|b| b.is_ascii_uppercase()) => bytes,
            _ => panic!("line {}: field {} is not lowercase hex", self.line, index),
        }
    }
}
