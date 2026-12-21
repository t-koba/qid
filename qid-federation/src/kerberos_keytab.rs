//! Strict, bounded parsing of Kerberos keytab version 2 files.
//!
//! This module is deliberately independent of any Kerberos implementation:
//! it names the RFC encryption types and extracts service keys, while key
//! derivation, replay handling and acceptor behaviour belong elsewhere.
//! The size cap is a defensive read bound, not a protocol limit.

use std::{
    fmt,
    fs::File,
    io::{Read, Take},
    path::Path,
};

use zeroize::Zeroizing;

/// Kerberos encryption types accepted by this strict keytab parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeytabEnctype {
    /// `aes128-cts-hmac-sha1-96` (RFC 3962).
    Aes128CtsHmacSha196,
    /// `aes256-cts-hmac-sha1-96` (RFC 3962).
    Aes256CtsHmacSha196,
    /// `aes128-cts-hmac-sha256-128` (RFC 8009).
    Aes128CtsHmacSha256128,
    /// `aes256-cts-hmac-sha384-192` (RFC 8009).
    Aes256CtsHmacSha384192,
}

impl KeytabEnctype {
    /// The enctype number used on the wire and in keytabs (RFC 3961 §8).
    pub fn rfc_number(self) -> i32 {
        match self {
            Self::Aes128CtsHmacSha196 => 17,
            Self::Aes256CtsHmacSha196 => 18,
            Self::Aes128CtsHmacSha256128 => 19,
            Self::Aes256CtsHmacSha384192 => 20,
        }
    }

    /// The exact key length required for this enctype in a keytab.
    pub fn expected_key_len(self) -> usize {
        match self {
            Self::Aes128CtsHmacSha196 | Self::Aes128CtsHmacSha256128 => 16,
            Self::Aes256CtsHmacSha196 | Self::Aes256CtsHmacSha384192 => 32,
        }
    }

    fn from_number(number: i32) -> Option<Self> {
        match number {
            17 => Some(Self::Aes128CtsHmacSha196),
            18 => Some(Self::Aes256CtsHmacSha196),
            19 => Some(Self::Aes128CtsHmacSha256128),
            20 => Some(Self::Aes256CtsHmacSha384192),
            _ => None,
        }
    }
}

/// A service key extracted from a validated keytab record.
pub struct KeytabServiceKey {
    /// Principal components joined by `/`, without the realm.
    pub principal: String,
    /// Principal realm.
    pub realm: String,
    /// Key version number.
    pub kvno: u32,
    /// Encryption type of `key`.
    pub enctype: KeytabEnctype,
    key: Zeroizing<Vec<u8>>,
}

impl KeytabServiceKey {
    /// The raw key bytes. Avoid copying them into diagnosable values.
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

impl fmt::Debug for KeytabServiceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeytabServiceKey")
            .field("principal", &self.principal)
            .field("realm", &self.realm)
            .field("kvno", &self.kvno)
            .field("enctype", &self.enctype)
            .finish_non_exhaustive()
    }
}

/// A fully validated set of keytab service keys.
pub struct StrictKeytab {
    keys: Vec<KeytabServiceKey>,
}

impl StrictKeytab {
    /// The validated service keys, in keytab order.
    pub fn keys(&self) -> &[KeytabServiceKey] {
        &self.keys
    }
}

impl fmt::Debug for StrictKeytab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StrictKeytab")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// Path-free and detail-free keytab failures, safe to log or return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeytabError {
    /// The file could not be opened or read.
    Unavailable,
    /// The input exceeds the defensive size bound.
    TooLarge,
    /// The file is not a version 2 keytab.
    UnsupportedVersion,
    /// The framing or a record is malformed.
    Malformed,
    /// No usable service keys were found.
    NoKeys,
}

impl fmt::Display for KeytabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unavailable => "keytab unavailable",
            Self::TooLarge => "keytab exceeds bound",
            Self::UnsupportedVersion => "unsupported keytab version",
            Self::Malformed => "malformed keytab",
            Self::NoKeys => "keytab has no usable service keys",
        };
        f.write_str(message)
    }
}

impl std::error::Error for KeytabError {}

/// Parse a version 2 keytab from memory with strict, bounded validation.
pub fn parse_keytab(input: &[u8], max_bytes: u64) -> Result<StrictKeytab, KeytabError> {
    if input.len() as u64 > max_bytes {
        return Err(KeytabError::TooLarge);
    }
    if input.len() < 2 || input[0] != 0x05 || input[1] != 0x02 {
        return Err(KeytabError::UnsupportedVersion);
    }

    let mut cursor = Cursor::new(input, 2);
    let mut keys = Vec::new();
    while cursor.remaining() != 0 {
        let record_size = cursor.i32()?;
        if record_size == 0 {
            return Err(KeytabError::Malformed);
        }
        if record_size < 0 {
            let hole_size =
                usize::try_from(record_size.unsigned_abs()).map_err(|_| KeytabError::Malformed)?;
            cursor.take(hole_size)?;
            continue;
        }

        let record_size = usize::try_from(record_size).map_err(|_| KeytabError::Malformed)?;
        let record = cursor.take(record_size)?;
        keys.push(parse_entry(record)?);
    }
    if keys.is_empty() {
        return Err(KeytabError::NoKeys);
    }

    Ok(StrictKeytab { keys })
}

/// Read and parse a keytab file without exposing its path in any error.
pub fn load_keytab(path: &Path, max_bytes: u64) -> Result<StrictKeytab, KeytabError> {
    let file = File::open(path).map_err(|_| KeytabError::Unavailable)?;
    let mut bytes = Zeroizing::new(Vec::new());
    let mut limited: Take<File> = file.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| KeytabError::Unavailable)?;
    parse_keytab(&bytes, max_bytes)
}

fn parse_entry(input: &[u8]) -> Result<KeytabServiceKey, KeytabError> {
    let mut cursor = Cursor::new(input, 0);
    let component_count = usize::from(cursor.u16()?);
    if component_count == 0 || component_count > cursor.remaining() / 3 {
        return Err(KeytabError::Malformed);
    }

    let realm = cursor.string()?;
    if realm.contains('@') {
        return Err(KeytabError::Malformed);
    }
    let mut principal = String::new();
    for index in 0..component_count {
        let component = cursor.string()?;
        if component.contains('/') || component.contains('@') {
            return Err(KeytabError::Malformed);
        }
        if index != 0 {
            principal.push('/');
        }
        principal.push_str(component);
    }

    // The name type and timestamp are not used here, but both fields must be
    // present and structurally complete.
    let _name_type = cursor.u32()?;
    let _timestamp = cursor.u32()?;
    let kvno8 = u32::from(cursor.u8()?);
    let enctype_number = i32::from(cursor.u16()?);
    let enctype = KeytabEnctype::from_number(enctype_number).ok_or(KeytabError::Malformed)?;
    let key_len = usize::from(cursor.u16()?);
    if key_len != enctype.expected_key_len() {
        return Err(KeytabError::Malformed);
    }
    let key = Zeroizing::new(cursor.take(key_len)?.to_vec());
    let kvno = match cursor.remaining() {
        0 => kvno8,
        4 => match cursor.u32()? {
            0 => kvno8,
            value => value,
        },
        _ => return Err(KeytabError::Malformed),
    };
    if cursor.remaining() != 0 {
        return Err(KeytabError::Malformed);
    }

    Ok(KeytabServiceKey {
        principal,
        realm: realm.to_owned(),
        kvno,
        enctype,
        key,
    })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], offset: usize) -> Self {
        Self { bytes, offset }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], KeytabError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(KeytabError::Malformed)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(KeytabError::Malformed)?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, KeytabError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, KeytabError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, KeytabError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i32(&mut self) -> Result<i32, KeytabError> {
        let bytes = self.take(4)?;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn string(&mut self) -> Result<&'a str, KeytabError> {
        let length = usize::from(self.u16()?);
        let value = std::str::from_utf8(self.take(length)?).map_err(|_| KeytabError::Malformed)?;
        if value.is_empty() || value.contains('\0') {
            return Err(KeytabError::Malformed);
        }
        Ok(value)
    }
}

#[cfg(test)]
#[path = "kerberos_keytab/tests.rs"]
mod tests;
