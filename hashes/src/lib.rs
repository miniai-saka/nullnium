// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
use digest::{Digest, DynDigest};
use std::collections::HashSet;
use std::ffi::c_void;

static ARC: crc::Crc<u16> = crc::Crc::<u16>::new(&crc::CRC_16_ARC);
static CCITT: crc::Crc<u16> = crc::Crc::<u16>::new(&crc::CRC_16_IBM_3740);
static MODBUS: crc::Crc<u16> = crc::Crc::<u16>::new(&crc::CRC_16_MODBUS);
static X25: crc::Crc<u16> = crc::Crc::<u16>::new(&crc::CRC_16_IBM_SDLC);
static IEEE: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);
static CASTAGNOLI: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISCSI);

enum State {
    Crypto(Box<dyn DynDigest + Send>),
    Blake3(blake3::Hasher),
    Crc16(crc::Digest<'static, u16>),
    Crc32(crc::Digest<'static, u32>),
}

struct MultiHash(Vec<(String, State)>);

impl MultiHash {
    fn new(algorithms: &str) -> Option<Self> {
        let mut states = Vec::new();
        let mut seen = HashSet::new();
        for name in algorithms.split(',').filter(|name| !name.is_empty()) {
            if !seen.insert(name) { continue; }
            let state = match name {
                "MD5" => State::Crypto(Box::new(md5::Md5::new())),
                "SHA-1" => State::Crypto(Box::new(sha1::Sha1::new())),
                "SHA-256" => State::Crypto(Box::new(sha2::Sha256::new())),
                "SHA-384" => State::Crypto(Box::new(sha2::Sha384::new())),
                "SHA-512" => State::Crypto(Box::new(sha2::Sha512::new())),
                "SHA3-224" => State::Crypto(Box::new(sha3::Sha3_224::new())),
                "SHA3-256" => State::Crypto(Box::new(sha3::Sha3_256::new())),
                "SHA3-384" => State::Crypto(Box::new(sha3::Sha3_384::new())),
                "SHA3-512" => State::Crypto(Box::new(sha3::Sha3_512::new())),
                "BLAKE2b-512" => State::Crypto(Box::new(blake2::Blake2b512::new())),
                "BLAKE2s-256" => State::Crypto(Box::new(blake2::Blake2s256::new())),
                "BLAKE3-256" => State::Blake3(blake3::Hasher::new()),
                "CRC16-ARC" => State::Crc16(ARC.digest()),
                "CRC16-CCITT-FALSE" => State::Crc16(CCITT.digest()),
                "CRC16-MODBUS" => State::Crc16(MODBUS.digest()),
                "CRC16-X25" => State::Crc16(X25.digest()),
                "CRC32" => State::Crc32(IEEE.digest()),
                "CRC32C" => State::Crc32(CASTAGNOLI.digest()),
                _ => return None,
            };
            states.push((name.to_string(), state));
        }
        Some(Self(states))
    }

    fn update(&mut self, bytes: &[u8]) {
        for (_, state) in &mut self.0 {
            match state {
                State::Crypto(hash) => DynDigest::update(hash.as_mut(), bytes),
                State::Blake3(hash) => { hash.update(bytes); }
                State::Crc16(hash) => hash.update(bytes),
                State::Crc32(hash) => hash.update(bytes),
            }
        }
    }

    fn finish(self) -> String {
        let mut output = String::new();
        for (name, state) in self.0 {
            output.push_str(&name);
            output.push_str(": ");
            let bytes = match state {
                State::Crypto(hash) => hash.finalize().to_vec(),
                State::Blake3(hash) => hash.finalize().as_bytes().to_vec(),
                State::Crc16(hash) => hash.finalize().to_be_bytes().to_vec(),
                State::Crc32(hash) => hash.finalize().to_be_bytes().to_vec(),
            };
            for byte in bytes { output.push_str(&format!("{byte:02x}")); }
            output.push('\n');
        }
        output
    }
}

#[no_mangle]
pub unsafe extern "C" fn nullnium_hash_create(names: *const u8, length: usize) -> *mut c_void {
    if names.is_null() || length > 1024 { return std::ptr::null_mut(); }
    let Ok(text) = std::str::from_utf8(std::slice::from_raw_parts(names, length)) else { return std::ptr::null_mut(); };
    let Some(hash) = MultiHash::new(text) else { return std::ptr::null_mut(); };
    Box::into_raw(Box::new(hash)).cast()
}

#[no_mangle]
pub unsafe extern "C" fn nullnium_hash_update(hash: *mut c_void, data: *const u8, length: usize) {
    if hash.is_null() || data.is_null() { return; }
    (&mut *hash.cast::<MultiHash>()).update(std::slice::from_raw_parts(data, length));
}

#[no_mangle]
pub unsafe extern "C" fn nullnium_hash_finish(hash: *mut c_void, output: *mut u8, capacity: usize) -> usize {
    if hash.is_null() { return 0; }
    let result = Box::from_raw(hash.cast::<MultiHash>()).finish();
    if output.is_null() || capacity < result.len() { return 0; }
    std::ptr::copy_nonoverlapping(result.as_ptr(), output, result.len());
    result.len()
}

#[no_mangle]
pub unsafe extern "C" fn nullnium_hash_destroy(hash: *mut c_void) {
    if !hash.is_null() { drop(Box::from_raw(hash.cast::<MultiHash>())); }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn streaming_and_crc_vectors() {
        let mut hashes = MultiHash::new("SHA-256,CRC16-ARC,CRC16-CCITT-FALSE,CRC16-MODBUS,CRC16-X25,CRC32,CRC32C").unwrap();
        hashes.update(b"1234"); hashes.update(b"56789");
        let result = hashes.finish();
        assert!(result.contains("SHA-256: 15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225"));
        for expected in ["CRC16-ARC: bb3d", "CRC16-CCITT-FALSE: 29b1", "CRC16-MODBUS: 4b37", "CRC16-X25: 906e", "CRC32: cbf43926", "CRC32C: e3069283"] { assert!(result.contains(expected), "{expected}"); }
    }
    #[test]
    fn rejects_unknown_algorithms_and_deduplicates() {
        assert!(MultiHash::new("UNKNOWN").is_none());
        assert_eq!(MultiHash::new("SHA-256,SHA-256").unwrap().0.len(), 1);
    }
}
