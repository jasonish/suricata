//! Incremental file identifiers for C loggers and file-store clients.
use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use std::ffi::{c_char, c_int};

pub enum FileHash {
    Md5(Md5),
    Sha1(Sha1),
    Sha256(Sha256),
}

/// Returns an opaque context for one file or null for an unknown algorithm.
#[no_mangle]
pub extern "C" fn sc_file_hash_open_v1(algorithm: u32) -> *mut FileHash {
    let hash = match algorithm {
        1 => FileHash::Md5(Md5::new()),
        2 => FileHash::Sha1(Sha1::new()),
        3 => FileHash::Sha256(Sha256::new()),
        _ => return std::ptr::null_mut(),
    };
    Box::into_raw(Box::new(hash))
}

/// Append a block without retaining any input pointers.
///
/// # Safety
/// A non-null handle must be live and exclusively owned for this call.
/// The input must be readable for length bytes and disjoint from the handle.
#[no_mangle]
pub unsafe extern "C" fn sc_file_hash_update_v1(handle: *mut FileHash, bytes: *const u8, length: usize) -> c_int {
    let Some(hash) = (unsafe { handle.as_mut() }) else { return -1 };
    if length == 0 { return 0 }
    if bytes.is_null() || length > isize::MAX as usize { return -1 }
    let block = unsafe { std::slice::from_raw_parts(bytes, length) };
    match hash {
        FileHash::Md5(h) => h.update(block),
        FileHash::Sha1(h) => h.update(block),
        FileHash::Sha256(h) => h.update(block),
    }
    0
}

/// Consume a file hash, optionally writing the lowercase hexadecimal string.
///
/// # Safety
/// A non-null handle must belong to this caller and cannot be used again.
/// A non-null buffer must point to capacity writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sc_file_hash_close_v1(handle: *mut FileHash, buf: *mut c_char, capacity: usize) -> c_int {
    if handle.is_null() { return -1 }
    let hash = unsafe { Box::from_raw(handle) };
    if buf.is_null() { return if capacity == 0 { 0 } else { -1 } }
    let text = match *hash {
        FileHash::Md5(h) => hex::encode(h.finalize()),
        FileHash::Sha1(h) => hex::encode(h.finalize()),
        FileHash::Sha256(h) => hex::encode(h.finalize()),
    };
    if unsafe { super::strings::copy_to_c_char(text, buf, capacity) } { 0 } else { -1 }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::ffi::CStr;
    use std::ptr::{null, null_mut};

    fn repeated(algorithm: u32, expected: &str) {
        let hash = sc_file_hash_open_v1(algorithm);
        assert!(!hash.is_null());
        let bytes = [0x41; 8];
        let mut output = vec![1 as c_char; expected.len() + 1];
        unsafe {
            for _ in 0..4 {
                assert_eq!(sc_file_hash_update_v1(hash, bytes.as_ptr(), bytes.len()), 0);
            }
            assert_eq!(sc_file_hash_close_v1(hash, output.as_mut_ptr(), output.len()), 0);
        }
        assert_eq!(CStr::from_bytes_with_nul(
            &output.iter().map(|&c| c as u8).collect::<Vec<_>>()).unwrap().to_bytes(), expected.as_bytes());
    }

    #[test]
    fn test_md5() {
        repeated(1, "5216ddcc58e8dade5256075e77f642da");
    }

    #[test]
    fn test_sha256() {
        repeated(3, "22a48051594c1949deed7040850c1f0f8764537f5191be56732d16a54c1d8153");
    }

    #[test]
    fn output_sizes_and_invalid_arguments() {
        assert!(sc_file_hash_open_v1(0).is_null());
        let mut out = [42; 40];
        unsafe {
            let hash = sc_file_hash_open_v1(2);
            assert_eq!(sc_file_hash_update_v1(hash, null(), 1), -1);
            assert_eq!(sc_file_hash_update_v1(hash, null(), 0), 0);
            assert_eq!(sc_file_hash_close_v1(hash, out.as_mut_ptr(), out.len()), -1);
            assert_eq!(out, [42; 40]);
            assert_eq!(sc_file_hash_close_v1(sc_file_hash_open_v1(3), null_mut(), 0), 0);
            assert_eq!(sc_file_hash_update_v1(null_mut(), null(), 0), -1);
            assert_eq!(sc_file_hash_close_v1(null_mut(), null_mut(), 0), -1);
        }
    }
}
