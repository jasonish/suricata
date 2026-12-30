/* Copyright (C) 2024 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

use digest::Digest;
use md5::Md5;
use sha1::Sha1;
use sha2::Sha256;

pub(crate) const SC_MD5_LEN: usize = 16;
pub(crate) const SC_SHA1_LEN: usize = 20;
pub(crate) const SC_SHA256_LEN: usize = 32;

pub(crate) fn md5_transform_do(input: &[u8], output: &mut [u8]) {
    if output.len() != SC_MD5_LEN {
        debug_validate_fail!("md5 transform: wrong output buffer size");
        // wrong output size, leave the buffer untransformed
        return;
    }
    output.copy_from_slice(&Md5::digest(input));
}

pub(crate) fn sha1_transform_do(input: &[u8], output: &mut [u8]) {
    if output.len() != SC_SHA1_LEN {
        debug_validate_fail!("sha1 transform: wrong output buffer size");
        // wrong output size, leave the buffer untransformed
        return;
    }
    output.copy_from_slice(&Sha1::digest(input));
}

pub(crate) fn sha256_transform_do(input: &[u8], output: &mut [u8]) {
    if output.len() != SC_SHA256_LEN {
        debug_validate_fail!("sha256 transform: wrong output buffer size");
        // wrong output size, leave the buffer untransformed
        return;
    }
    output.copy_from_slice(&Sha256::digest(input));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_md5_transform() {
        let buf = b" A B C D ";
        let mut out = vec![0; SC_MD5_LEN];
        md5_transform_do(buf, &mut out);
        assert_eq!(
            out,
            b"\xe0\x59\xf8\x30\x43\x69\x58\xb6\x45\x82\x8c\xc2\x33\xc2\x47\x13"
        );
    }

    #[test]
    #[cfg_attr(
        feature = "debug-validate",
        should_panic(expected = "md5 transform: wrong output buffer size")
    )]
    fn test_md5_transform_wrong_size() {
        let buf = b" A B C D ";
        let mut out = vec![0u8; SC_MD5_LEN + 1];
        md5_transform_do(buf, &mut out);
        assert_eq!(out, vec![0u8; SC_MD5_LEN + 1]);
    }

    #[test]
    fn test_sha1_transform() {
        let buf = b" A B C D ";
        let mut out = vec![0; SC_SHA1_LEN];
        sha1_transform_do(buf, &mut out);
        assert_eq!(
            out,
            b"\xc8\xdc\x44\x97\xf7\xe0\x55\xf8\x6b\x88\x90\x52\x08\x2c\x0c\x7b\xdc\xc9\xc8\x89"
        );
    }

    #[test]
    #[cfg_attr(
        feature = "debug-validate",
        should_panic(expected = "sha1 transform: wrong output buffer size")
    )]
    fn test_sha1_transform_wrong_size() {
        let buf = b" A B C D ";
        let mut out = vec![0u8; SC_SHA1_LEN + 1];
        sha1_transform_do(buf, &mut out);
        assert_eq!(out, vec![0u8; SC_SHA1_LEN + 1]);
    }

    #[test]
    fn test_sha256_transform() {
        let buf = b" A B C D ";
        let mut out = vec![0; SC_SHA256_LEN];
        sha256_transform_do(buf, &mut out);
        assert_eq!(out, b"\xd6\xbf\x7d\x8d\x69\x53\x02\x4d\x0d\x84\x5c\x99\x9b\xae\x93\xcc\xac\x68\xea\xab\x9a\xc9\x77\xd0\xfd\x30\x6a\xf5\x9a\x3d\xe4\x3a");
        // in-place style: the digest is written into a buffer that holds
        // the input bytes at its start; the input is borrowed from a
        // static byte string so it can never alias the output buffer
        let mut in_place = vec![0; SC_SHA256_LEN];
        in_place[..buf.len()].copy_from_slice(buf);
        sha256_transform_do(buf, &mut in_place);
        assert_eq!(in_place, b"\xd6\xbf\x7d\x8d\x69\x53\x02\x4d\x0d\x84\x5c\x99\x9b\xae\x93\xcc\xac\x68\xea\xab\x9a\xc9\x77\xd0\xfd\x30\x6a\xf5\x9a\x3d\xe4\x3a");
    }

    #[test]
    #[cfg_attr(
        feature = "debug-validate",
        should_panic(expected = "sha256 transform: wrong output buffer size")
    )]
    fn test_sha256_transform_wrong_size() {
        let buf = b" A B C D ";
        let mut out = vec![0u8; SC_SHA256_LEN + 1];
        sha256_transform_do(buf, &mut out);
        assert_eq!(out, vec![0u8; SC_SHA256_LEN + 1]);
    }
}
