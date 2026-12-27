/* Copyright (C) 2025 Open Information Security Foundation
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

pub(crate) fn get_domain(input: &[u8], output: &mut [u8]) -> u32 {
    if let Some(domain) = psl::domain(input) {
        let domain = domain.as_bytes();
        let len = domain.len();
        output[0..len].copy_from_slice(domain);
        return domain.len() as u32;
    }
    0
}

pub(crate) fn get_tld(input: &[u8], output: &mut [u8]) -> u32 {
    if let Some(domain) = psl::domain(input) {
        let tldb = domain.suffix().as_bytes();
        output[..tldb.len()].copy_from_slice(tldb);
        return tldb.len() as u32;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_and_suffix() {
        let mut out = [0; 64];
        let data = b"mail.example.co.uk";
        let n = get_domain(data, &mut out);
        assert_eq!(&out[..n as usize], b"example.co.uk");
        let n = get_tld(data, &mut out);
        assert_eq!(&out[..n as usize], b"co.uk");
        assert_eq!(get_domain(b"co.uk", &mut out), 0);
        assert_eq!(get_tld(b"localhost", &mut out), 0);
    }
}
