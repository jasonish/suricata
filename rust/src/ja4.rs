/* Copyright (C) 2023-2024 Open Information Security Foundation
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

// Author: Sascha Steinbiss <sascha@steinbiss.name>

*/
use crate::handshake::HandshakeParams;

pub const JA4_HEX_LEN: usize = 36;

#[cfg(feature = "ja4")]
mod native;
#[cfg(feature = "ja4")]
pub use native::JA4;
#[cfg(feature = "ja4")]
pub(crate) use native::JA4Impl;

#[cfg(not(feature = "ja4"))]
mod disabled {
    use super::HandshakeParams;

    pub(crate) trait JA4Impl {
        fn try_new(hs: &HandshakeParams) -> Option<JA4>;
    }

    #[derive(Debug, PartialEq)]
    pub struct JA4 {
        hash: String,
    }

    impl AsRef<str> for JA4 {
        fn as_ref(&self) -> &str {
            &self.hash
        }
    }

    impl JA4Impl for JA4 {
        fn try_new(_hs: &HandshakeParams) -> Option<Self> {
            None
        }
    }
}

#[cfg(not(feature = "ja4"))]
pub use disabled::JA4;
#[cfg(not(feature = "ja4"))]
pub(crate) use disabled::JA4Impl;

// C ABI
#[cfg(feature = "ja4")]
#[no_mangle]
pub unsafe extern "C" fn SCJA4GetHash(hs: &HandshakeParams, out: &mut [u8; JA4_HEX_LEN]) {
    if let Some(ja4) = JA4::try_new(hs) {
        out[0..JA4_HEX_LEN].copy_from_slice(ja4.as_ref().as_bytes());
    }
}
