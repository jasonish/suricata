/* Copyright (C) 2026 Open Information Security Foundation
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

//! Shared helpers for transforms whose key is not a literal in the rule.
//!
//! Two key sources are supported:
//!
//! * a fixed location within the inspection buffer, read at transform time
//!   ([`VariableKeyLocation`] / [`variable_key_bytes`]); and
//! * a `byte_extract` or `byte_math` variable, resolved against the signature
//!   at setup ([`parse_byte_var`] / [`resolve_byte_var`]) and read from the
//!   thread context at transform time ([`byte_var_key_bytes`]).

use std::ffi::CString;
use suricata_sys::sys::{
    DetectEngineThreadCtx, SCDetectByteVarResolve, SCDetectEngineThreadCtxGetByteVar,
    SCSignatureSetVarTransform, Signature,
};

include!("native/varkey.rs");

/// Resolve a parsed byte-variable spec against signature `s`: look up the
/// variable, settle the key width, validate it, and mark the transform so its
/// buffer is not used for the fast pattern. The variable is set during rule
/// inspection, after prefilter.
/// Returns the compiled key, or `None` on any error (already logged).
///
/// # Safety
///
/// `s` must be a valid signature pointer; intended to be called from a
/// transform's `Setup` callback.
pub(super) unsafe fn resolve_byte_var(s: *mut Signature, spec: &ByteVarSpec) -> Option<ByteVarKey> {
    let cname = CString::new(spec.name.as_str()).ok()?;
    let mut local_id: u8 = 0;
    let mut default_nbytes: u8 = 0;
    if !SCDetectByteVarResolve(s, cname.as_ptr(), &mut local_id, &mut default_nbytes) {
        SCLogError!(
            "transform 'var': unknown byte_extract or byte_math variable '{}'",
            spec.name
        );
        return None;
    }
    // Use the explicit width if given, otherwise the variable's default width.
    // A byte_math result has no default width, and neither does a byte_extract
    // with string, multiplier or align (all reported as 0), so an explicit
    // width is required there.
    let nbytes = match spec.width {
        Some(w) => w,
        None => {
            if default_nbytes == 0 {
                SCLogError!(
                    "transform 'var': variable '{}' has no default width; specify the key width, e.g. 'var <name> <width>'",
                    spec.name
                );
                return None;
            }
            default_nbytes
        }
    };
    if nbytes == 0 || nbytes > 8 {
        SCLogError!("transform 'var': key width must be 1-8 bytes");
        return None;
    }
    // The variable is set during rule inspection, after prefilter, so the
    // transformed buffer can't be built for the MPM.
    SCSignatureSetVarTransform(s);
    Some(ByteVarKey { local_id, nbytes })
}

/// Read the byte-variable key's value from the thread context and render its
/// low `nbytes` big-endian into `out`, returning the written slice. `out` must
/// be at least `key.nbytes` (<= 8) bytes long. Returns `None` if `det` is null.
///
/// # Safety
///
/// `det` must be a valid thread-context pointer or null.
pub(super) unsafe fn byte_var_key_bytes<'a>(
    det: *mut DetectEngineThreadCtx, key: &ByteVarKey, out: &'a mut [u8],
) -> Option<&'a [u8]> {
    if det.is_null() {
        return None;
    }
    // Render the low `nbytes` bytes of the value big-endian, whatever endian
    // option byte_extract or byte_math used.
    let value = SCDetectEngineThreadCtxGetByteVar(det, key.local_id);
    let n = key.nbytes as usize;
    out[..n].copy_from_slice(&value.to_be_bytes()[8 - n..]);
    Some(&out[..n])
}
