/* Copyright (C) 2017 Open Information Security Foundation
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

//! Module for retrieving configuration details.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::os::raw::c_int;
use std::ptr;
use std::str;
use std::str::FromStr;
use suricata_sys::sys::SCConfGetChildValue;
use suricata_sys::sys::SCConfGetChildValueBool;
use suricata_sys::sys::SCConfGetFirstNode;
use suricata_sys::sys::SCConfGetNextNode;
use suricata_sys::sys::SCConfGetNode;
use suricata_sys::sys::SCConfGetValueNode;
use suricata_sys::sys::SCConfNode;
use suricata_sys::sys::SCConfNodeLookupChild;

pub fn conf_get_node(key: &str) -> Option<ConfNode> {
    let key = if let Ok(key) = CString::new(key) {
        key
    } else {
        return None;
    };

    let node = unsafe { SCConfGetNode(key.as_ptr()) };
    if node.is_null() {
        None
    } else {
        Some(ConfNode::wrap(node))
    }
}

pub use suricata_ffi::conf::{conf_get, conf_get_bool};

/// Wrap a Suricata ConfNode and expose some of its methods with a
/// Rust friendly interface.
#[derive(Copy, Clone)]
pub struct ConfNode {
    pub conf: *const SCConfNode,
}

pub(crate) struct ConfNodeIter {
    node: ConfNode,
    start: bool,
}

impl Iterator for ConfNodeIter {
    type Item = ConfNode;

    fn next(&mut self) -> Option<Self::Item> {
        let r = if self.start {
            self.start = false;
            self.node.first()
        } else {
            self.node.next()
        };
        if let Some(n) = r {
            self.node = n;
            return Some(self.node);
        }
        r
    }
}

impl ConfNode {
    pub fn wrap(conf: *const SCConfNode) -> Self {
        return Self { conf };
    }

    // Return the value of key as T like u16.
    pub(crate) fn get_child_from<T: FromStr>(&self, key: &str) -> Option<T> {
        if let Some(n) = self.get_child_node(key) {
            if let Ok(r) = T::from_str(n.value()) {
                return Some(r);
            }
        }
        return None;
    }

    pub fn get_child_node(&self, key: &str) -> Option<ConfNode> {
        let node = unsafe {
            let s = CString::new(key).unwrap();
            SCConfNodeLookupChild(self.conf, s.as_ptr())
        };
        if node.is_null() {
            None
        } else {
            Some(ConfNode::wrap(node))
        }
    }

    pub(crate) fn iter(&self) -> ConfNodeIter {
        ConfNodeIter {
            node: *self,
            start: true,
        }
    }

    pub fn first(&self) -> Option<ConfNode> {
        let node = unsafe { SCConfGetFirstNode(self.conf) };
        if node.is_null() {
            None
        } else {
            Some(ConfNode::wrap(node))
        }
    }

    pub fn next(&self) -> Option<ConfNode> {
        let node = unsafe { SCConfGetNextNode(self.conf) };
        if node.is_null() {
            None
        } else {
            Some(ConfNode::wrap(node))
        }
    }

    pub fn value(&self) -> &str {
        let vptr = unsafe { SCConfGetValueNode(self.conf) };
        if vptr.is_null() {
            return "";
        }
        let value = std::str::from_utf8(unsafe { CStr::from_ptr(vptr).to_bytes() }).unwrap();
        return value;
    }

    pub fn get_child_value(&self, key: &str) -> Option<&str> {
        let mut vptr: *const c_char = ptr::null_mut();

        unsafe {
            let s = CString::new(key).unwrap();
            if SCConfGetChildValue(self.conf, s.as_ptr(), &mut vptr) != 1 {
                return None;
            }
        }

        if vptr.is_null() {
            return None;
        }

        let value = str::from_utf8(unsafe { CStr::from_ptr(vptr).to_bytes() }).unwrap();

        return Some(value);
    }

    pub fn get_child_bool(&self, key: &str) -> bool {
        let mut vptr: c_int = 0;

        unsafe {
            let s = CString::new(key).unwrap();
            if SCConfGetChildValueBool(self.conf, s.as_ptr(), &mut vptr) != 1 {
                return false;
            }
        }

        return vptr == 1;
    }
}

#[path = "conf_native.rs"]
mod memory;
pub use memory::get_memval;
