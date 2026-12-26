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

//! JSON input for contextual datasets.

use serde_json::Value;
#[cfg(unix)]
use std::ffi::OsStr;
use std::ffi::{CStr, CString};
use std::io::BufReader;
use std::os::raw::c_char;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::ptr;

#[no_mangle]
pub unsafe extern "C" fn SCDatasetJsonValidate(input: *const c_char) -> bool {
    let bytes = CStr::from_ptr(input).to_bytes();
    // The socket command also accepted numbers and directly quoted strings
    // alongside the objects and arrays accepted by json_loads.
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(_) | Value::Array(_) | Value::Number(_)) => true,
        Ok(Value::String(_)) => bytes.first() == Some(&b'"') && bytes.last() == Some(&b'"'),
        _ => false,
    }
}

pub struct SCDatasetJsonRecords {
    records: std::vec::IntoIter<Value>,
    key: CString,
    context: CString,
}

fn lookup<'a>(mut value: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    for part in path.split('.') {
        value = value.get_mut(part)?;
    }
    Some(value)
}

impl SCDatasetJsonRecords {
    fn new(values: Vec<Value>) -> Self {
        Self {
            records: values.into_iter(),
            key: CString::default(),
            context: CString::default(),
        }
    }

    fn next(&mut self, path: &str, remove: bool) -> Option<bool> {
        let (prefix, key) = match path.rsplit_once('.') {
            Some((prefix, key)) => (Some(prefix), key),
            None => (None, path),
        };
        for mut record in self.records.by_ref() {
            let parent = match prefix {
                Some(prefix) => lookup(&mut record, prefix),
                None => Some(&mut record),
            };
            let Some(fields) = parent.and_then(Value::as_object_mut) else {
                continue;
            };
            let Some(field) = fields.get(key) else {
                continue;
            };
            self.key = CString::new(field.as_str()?).ok()?;
            if remove {
                fields.shift_remove(key);
            }
            let context = serde_json::to_string(&record).ok()?;
            self.context = CString::new(context).ok()?;
            return Some(true);
        }
        Some(false)
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCDatasetJsonRecordsLoad(
    file: *const c_char, array_key: *const c_char, missing_key: &mut bool,
) -> *mut SCDatasetJsonRecords {
    *missing_key = false;
    let file = CStr::from_ptr(file);
    // For logging only, the path may not be valid UTF-8.
    let path = file.to_string_lossy();
    #[cfg(unix)]
    let file = OsStr::from_bytes(file.to_bytes());
    #[cfg(not(unix))]
    let Ok(file) = file.to_str() else {
        SCLogError!("Failed to open '{}': path is not valid UTF-8", path);
        return ptr::null_mut();
    };
    let input = match std::fs::File::open(file) {
        Ok(input) => input,
        Err(e) => {
            SCLogError!("Failed to open '{}': {}", path, e);
            return ptr::null_mut();
        }
    };
    let mut root = match serde_json::from_reader::<_, Value>(BufReader::new(input)) {
        Ok(root) => root,
        Err(e) => {
            SCLogError!("Failed to parse {}: {}", path, e);
            return ptr::null_mut();
        }
    };
    let key = if array_key.is_null() || *array_key == 0 {
        None
    } else {
        let Ok(key) = CStr::from_ptr(array_key).to_str() else {
            *missing_key = true;
            return ptr::null_mut();
        };
        Some(key)
    };
    let array = match key {
        Some(key) => lookup(&mut root, key),
        None => Some(&mut root),
    };
    match array.map(Value::take) {
        Some(Value::Array(values)) => Box::into_raw(Box::new(SCDatasetJsonRecords::new(values))),
        None => {
            *missing_key = true;
            ptr::null_mut()
        }
        Some(_) => {
            if let Some(key) = key {
                SCLogError!("Value at '{}' in '{}' is not an array", key, path);
            } else {
                SCLogError!("Root value in '{}' is not an array", path);
            }
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCDatasetJsonRecordsLine(
    input: *const c_char,
) -> *mut SCDatasetJsonRecords {
    match serde_json::from_slice(CStr::from_ptr(input).to_bytes()) {
        Ok(value @ (Value::Object(_) | Value::Array(_))) => {
            Box::into_raw(Box::new(SCDatasetJsonRecords::new(vec![value])))
        }
        _ => ptr::null_mut(),
    }
}

/// Return 1 for a match, 0 at EOF, -1 after consuming a bad record, or
/// -2 for an invalid path. The output pointers remain valid until the
/// next call or until the records are freed.
#[no_mangle]
pub unsafe extern "C" fn SCDatasetJsonRecordsNext(
    records: &mut SCDatasetJsonRecords, path: *const c_char, remove: bool, key: &mut *const c_char,
    context: &mut *const c_char,
) -> i32 {
    let Ok(path) = CStr::from_ptr(path).to_str() else {
        return -2;
    };
    match records.next(path, remove) {
        Some(true) => {
            *key = records.key.as_ptr();
            *context = records.context.as_ptr();
            1
        }
        Some(false) => 0,
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCDatasetJsonRecordsFree(records: *mut SCDatasetJsonRecords) {
    drop(Box::from_raw(records));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_records() {
        let input = r#"[{},{"ioc":{"host":"example","year":2005},"a\"b":[null,true,-1,1.25,18446744073709551616,0.123456789012345678901]}]"#;
        let values = serde_json::from_str(input).unwrap();
        let mut records = SCDatasetJsonRecords::new(values);
        assert_eq!(records.next("ioc.host", true), Some(true));
        assert_eq!(records.key.as_c_str(), c"example");
        assert_eq!(
            records.context.to_str().unwrap(),
            r#"{"ioc":{"year":2005},"a\"b":[null,true,-1,1.25,18446744073709551616,0.123456789012345678901]}"#
        );
        assert_eq!(records.next("ioc.host", true), Some(false));
    }

    #[test]
    fn dataset_escaping() {
        let input = r#"[{"id":"a\"b","note":"line\n\\\u0000"}]"#;
        let mut records = SCDatasetJsonRecords::new(serde_json::from_str(input).unwrap());
        assert_eq!(records.next("id", false), Some(true));
        assert_eq!(records.key.as_c_str(), c"a\"b");
        assert_eq!(
            records.context.to_str().unwrap(),
            &input[1..input.len() - 1]
        );
    }

    #[test]
    fn dataset_scalar_validation() {
        unsafe {
            assert!(SCDatasetJsonValidate(c"1.25".as_ptr()));
            assert!(SCDatasetJsonValidate(c"\"text\"".as_ptr()));
            assert!(SCDatasetJsonValidate(c"\"line\\n\"".as_ptr()));
            assert!(!SCDatasetJsonValidate(c"\"text\"\r\n".as_ptr()));
            assert!(!SCDatasetJsonValidate(c"true\n".as_ptr()));
            assert!(!SCDatasetJsonValidate(c"false".as_ptr()));
            assert!(!SCDatasetJsonValidate(c"null".as_ptr()));
            assert!(!SCDatasetJsonValidate(c"1.25invalid".as_ptr()));
            assert!(!SCDatasetJsonValidate(c"\"text\" \"more\"".as_ptr()));
        }
    }
}
