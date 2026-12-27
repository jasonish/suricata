/* Copyright (C) 2020-2022 Open Information Security Foundation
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

const HTTP2_MAX_REPEATED_HEADERS_SIZE: usize = 4096;
const HTTP2_MAX_REPEATED_HEADER_NAME_LEN: usize = 32;

#[derive(Default)]
pub(super) struct HTTP2RepeatedHeaders {
    pub names: HashSet<usize>,
    pub values: HashSet<usize>,
    pub size: usize,
}

impl HTTP2RepeatedHeaders {
    pub fn add(&mut self, block: &parser::HTTP2FrameHeaderBlock) -> bool {
        let ptr = match block {
            parser::HTTP2FrameHeaderBlock::Value(x) => match x.name {
                parser::HTTP2HeaderValue::StaticIndexed(ns) => ns.as_ptr() as usize,
                parser::HTTP2HeaderValue::DynamicIndexed(ref nd) => Rc::as_ptr(nd) as usize,
                parser::HTTP2HeaderValue::Dynamic(_) => {
                    return false;
                }
            },
            _ => {
                return false;
            }
        };
        if self.names.insert(ptr) {
            // was not already in self.names : first time we see this name in the tx
            if let Some(value) = block.dynamic_value() {
                _ = self.values.insert(Rc::as_ptr(value) as usize);
            }
            return false;
        }
        self.size += block.name().len();
        if let Some(value) = block.dynamic_value() {
            if Rc::strong_count(value) > 2 && !self.values.insert(Rc::as_ptr(value) as usize) {
                self.size += block.value().len();
                // same name+value
                return true;
            }
        }
        // always keep headers whose name is <= HTTP2_MAX_REPEATED_HEADER_NAME_LEN
        // and drop bigger ones only when total size reached the threshold
        self.size > HTTP2_MAX_REPEATED_HEADERS_SIZE
            && block.name().len() > HTTP2_MAX_REPEATED_HEADER_NAME_LEN
    }
}
