/* Copyright (C) 2020-2021 Open Information Security Foundation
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

// Author: Frank Honza <frank.honza@dcso.de>

// Both adapters use the same event order. The native engine derives
// string conversion, while the legacy registration also exports FFI.
#[derive(super::EventNames, Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IkeEvent {
    MalformedData = 0,
    NoEncryption = 1,
    WeakCryptoEnc = 2,
    WeakCryptoPrf = 3,
    WeakCryptoDh = 4,
    WeakCryptoAuth = 5,
    WeakCryptoNoDh = 6,
    WeakCryptoNoAuth = 7,
    InvalidProposal = 8,
    UnknownProposal = 9,
    PayloadExtraData = 10,
    MultipleServerProposal = 11,
}
