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

//! The DNP3 object table: one [`ObjectDef`] per supported group and
//! variation, in the order of IEEE 1815-2012, listing the fields of a
//! point as they appear on the wire.
//!
//! The field names are the keys used in the EVE `dnp3` log and in the
//! Lua `objects` table, so a change here changes the logged output.
//! Bit fields are listed least significant bit first. The table must
//! stay sorted by group and variation for the lookup in
//! [`super::objects::find_object`].

use super::objects::Kind::*;
use super::objects::{FieldDef, Kind, Len, ObjectDef};

const DEF: ObjectDef = ObjectDef {
    group: 0,
    variation: 0,
    packed: None,
    require_prefix_code: None,
    require_size_prefix: false,
    fields: &[],
};

const fn f(name: &'static str, kind: Kind) -> FieldDef {
    FieldDef { name, kind }
}

const fn bits(fields: &'static [(&'static str, u8)]) -> FieldDef {
    FieldDef {
        name: "",
        kind: Bits(fields),
    }
}

/// All supported objects, sorted by group and variation.
#[rustfmt::skip]
pub static OBJECTS: &[ObjectDef] = &[
    // Group 1: Binary Input
    ObjectDef { group: 1, variation: 1, packed: Some(1), fields: &[f("state", U8)], ..DEF },
    ObjectDef {
        group: 1, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("chatter_filter", 1), ("reserved", 1), ("state", 1)
            ]),
        ],
        ..DEF
    },

    // Group 2: Binary Input Event
    ObjectDef { group: 2, variation: 1, fields: &[f("state", U8)], ..DEF },
    ObjectDef {
        group: 2, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("chatter_filter", 1), ("reserved", 1), ("state", 1)
            ]),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 2, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("chatter_filter", 1), ("reserved", 1), ("state", 1)
            ]),
            f("timestamp", U16),
        ],
        ..DEF
    },

    // Group 3: Double-bit Binary Input
    ObjectDef { group: 3, variation: 1, packed: Some(2), fields: &[f("state", U8)], ..DEF },
    ObjectDef {
        group: 3, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("chatter_filter", 1), ("state", 2)
            ]),
        ],
        ..DEF
    },

    // Group 4: Double-bit Binary Input Event
    ObjectDef {
        group: 4, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("chatter_filter", 1), ("state", 2)
            ]),
        ],
        ..DEF
    },
    ObjectDef {
        group: 4, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("chatter_filter", 1), ("state", 2)
            ]),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 4, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("chatter_filter", 1), ("state", 2)
            ]),
            f("relative_time_ms", U16),
        ],
        ..DEF
    },

    // Group 10: Binary Output
    ObjectDef { group: 10, variation: 1, packed: Some(1), fields: &[f("state", U8)], ..DEF },
    ObjectDef {
        group: 10, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("reserved0", 1), ("reserved1", 1), ("state", 1)
            ]),
        ],
        ..DEF
    },

    // Group 11: Binary Output Event
    ObjectDef {
        group: 11, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("reserved0", 1), ("reserved1", 1), ("state", 1)
            ]),
        ],
        ..DEF
    },
    ObjectDef {
        group: 11, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("reserved0", 1), ("reserved1", 1), ("state", 1)
            ]),
            f("timestamp", Time),
        ],
        ..DEF
    },

    // Group 12: Binary Output Command
    ObjectDef {
        group: 12, variation: 1,
        fields: &[
            bits(&[("op_type", 4), ("qu", 1), ("cr", 1), ("tcc", 2)]),
            f("count", U8),
            f("ontime", U32),
            f("offtime", U32),
            bits(&[("status_code", 7), ("reserved", 1)]),
        ],
        ..DEF
    },
    ObjectDef {
        group: 12, variation: 2,
        fields: &[
            bits(&[("op_type", 4), ("qu", 1), ("cr", 1), ("tcc", 2)]),
            f("count", U8),
            f("ontime", U32),
            f("offtime", U32),
            bits(&[("status_code", 7), ("reserved", 1)]),
        ],
        ..DEF
    },
    ObjectDef { group: 12, variation: 3, packed: Some(1), fields: &[f("point", U8)], ..DEF },

    // Group 13: Binary Output Command Event
    ObjectDef {
        group: 13, variation: 1,
        fields: &[
            bits(&[("status_code", 7), ("commanded_state", 1)]),
        ],
        ..DEF
    },
    ObjectDef {
        group: 13, variation: 2,
        fields: &[
            bits(&[("status_code", 7), ("commanded_state", 1)]),
            f("timestamp", Time),
        ],
        ..DEF
    },

    // Group 20: Counter
    ObjectDef {
        group: 20, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 20, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 20, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 20, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U16),
        ],
        ..DEF
    },
    ObjectDef { group: 20, variation: 5, fields: &[f("count", U32)], ..DEF },
    ObjectDef { group: 20, variation: 6, fields: &[f("count", U16)], ..DEF },
    ObjectDef { group: 20, variation: 7, fields: &[f("count", U32)], ..DEF },
    ObjectDef { group: 20, variation: 8, fields: &[f("count", U16)], ..DEF },

    // Group 21: Frozen Counter
    ObjectDef {
        group: 21, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 21, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 21, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 21, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 21, variation: 5,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved1", 1)
            ]),
            f("count", U32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 21, variation: 6,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved1", 1)
            ]),
            f("count", U16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 21, variation: 7,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 21, variation: 8,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef { group: 21, variation: 9, fields: &[f("count", U32)], ..DEF },
    ObjectDef { group: 21, variation: 10, fields: &[f("count", U16)], ..DEF },
    ObjectDef { group: 21, variation: 11, fields: &[f("count", U32)], ..DEF },
    ObjectDef { group: 21, variation: 12, fields: &[f("count", U16)], ..DEF },

    // Group 22: Counter Event
    ObjectDef {
        group: 22, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 22, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 22, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 22, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 22, variation: 5,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 22, variation: 6,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 22, variation: 7,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 22, variation: 8,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U16),
            f("timestamp", Time),
        ],
        ..DEF
    },

    // Group 23: Frozen Counter Event
    ObjectDef {
        group: 23, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 23, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 23, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 23, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 23, variation: 5,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 23, variation: 6,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("discontinuity", 1), ("reserved0", 1)
            ]),
            f("count", U16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 23, variation: 7,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 23, variation: 8,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("rollover", 1), ("reserved0", 1), ("reserved1", 1)
            ]),
            f("count", U16),
            f("timestamp", Time),
        ],
        ..DEF
    },

    // Group 30: Analog Input
    ObjectDef {
        group: 30, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 30, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
        ],
        ..DEF
    },
    ObjectDef { group: 30, variation: 3, fields: &[f("value", I32)], ..DEF },
    ObjectDef { group: 30, variation: 4, fields: &[f("value", I16)], ..DEF },
    ObjectDef {
        group: 30, variation: 5,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 30, variation: 6,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
        ],
        ..DEF
    },

    // Group 31: Frozen Analog Input
    ObjectDef {
        group: 31, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 31, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 31, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 31, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef { group: 31, variation: 5, fields: &[f("value", I32)], ..DEF },
    ObjectDef { group: 31, variation: 6, fields: &[f("value", I16)], ..DEF },
    ObjectDef {
        group: 31, variation: 7,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 31, variation: 8,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
        ],
        ..DEF
    },

    // Group 32: Analog Input Event
    ObjectDef {
        group: 32, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 32, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 32, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 32, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 32, variation: 5,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 32, variation: 6,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
        ],
        ..DEF
    },
    ObjectDef {
        group: 32, variation: 7,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 32, variation: 8,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
            f("timestamp", Time),
        ],
        ..DEF
    },

    // Group 33: Frozen Analog Input Event
    ObjectDef {
        group: 33, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 33, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 33, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 33, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 33, variation: 5,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 33, variation: 6,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
        ],
        ..DEF
    },
    ObjectDef {
        group: 33, variation: 7,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 33, variation: 8,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
            f("timestamp", Time),
        ],
        ..DEF
    },

    // Group 34: Analog Input Reporting Deadband
    ObjectDef { group: 34, variation: 1, fields: &[f("deadband_value", U16)], ..DEF },
    ObjectDef { group: 34, variation: 2, fields: &[f("deadband_value", U32)], ..DEF },
    ObjectDef { group: 34, variation: 3, fields: &[f("deadband_value", F32)], ..DEF },

    // Group 40: Analog Output Status
    ObjectDef {
        group: 40, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 40, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 40, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 40, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
        ],
        ..DEF
    },

    // Group 41: Analog Output
    ObjectDef {
        group: 41, variation: 1,
        fields: &[
            f("value", I32),
            f("control_status", U8),
        ],
        ..DEF
    },
    ObjectDef {
        group: 41, variation: 2,
        fields: &[
            f("value", I16),
            f("control_status", U8),
        ],
        ..DEF
    },
    ObjectDef {
        group: 41, variation: 3,
        fields: &[
            f("value", F32),
            f("control_status", U8),
        ],
        ..DEF
    },
    ObjectDef {
        group: 41, variation: 4,
        fields: &[
            f("value", F64),
            f("control_status", U8),
        ],
        ..DEF
    },

    // Group 42: Analog Output Event
    ObjectDef {
        group: 42, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 42, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 42, variation: 3,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 42, variation: 4,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", I16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 42, variation: 5,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 42, variation: 6,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
        ],
        ..DEF
    },
    ObjectDef {
        group: 42, variation: 7,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 42, variation: 8,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("over_range", 1), ("reference_err", 1), ("reserved0", 1)
            ]),
            f("value", F64),
            f("timestamp", Time),
        ],
        ..DEF
    },

    // Group 43: Analog Output Command Event
    ObjectDef {
        group: 43, variation: 1,
        fields: &[
            bits(&[("status_code", 7), ("reserved0", 1)]),
            f("commanded_value", I32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 43, variation: 2,
        fields: &[
            bits(&[("status_code", 7), ("reserved0", 1)]),
            f("commanded_value", I16),
        ],
        ..DEF
    },
    ObjectDef {
        group: 43, variation: 3,
        fields: &[
            bits(&[("status_code", 7), ("reserved0", 1)]),
            f("commanded_value", I32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 43, variation: 4,
        fields: &[
            bits(&[("status_code", 7), ("reserved0", 1)]),
            f("commanded_value", I16),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 43, variation: 5,
        fields: &[
            bits(&[("status_code", 7), ("reserved0", 1)]),
            f("commanded_value", F32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 43, variation: 6,
        fields: &[
            bits(&[("status_code", 7), ("reserved0", 1)]),
            f("commanded_value", F64),
        ],
        ..DEF
    },
    ObjectDef {
        group: 43, variation: 7,
        fields: &[
            bits(&[("status_code", 7), ("reserved0", 1)]),
            f("commanded_value", F32),
            f("timestamp", Time),
        ],
        ..DEF
    },
    ObjectDef {
        group: 43, variation: 8,
        fields: &[
            bits(&[("status_code", 7), ("reserved0", 1)]),
            f("commanded_value", F64),
            f("timestamp", Time),
        ],
        ..DEF
    },

    // Group 50: Time and Date
    ObjectDef { group: 50, variation: 1, fields: &[f("timestamp", Time)], ..DEF },
    ObjectDef {
        group: 50, variation: 2,
        fields: &[
            f("timestamp", Time),
            f("interval", U32),
        ],
        ..DEF
    },
    ObjectDef { group: 50, variation: 3, fields: &[f("timestamp", Time)], ..DEF },
    ObjectDef {
        group: 50, variation: 4,
        fields: &[
            f("timestamp", Time),
            f("interval_count", U32),
            f("interval_units", U8),
        ],
        ..DEF
    },

    // Group 51: Time and Date Common Time-of-Occurrence
    ObjectDef { group: 51, variation: 1, fields: &[f("timestamp", Time)], ..DEF },
    ObjectDef { group: 51, variation: 2, fields: &[f("timestamp", Time)], ..DEF },

    // Group 52: Time Delay
    ObjectDef { group: 52, variation: 1, fields: &[f("delay_secs", U16)], ..DEF },
    ObjectDef { group: 52, variation: 2, fields: &[f("delay_ms", U16)], ..DEF },

    // Group 70: File-Control
    ObjectDef {
        group: 70, variation: 1,
        fields: &[
            f("filename_size", U16),
            f("filetype_code", U8),
            f("attribute_code", U8),
            f("start_record", U16),
            f("end_record", U16),
            f("file_size", U32),
            f("created_timestamp", Time),
            f("permission", U16),
            f("file_id", U32),
            f("owner_id", U32),
            f("group_id", U32),
            f("file_function_code", U8),
            f("status_code", U8),
            f("filename", Chars { len: Len::Field("filename_size"), max: 65536 }),
            f("data_size", OptionalU16),
            f("data", Chars { len: Len::Field("data_size"), max: 65536 }),
        ],
        ..DEF
    },
    ObjectDef {
        group: 70, variation: 2,
        fields: &[
            f("username_offset", U16),
            f("username_size", U16),
            f("password_offset", U16),
            f("password_size", U16),
            f("authentication_key", U32),
            f("username", Chars { len: Len::Field("username_size"), max: 65536 }),
            f("password", Chars { len: Len::Field("password_size"), max: 65536 }),
        ],
        ..DEF
    },
    ObjectDef {
        group: 70, variation: 3,
        fields: &[
            f("filename_offset", U16),
            f("filename_size", U16),
            f("created", Time),
            f("permissions", U16),
            f("authentication_key", U32),
            f("file_size", U32),
            f("operational_mode", U16),
            f("maximum_block_size", U16),
            f("request_id", U16),
            f("filename", Chars { len: Len::Field("filename_size"), max: 65536 }),
        ],
        ..DEF
    },
    ObjectDef {
        group: 70, variation: 4, require_size_prefix: true,
        fields: &[
            f("file_handle", U32),
            f("file_size", U32),
            f("maximum_block_size", U16),
            f("request_id", U16),
            f("status_code", U8),
            f("optional_text", Chars { len: Len::Prefix, max: 256 }),
        ],
        ..DEF
    },
    ObjectDef {
        group: 70, variation: 5, require_size_prefix: true,
        fields: &[
            f("file_handle", U32),
            f("block_number", U32),
            f("file_data", Chars { len: Len::Prefix, max: 256 }),
        ],
        ..DEF
    },
    ObjectDef {
        group: 70, variation: 6, require_size_prefix: true,
        fields: &[
            f("file_handle", U32),
            f("block_number", U32),
            f("status_code", U8),
            f("optional_text", Chars { len: Len::Prefix, max: 256 }),
        ],
        ..DEF
    },
    ObjectDef {
        group: 70, variation: 7,
        fields: &[
            f("filename_offset", U16),
            f("filename_size", U16),
            f("file_type", U16),
            f("file_size", U32),
            f("created_timestamp", Time),
            f("permissions", U16),
            f("request_id", U16),
            f("filename", Chars { len: Len::Field("filename_size"), max: 65536 }),
        ],
        ..DEF
    },
    ObjectDef {
        group: 70, variation: 8, require_prefix_code: Some(5),
        fields: &[
            f("file_specification", Chars { len: Len::Prefix, max: 65536 }),
        ],
        ..DEF
    },

    // Group 80: Internal Indications
    ObjectDef { group: 80, variation: 1, packed: Some(1), fields: &[f("state", U8)], ..DEF },

    // Group 81: Device Storage
    ObjectDef {
        group: 81, variation: 1,
        fields: &[
            bits(&[("fill_percentage", 7), ("overflow_state", 1)]),
            f("group", U8),
            f("variation", U8),
        ],
        ..DEF
    },

    // Group 83: Private Registration Object
    ObjectDef {
        group: 83, variation: 1,
        fields: &[
            f("vendor_code", Vstr4),
            f("object_id", U16),
            f("length", U16),
            f("data_objects", Bytes(Len::Field("length"))),
        ],
        ..DEF
    },

    // Group 86: Data Set Descriptor
    ObjectDef {
        group: 86, variation: 2,
        fields: &[
            bits(&[
                ("rd", 1), ("wr", 1), ("st", 1), ("ev", 1), ("df", 1), ("padding0", 1),
                ("padding1", 1), ("padding2", 1)
            ]),
        ],
        ..DEF
    },

    // Group 102: Unsigned Integer
    ObjectDef { group: 102, variation: 1, fields: &[f("value", U8)], ..DEF },

    // Group 120: Authentication
    ObjectDef {
        group: 120, variation: 1, require_prefix_code: Some(5),
        fields: &[
            f("csq", U32),
            f("usr", U16),
            f("mal", U8),
            f("reason", U8),
            f("challenge_data", Bytes(Len::Prefix)),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 2, require_prefix_code: Some(5),
        fields: &[
            f("csq", U32),
            f("usr", U16),
            f("mac_value", Bytes(Len::Prefix)),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 3,
        fields: &[
            f("csq", U32),
            f("user_number", U16),
        ],
        ..DEF
    },
    ObjectDef { group: 120, variation: 4, fields: &[f("user_number", U16)], ..DEF },
    ObjectDef {
        group: 120, variation: 5, require_prefix_code: Some(5),
        fields: &[
            f("ksq", U32),
            f("user_number", U16),
            f("key_wrap_alg", U8),
            f("key_status", U8),
            f("mal", U8),
            f("challenge_data_len", U16),
            f("challenge_data", Bytes(Len::Field("challenge_data_len"))),
            f("mac_value", Bytes(Len::Prefix)),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 6, require_prefix_code: Some(5),
        fields: &[
            f("ksq", U24),
            f("usr", U16),
            f("wrapped_key_data", Bytes(Len::Prefix)),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 7, require_prefix_code: Some(5),
        fields: &[
            f("sequence_number", U32),
            f("usr", U16),
            f("association_id", U16),
            f("error_code", U8),
            f("time_of_error", Time),
            f("error_text", Chars { len: Len::Prefix, max: 65536 }),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 8, require_prefix_code: Some(5),
        fields: &[
            f("key_change_method", U8),
            f("certificate_type", U8),
            f("certificate", Bytes(Len::Prefix)),
        ],
        ..DEF
    },
    ObjectDef { group: 120, variation: 9, fields: &[f("mac_value", Bytes(Len::Prefix))], ..DEF },
    ObjectDef {
        group: 120, variation: 10, require_prefix_code: Some(5),
        fields: &[
            f("key_change_method", U8),
            f("operation", U8),
            f("scs", U32),
            f("user_role", U16),
            f("user_role_expiry_interval", U16),
            f("username_len", U16),
            f("user_public_key_len", U16),
            f("certification_data_len", U16),
            f("username", Chars { len: Len::Field("username_len"), max: 65536 }),
            f("user_public_key", Bytes(Len::Field("user_public_key_len"))),
            f("certification_data", Bytes(Len::Field("certification_data_len"))),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 11, require_prefix_code: Some(5),
        fields: &[
            f("key_change_method", U8),
            f("username_len", U16),
            f("master_challenge_data_len", U16),
            f("username", Chars { len: Len::Field("username_len"), max: 65536 }),
            f("master_challenge_data", Bytes(Len::Field("master_challenge_data_len"))),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 12, require_prefix_code: Some(5),
        fields: &[
            f("ksq", U32),
            f("user_number", U16),
            f("challenge_data_len", U16),
            f("challenge_data", Bytes(Len::Field("challenge_data_len"))),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 13, require_prefix_code: Some(5),
        fields: &[
            f("ksq", U32),
            f("user_number", U16),
            f("encrypted_update_key_len", U16),
            f("encrypted_update_key_data", Bytes(Len::Field("encrypted_update_key_len"))),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 14, require_prefix_code: Some(5),
        fields: &[
            f("digital_signature", Bytes(Len::Prefix)),
        ],
        ..DEF
    },
    ObjectDef {
        group: 120, variation: 15, require_prefix_code: Some(5),
        fields: &[
            f("mac", Bytes(Len::Prefix)),
        ],
        ..DEF
    },

    // Group 121: Security Statistic
    ObjectDef {
        group: 121, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("reserved0", 1), ("discontinuity", 1), ("reserved1", 1)
            ]),
            f("association_id", U16),
            f("count_value", U32),
        ],
        ..DEF
    },

    // Group 122: Security Statistic Event
    ObjectDef {
        group: 122, variation: 1,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("reserved0", 1), ("discontinuity", 1), ("reserved1", 1)
            ]),
            f("association_id", U16),
            f("count_value", U32),
        ],
        ..DEF
    },
    ObjectDef {
        group: 122, variation: 2,
        fields: &[
            bits(&[
                ("online", 1), ("restart", 1), ("comm_lost", 1), ("remote_forced", 1),
                ("local_forced", 1), ("reserved0", 1), ("discontinuity", 1), ("reserved1", 1)
            ]),
            f("association_id", U16),
            f("count_value", U32),
            f("timestamp", Time),
        ],
        ..DEF
    },
];
