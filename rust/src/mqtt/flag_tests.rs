/* Copyright (C) 2020 Open Information Security Foundation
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

// written by Sascha Steinbiss <sascha@steinbiss.name>

#[test]
fn mqtt_parse_flags() {
    let ctx = mqtt_flags_parse("retain").unwrap();
    assert_eq!(ctx.arg1, 1);
    assert_eq!(ctx.arg2, 1);
    let ctx = mqtt_flags_parse("dup").unwrap();
    assert_eq!(ctx.arg1, 8);
    assert_eq!(ctx.arg2, 8);
    let ctx = mqtt_flags_parse("retain,dup").unwrap();
    assert_eq!(ctx.arg1, 8 | 1);
    assert_eq!(ctx.arg2, 8 | 1);
    let ctx = mqtt_flags_parse("dup, retain").unwrap();
    assert_eq!(ctx.arg1, 8 | 1);
    assert_eq!(ctx.arg2, 8 | 1);
    let ctx = mqtt_flags_parse("retain,!dup").unwrap();
    assert_eq!(ctx.arg1, 1 | 8);
    assert_eq!(ctx.arg2, 1);
    assert!(mqtt_flags_parse("ref").is_none());
    assert!(mqtt_flags_parse("dup,!").is_none());
    assert!(mqtt_flags_parse("dup,!dup",).is_none());
    assert!(mqtt_flags_parse("!retain,retain",).is_none());
}

#[test]
fn mqtt_parse_conn_flags() {
    let ctx = mqtt_connflags_parse("username").unwrap();
    assert_eq!(ctx.arg1, 0x80);
    assert_eq!(ctx.arg2, 0x80);
    let ctx = mqtt_connflags_parse("username,password,will,will_retain,clean_session").unwrap();
    assert_eq!(ctx.arg1, 0xE6);
    assert_eq!(ctx.arg2, 0xE6);
    let ctx =
        mqtt_connflags_parse("!username,!password,!will,!will_retain,!clean_session").unwrap();
    assert_eq!(ctx.arg1, 0xE6);
    assert_eq!(ctx.arg2, 0);
    let ctx = mqtt_connflags_parse("   username,password").unwrap();
    assert_eq!(ctx.arg1, 0xC0);
    assert_eq!(ctx.arg2, 0xC0);
    assert!(mqtt_connflags_parse("foobar").is_none());
    assert!(mqtt_connflags_parse("will,!").is_none());
    assert!(mqtt_connflags_parse("").is_none());
    assert!(mqtt_connflags_parse("username, username").is_none());
    assert!(mqtt_connflags_parse("!username, username").is_none());
    assert!(mqtt_connflags_parse("!username,password,!password").is_none());
    assert!(mqtt_connflags_parse("will, username,password,   !will, will",).is_none());
}

#[test]
fn mqtt_type_test_parse() {
    let ctx = detect_parse_array_uint_enum::<u8, MQTTTypeCode>("CONNECT").unwrap();
    assert_eq!(ctx.du.arg1, 1);
    assert_eq!(ctx.du.mode, DetectUintMode::DetectUintModeEqual);
    let ctx = detect_parse_array_uint_enum::<u8, MQTTTypeCode>("PINGRESP").unwrap();
    assert_eq!(ctx.du.arg1, 13);
    assert_eq!(ctx.du.mode, DetectUintMode::DetectUintModeEqual);
    let ctx = detect_parse_array_uint_enum::<u8, MQTTTypeCode>("auth").unwrap();
    assert_eq!(ctx.du.arg1, 15);
    assert_eq!(ctx.du.mode, DetectUintMode::DetectUintModeEqual);
    assert!(detect_parse_array_uint_enum::<u8, MQTTTypeCode>("invalidopt").is_none());
    let ctx = detect_parse_array_uint_enum::<u8, MQTTTypeCode>("unassigned").unwrap();
    assert_eq!(ctx.du.arg1, 0);
    assert_eq!(ctx.du.mode, DetectUintMode::DetectUintModeEqual);
}
