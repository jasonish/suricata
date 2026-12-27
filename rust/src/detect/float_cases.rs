//! Original f64 adapter cases, using the same parser and matcher directly.
use super::float::*;
use num_traits::float::FloatCore;

fn parse(input: &str, arg1: f64, arg2: f64, mode: DetectFloatMode) -> DetectFloatData<f64> {
    let (_, data) = detect_parse_float::<f64>(input).unwrap();
    assert_eq!(format!("{:.3}", data.arg1), format!("{arg1:.3}"));
    assert_eq!(format!("{:.3}", data.arg2), format!("{arg2:.3}"));
    assert_eq!(data.mode, mode);
    data
}

fn do_match_test(val: &str, arg1: f64, arg1_cmp: f64, arg2: f64, mode: DetectFloatMode) {
    let data = parse(val, arg1, arg2, mode);
    assert!(detect_match_float(&data, arg1_cmp));
}

fn do_match_test_arg1(val: &str, arg1: f64, arg1_cmp: f64, mode: DetectFloatMode) {
    do_match_test(val, arg1, arg1_cmp, FloatCore::min_value(), mode);
}

fn do_parse_test(val: &str, arg1: f64, arg2: f64, mode: DetectFloatMode) {
    parse(val, arg1, arg2, mode);
}

fn do_parse_test_arg1(val: &str, arg1: f64, mode: DetectFloatMode) {
    do_parse_test(val, arg1, FloatCore::min_value(), mode);
}

#[test]
fn test_ffi_detect_match_valid() {
    do_match_test_arg1("1.0", 1.0, 1.0, DetectFloatMode::DetectFloatModeEqual);
    do_match_test_arg1("> 1.0", 1.0, 1.1, DetectFloatMode::DetectFloatModeGt);
    do_match_test_arg1(">= 1.0", 1.0, 1.0, DetectFloatMode::DetectFloatModeGte);
    do_match_test_arg1("<= 1.0", 1.0, 1.0, DetectFloatMode::DetectFloatModeLte);
    do_match_test_arg1("< 1.0", 1.0, 0.9, DetectFloatMode::DetectFloatModeLt);
    do_match_test_arg1("= 1.0", 1.0, 1.0, DetectFloatMode::DetectFloatModeEqual);
    do_match_test_arg1("!= 1.0", 1.0, 1.1, DetectFloatMode::DetectFloatModeNe);
    do_match_test(
        "37.0-42.0",
        37.0,
        37.1,
        42.0,
        DetectFloatMode::DetectFloatModeRange,
    );
    do_match_test(
        "37.0-42.0",
        37.0,
        41.9,
        42.0,
        DetectFloatMode::DetectFloatModeRange,
    );
    do_match_test_arg1(
        ">= 4.15",
        4.15,
        4.150007324019584,
        DetectFloatMode::DetectFloatModeGte,
    );
    do_match_test_arg1(
        "> 4.15",
        4.15,
        4.150007324019584,
        DetectFloatMode::DetectFloatModeGt,
    );
}

#[test]
fn test_ffi_detect_parse_valid() {
    do_parse_test_arg1("1.0", 1.0, DetectFloatMode::DetectFloatModeEqual);
    do_parse_test_arg1("> 1.0", 1.0, DetectFloatMode::DetectFloatModeGt);
    do_parse_test_arg1(">= 1.0", 1.0, DetectFloatMode::DetectFloatModeGte);
    do_parse_test_arg1("<= 1.0", 1.0, DetectFloatMode::DetectFloatModeLte);
    do_parse_test_arg1("< 1.0", 1.0, DetectFloatMode::DetectFloatModeLt);
    do_parse_test_arg1("= 1.0", 1.0, DetectFloatMode::DetectFloatModeEqual);
    do_parse_test_arg1("!= 1.0", 1.0, DetectFloatMode::DetectFloatModeNe);
    do_parse_test(
        "37.0-42.0",
        37.0,
        42.0,
        DetectFloatMode::DetectFloatModeRange,
    );
}
