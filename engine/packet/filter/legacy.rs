//! Flow counter table validation from util-ebpf.c.
use super::*;

#[test]
fn counter_capacity() {
    for (possible, slots, per_cpu, shared) in [
        (16, 16, true, true),
        (16, 17, true, true),
        (16, 15, false, true),
        (16, 1, false, true),
        (16, 0, false, false),
        (1, 1, true, true),
        (1, 0, false, false),
        (-libc::ENOENT, 16, false, true),
        (0, 16, false, true),
        (0, 0, false, false),
    ] {
        for kind in [5, 10, 6] {
            assert_eq!(check_table(b"flow_table_v4", kind, 16, 16, possible, slots).is_ok(), per_cpu);
        }
        for kind in [1, 9, 2] {
            assert_eq!(check_table(b"flow_table_v4", kind, 16, 16, possible, slots).is_ok(), shared);
        }
    }
}

#[test]
fn table_layout() {
    let v4 = b"flow_table_v4";
    let v6 = b"flow_table_v6";
    assert_ne!(key_size(v4), key_size(v6));
    for (name, size, wrong) in [(v4, 16, 40), (v6, 40, 16)] {
        assert!(check_table(name, 1, size, 16, 1, 1).is_ok());
        for key in [size - 1, size + 1, wrong] {
            assert!(check_table(name, 1, key, 16, 1, 1).is_err());
        }
        for value in [0, 8, 24] {
            assert!(check_table(name, 1, size, value, 1, 1).is_err());
        }
    }
    assert!(check_table(b"unrelated", 1, 4, 8, 1, 1).is_ok());
}

#[test]
fn possible_cpu_bounds() {
    assert_eq!(possible_cpus(-libc::ENOENT), 1);
    assert_eq!(possible_cpus(0), 1);
    assert_eq!(possible_cpus(1), 1);
    assert_eq!(possible_cpus(16), 16);
    assert_eq!(possible_cpus(65535), u16::MAX);
    assert_eq!(possible_cpus(65536), u16::MAX);
    assert!(check_table(b"flow_table_v6", 5, 40, 16, 65536, u16::MAX).is_err());
}
