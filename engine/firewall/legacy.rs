//! Lower-bound application hook cases from src/tests/detect.c.
//! Unlike the C state store, the native walk has one slot per firewall
//! entry. No threat detection entries are added to this list.
use super::*;

fn http(index: usize, prior: bool) -> Hook {
    Hook::App { protocol: Protocol::Http, dir: 0, index, prior }
}

fn count(hooks: &[Hook], state: usize) -> usize {
    hooks.iter().filter(|hook| hook.covers(state)).count()
}

#[test]
fn lte_coverage01() {
    let hooks = [http(3, true), http(3, true), http(2, false)];
    for state in 0..=3 {
        assert_eq!(count(&hooks, state), 2);
    }
    assert_eq!(count(&hooks, 4), 0);
    assert_eq!(count(&hooks, usize::MAX), 0);
    assert!(!hooks[2].covers(2));
    assert!(hooks[1].covers(3));
    assert_eq!(count(&hooks[1..], 3), 1);
    assert_eq!(count(&hooks[2..], 3), 0);
}

#[test]
fn lte_coverage02() {
    let hooks = [http(1, true), http(4, true)];
    let counts = |pending: &[Hook]| std::array::from_fn(|state| count(pending, state));
    assert_eq!(counts(&hooks), [2, 2, 1, 1, 1, 0]);
    // Once the first hook resolves the second still defers defaults.
    assert_eq!(counts(&hooks[1..]), [1, 1, 1, 1, 1, 0]);
    assert_eq!(counts(&hooks[2..]), [0; 6]);
}

#[test]
fn lte_coverage03() {
    // Re-evaluating an existing entry leaves no residual coverage.
    let mut hooks = vec![http(1, true)];
    for _ in 0..2 {
        assert_eq!(count(&hooks, 1), 1);
    }
    hooks.clear();
    hooks.push(http(1, false));
    assert_eq!(count(&hooks, 0), 0);
    hooks.push(http(2, true));
    for state in 0..=2 {
        assert_eq!(count(&hooks, state), 1);
    }
    assert_eq!(count(&hooks, 3), 0);
}
