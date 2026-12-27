use super::*;
use chrono::FixedOffset;

#[test]
fn time_size_grammar() {
    for (value, n) in [("2", 2), ("2s", 2), ("2m", 120), ("2h", 7200), ("1d", 86400),
                       ("3w", 1814400), ("  +2s", 2), ("2ms", 2)] {
        assert_eq!(Interval::parse(value).unwrap(), Interval::Fixed(n));
    }
    for invalid in ["second", "days", "", "0", "60S", "2.5t", "18446744073709551616"] {
        assert!(Interval::parse(invalid).is_err());
    }
}

#[test]
fn forced_rotation_rearms_relative_timer() {
    let time = |n| DateTime::from_timestamp(n, 0).unwrap();
    let mut timer = Schedule::new(Interval::Fixed(10), time(1));
    for (sec, forced, due) in [(10, false, false), (11, false, true), (13, true, true),
                                (21, false, false), (23, false, true), (60, false, true), (61, false, false)] {
        assert_eq!(timer.due(time(sec), forced, &Utc), due);
    }
}

#[test]
fn calendar_boundaries_across_dst() {
    // The 2026 transitions and offsets (minutes east of UTC) from
    // util-logopenfile.c. Inject both offsets rather than changing the
    // process timezone while unrelated time-sensitive tests run.
    for (start, end, winter, summer) in [
        (1772953200, 1793512800, -300, -240), // New York
        (1772946000, 1793509200, -300, -240), // Havana, midnight skipped
        (1774746000, 1792890000, 60, 120),    // Prague
        (1791043200, 1775318400, 600, 660),  // Sydney
        (1791041400, 1775314800, 630, 660),  // Lord Howe
        (1790431200, 1775311200, 765, 825),  // Chatham
    ] {
        for (change, before, after) in [(start, winter, summer), (end, summer, winter)] {
            let zone = |t| FixedOffset::east_opt(if t < change { before * 60 } else { after * 60 }).unwrap();
            for (unit, pattern) in [
                (Interval::Minute, "%Y-%m-%d-%H:%M"),
                (Interval::Hour, "%Y-%m-%d-%H"),
                (Interval::Day, "%Y-%m-%d"),
            ] {
                let first = change - 3600;
                let time = DateTime::from_timestamp(first, 0).unwrap();
                let mut schedule = Schedule::start(unit, time, &zone(first));
                let mut name = time.with_timezone(&zone(first)).format(pattern).to_string();
                let mut rotations = 0;
                for quarter in ((first + 900)..(change + 26 * 3600)).step_by(900) {
                    for t in quarter - 5..quarter + 5 {
                        let now = DateTime::from_timestamp(t, 0).unwrap();
                        let local = zone(t);
                        let expected = now.with_timezone(&local).format(pattern).to_string();
                        let rotate = schedule.due(now, false, &local);
                        assert_eq!(rotate, name != expected, "{unit:?} {change} {t}");
                        rotations += usize::from(rotate);
                        name = expected;
                    }
                }
                assert!(rotations > 0);
            }
        }
    }
}
