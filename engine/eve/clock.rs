//! Most events share a wall-clock second with the packet or flow start
//! immediately before them. Cache the calendar conversion on each worker.
use chrono::{DateTime, Local, Utc};
use std::cell::RefCell;
use std::fmt::Write;

struct Second {
    epoch: i64,
    eve: String,
    offset: String,
    fast: String,
}

impl Second {
    fn new(time: DateTime<Utc>) -> Self {
        let local = time.with_timezone(&Local);
        Self {
            epoch: time.timestamp(),
            eve: local.format("%Y-%m-%dT%H:%M:%S").to_string(),
            offset: local.format("%z").to_string(),
            fast: local.format("%m/%d/%Y-%H:%M:%S").to_string(),
        }
    }

    fn render(&self, micros: u32, fast: bool) -> String {
        let (prefix, zone) = if fast { (&self.fast, "") } else { (&self.eve, self.offset.as_str()) };
        let mut result = String::with_capacity(prefix.len() + 7 + zone.len());
        write!(result, "{prefix}.{micros:06}{zone}").unwrap();
        result
    }
}

fn render(time: DateTime<Utc>, fast: bool) -> String {
    thread_local! {
        static SECONDS: RefCell<[Option<Second>; 2]> = const { RefCell::new([None, None]) };
    }
    // Chrono encodes a leap second using an extra billion nanoseconds.
    // Keep it distinct from the preceding second with the same epoch.
    let micros = time.timestamp_subsec_micros();
    if micros >= 1_000_000 {
        return Second::new(time).render(micros - 1_000_000, fast)
    }
    SECONDS.with_borrow_mut(|slots| {
        if let Some(hit) = slots.iter().flatten().find(|s| s.epoch == time.timestamp()) {
            return hit.render(micros, fast)
        }
        slots[1] = slots[0].take();
        slots[0].insert(Second::new(time)).render(micros, fast)
    })
}

pub(crate) fn timestamp(time: DateTime<Utc>) -> String { render(time, false) }
pub(crate) fn fast_time(time: DateTime<Utc>) -> String { render(time, true) }

#[test]
fn formats_match_chrono_for_out_of_order_and_repeated_seconds() {
    for (epoch, nanos) in [(-1, 0), (0, 123_999), (-1, 999_999_999), (59, 1_012_345_678),
                           (59, 123_456_789), (1_678_604_400, 1_000), (1_699_164_000, 0)] {
        let instant = DateTime::from_timestamp(epoch, nanos).unwrap();
        let local = instant.with_timezone(&Local);
        assert_eq!(timestamp(instant), local.format("%Y-%m-%dT%H:%M:%S%.6f%z").to_string());
        assert_eq!(fast_time(instant), local.format("%m/%d/%Y-%H:%M:%S%.6f").to_string());
    }
}
