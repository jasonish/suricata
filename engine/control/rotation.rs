//! Output log scheduling uses the wall clock. Capture timestamps only
//! describe the records being written. Keep check times in UTC seconds,
//! and compare civil times for calendar boundaries across DST changes.
use anyhow::Result;
use chrono::{DateTime, Datelike, Local, Timelike, TimeZone, Utc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Interval {
    Fixed(u64),
    Minute,
    Hour,
    Day,
}

impl Interval {
    pub(super) fn parse(value: &str) -> Result<Self> {
        match value {
            "minute" => Ok(Self::Minute),
            "hour" => Ok(Self::Hour),
            "day" => Ok(Self::Day),
            other => seconds(other).map(Self::Fixed).ok_or_else(|| anyhow::anyhow!("invalid rotate-interval value")),
        }
    }
}

// SCParseTimeSizeString uses the leading decimal and the final byte.
fn seconds(value: &str) -> Option<u64> {
    let scale = match value.as_bytes().last()? {
        b'0'..=b'9' | b's' => 1,
        b'm' => 60,
        b'h' => 3600,
        b'd' => 86400,
        b'w' => 604800,
        _ => return None,
    };
    let value = value.trim_ascii_start();
    let number = value.strip_prefix(['+', '-']).unwrap_or(value);
    let end = number.as_bytes().iter().take_while(|b| b.is_ascii_digit()).count();
    let n = number[..end].parse::<u64>().ok()?.wrapping_mul(scale);
    (n != 0).then_some(if value.starts_with('-') { n.wrapping_neg() } else { n })
}

pub(super) struct Schedule {
    interval: Interval,
    next: i64,
    period: i64,
}

impl Schedule {
    pub(super) fn new(interval: Interval, now: DateTime<Utc>) -> Self {
        Self::start(interval, now, &Local)
    }

    fn start(interval: Interval, now: DateTime<Utc>, tz: &impl TimeZone) -> Self {
        let (next, period) = match interval {
            Interval::Fixed(secs) => (now.timestamp().saturating_add_unsigned(secs), 0),
            _ => {
                let local = now.with_timezone(tz);
                let day = i64::from(local.num_days_from_ce());
                let hour = day * 24 + i64::from(local.hour());
                let period = match interval {
                    Interval::Day => day,
                    Interval::Hour => hour,
                    _ => hour * 60 + i64::from(local.minute()),
                };
                (now.timestamp() + 60 - i64::from(local.second()), period)
            }
        };
        Self { interval, next, period }
    }

    pub(super) fn due(&mut self, now: DateTime<Utc>, forced: bool, tz: &impl TimeZone) -> bool {
        if !forced && now.timestamp() < self.next { return false }
        let previous = self.period;
        *self = Self::start(self.interval, now, tz);
        forced || matches!(self.interval, Interval::Fixed(_)) || self.period != previous
    }
}

#[cfg(test)]
mod tests;
