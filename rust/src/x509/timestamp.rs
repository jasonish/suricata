use time::macros::format_description;

/// Format a timestamp in an ISO format suitable for TLS logging.
///
/// Negative timestamp values are used for dates prior to 1970.
pub fn format_timestamp(timestamp: i64) -> Result<String, time::error::Error> {
    let format = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]");
    let ts = time::OffsetDateTime::from_unix_timestamp(timestamp)?;
    let formatted = ts.format(&format)?;
    Ok(formatted)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_format_timestamp() {
        assert_eq!("1969-12-31T00:00:00", format_timestamp(-86400).unwrap());
        assert_eq!("2038-12-31T00:10:03", format_timestamp(2177367003).unwrap());
    }
}
