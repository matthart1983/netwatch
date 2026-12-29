//! RFC 3339 text in the exact shapes netwatch has always written.
//!
//! These strings are in stable JSON outputs and in files earlier releases
//! wrote, so they are spelled out here rather than left to a library's
//! default: the fraction is absent, or 3, 6 or 9 digits, and UTC is `+00:00`
//! except where a caller asks for `Z`.

use jiff::{Timestamp, ZonedDateTime};

/// No fraction for a whole second, otherwise the shortest of 3, 6 or 9
/// digits that loses nothing.
fn fraction(nanos: i32) -> String {
    let nanos = nanos.unsigned_abs();
    if nanos == 0 {
        String::new()
    } else if nanos.is_multiple_of(1_000_000) {
        format!(".{:03}", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!(".{:06}", nanos / 1_000)
    } else {
        format!(".{nanos:09}")
    }
}

/// `secs` after the epoch in the system's time zone, or `None` for a time
/// too far out to represent.
pub fn local_at(secs: i64) -> Option<ZonedDateTime> {
    Timestamp::from_second(secs)
        .ok()
        .map(|at| at.to_zoned_datetime(jiff::tz::TimeZone::system()))
}

/// `at` as the standard library's clock time. Every time jiff can hold fits
/// on Unix; where one does not, the epoch stands in.
pub fn system_time(at: Timestamp) -> std::time::SystemTime {
    std::time::SystemTime::try_from(at).unwrap_or(std::time::SystemTime::UNIX_EPOCH)
}

/// Local time with its offset: `2026-11-19T10:00:00.123456789+11:00`.
pub fn local(at: &ZonedDateTime) -> String {
    format!(
        "{}{}{}",
        at.strftime("%Y-%m-%dT%H:%M:%S"),
        fraction(at.subsec_nanosecond()),
        at.strftime("%:z")
    )
}

/// UTC written with a numeric offset: `2026-11-19T10:00:00.123456789+00:00`.
pub fn utc(at: Timestamp) -> String {
    format!(
        "{}{}+00:00",
        at.strftime("%Y-%m-%dT%H:%M:%S"),
        fraction(at.subsec_nanosecond())
    )
}

/// UTC to the millisecond with a `Z`: `2026-11-19T10:00:00.123Z`.
pub fn utc_millis(at: Timestamp) -> String {
    format!(
        "{}.{:03}Z",
        at.strftime("%Y-%m-%dT%H:%M:%S"),
        at.subsec_millisecond().unsigned_abs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(nanos: i32) -> Timestamp {
        Timestamp::new(1_700_000_000, nanos).unwrap()
    }

    #[test]
    fn the_fraction_is_absent_or_three_six_or_nine_digits() {
        assert_eq!(utc(at(0)), "2023-11-14T22:13:20+00:00");
        assert_eq!(utc(at(500_000_000)), "2023-11-14T22:13:20.500+00:00");
        assert_eq!(utc(at(123_456_000)), "2023-11-14T22:13:20.123456+00:00");
        assert_eq!(utc(at(123_456_789)), "2023-11-14T22:13:20.123456789+00:00");
    }

    #[test]
    fn millis_are_always_three_digits_with_a_z() {
        assert_eq!(utc_millis(at(0)), "2023-11-14T22:13:20.000Z");
        assert_eq!(utc_millis(at(123_999_999)), "2023-11-14T22:13:20.123Z");
    }

    #[test]
    fn local_time_carries_its_offset() {
        let zone = jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(11 * 3600).unwrap());
        let local_time = at(250_000_000).to_zoned_datetime(zone);
        assert_eq!(local(&local_time), "2023-11-15T09:13:20.250+11:00");
    }
}
