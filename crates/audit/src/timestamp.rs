//! The time stamp of an audit entry.
//!
//! The hash of every entry covers the *text* of its time stamp, so that text is
//! part of the log's on-disk format and must never change. There are two
//! spellings, and both are produced here, from the calendar fields, by this
//! module's own code rather than by a library's formatter, so that updating or
//! replacing a dependency cannot alter them:
//!
//! * hashed ([`Timestamp::to_rfc3339`]): `2026-12-01T09:30:01.120+00:00`
//! * stored in the JSON log: `2026-12-01T09:30:01.120Z`
//!
//! In both, the fraction is left out when it is zero, and otherwise has exactly
//! 3, 6 or 9 digits: the shortest of those that is exact. Both are the forms the
//! log has always had (it was written with chrono, and `tests/chrono_compat.rs`
//! checks a log written by that code).
//!
//! Reading is strict: only a UTC time in the stored form (or the hashed form)
//! is accepted, so one instant has one reading.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

/// A UTC instant with nanosecond precision, in years 0000 to 9999.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(OffsetDateTime);

/// Why a text is not a time stamp of the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseTimestampError(&'static str);

impl fmt::Display for ParseTimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a UTC RFC 3339 time stamp: {}", self.0)
    }
}

impl std::error::Error for ParseTimestampError {}

impl Timestamp {
    /// The current time.
    pub fn now() -> Self {
        Self(OffsetDateTime::now_utc())
    }

    /// The instant `nanos` nanoseconds after the Unix epoch, or `None` when it
    /// falls outside the years 0000 to 9999.
    pub fn from_unix_timestamp_nanos(nanos: i128) -> Option<Self> {
        let dt = OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
        if (0..=9999).contains(&dt.year()) {
            Some(Self(dt))
        } else {
            None
        }
    }

    /// Nanoseconds since the Unix epoch.
    pub fn unix_timestamp_nanos(&self) -> i128 {
        self.0.unix_timestamp_nanos()
    }

    /// The text that is hashed, e.g. `2026-12-01T09:30:01.120+00:00`.
    pub fn to_rfc3339(&self) -> String {
        self.render("+00:00")
    }

    fn render(&self, offset: &str) -> String {
        let dt = self.0;
        let nanos = dt.nanosecond();
        let mut out = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        if nanos != 0 {
            let (digits, unit) = if nanos / 1_000_000 * 1_000_000 == nanos {
                (3, 1_000_000)
            } else if nanos / 1_000 * 1_000 == nanos {
                (6, 1_000)
            } else {
                (9, 1)
            };
            out.push_str(&format!(".{:0>width$}", nanos / unit, width = digits));
        }
        out.push_str(offset);
        out
    }
}

/// `len` ASCII digits at `start`, as a number.
fn digits(bytes: &[u8], start: usize, len: usize) -> Result<u32, ParseTimestampError> {
    let part = bytes
        .get(start..start + len)
        .ok_or(ParseTimestampError("too short"))?;
    let mut value = 0u32;
    for &b in part {
        if !b.is_ascii_digit() {
            return Err(ParseTimestampError("a digit was expected"));
        }
        value = value * 10 + u32::from(b - b'0');
    }
    Ok(value)
}

fn expect(bytes: &[u8], at: usize, want: u8) -> Result<(), ParseTimestampError> {
    if bytes.get(at) == Some(&want) {
        Ok(())
    } else {
        Err(ParseTimestampError("a separator is missing or wrong"))
    }
}

impl FromStr for Timestamp {
    type Err = ParseTimestampError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let b = text.as_bytes();
        let year = digits(b, 0, 4)?;
        expect(b, 4, b'-')?;
        let month = digits(b, 5, 2)?;
        expect(b, 7, b'-')?;
        let day = digits(b, 8, 2)?;
        expect(b, 10, b'T')?;
        let hour = digits(b, 11, 2)?;
        expect(b, 13, b':')?;
        let minute = digits(b, 14, 2)?;
        expect(b, 16, b':')?;
        let second = digits(b, 17, 2)?;

        let mut at = 19;
        let mut nanos = 0u32;
        if b.get(at) == Some(&b'.') {
            at += 1;
            let start = at;
            while b.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
            let count = at - start;
            if !(1..=9).contains(&count) {
                return Err(ParseTimestampError("the fraction needs 1 to 9 digits"));
            }
            nanos = digits(b, start, count)?;
            for _ in count..9 {
                nanos *= 10;
            }
        }
        match &b[at.min(b.len())..] {
            b"Z" | b"+00:00" => {}
            _ => return Err(ParseTimestampError("the time must be UTC (Z or +00:00)")),
        }

        let month = u8::try_from(month)
            .ok()
            .and_then(|m| Month::try_from(m).ok())
            .ok_or(ParseTimestampError("no such month"))?;
        let date = i32::try_from(year)
            .ok()
            .zip(u8::try_from(day).ok())
            .and_then(|(y, d)| Date::from_calendar_date(y, month, d).ok())
            .ok_or(ParseTimestampError("no such date"))?;
        let time = u8::try_from(hour)
            .ok()
            .zip(u8::try_from(minute).ok())
            .zip(u8::try_from(second).ok())
            .and_then(|((h, m), s)| Time::from_hms_nano(h, m, s, nanos).ok())
            .ok_or(ParseTimestampError("no such time of day"))?;
        Ok(Self(PrimitiveDateTime::new(date, time).assume_utc()))
    }
}

impl Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.render("Z"))
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (unix seconds, nanoseconds, hashed text, stored text), copied from what
    /// chrono 0.4.45 printed for the same instants.
    const FROM_CHRONO: &[(i64, u32, &str, &str)] = &[
        (
            1_796_117_400,
            0,
            "2026-12-01T09:30:00+00:00",
            "2026-12-01T09:30:00Z",
        ),
        (
            1_796_117_401,
            120_000_000,
            "2026-12-01T09:30:01.120+00:00",
            "2026-12-01T09:30:01.120Z",
        ),
        (
            1_796_117_402,
            123_456_000,
            "2026-12-01T09:30:02.123456+00:00",
            "2026-12-01T09:30:02.123456Z",
        ),
        (
            1_796_117_403,
            123_456_789,
            "2026-12-01T09:30:03.123456789+00:00",
            "2026-12-01T09:30:03.123456789Z",
        ),
        (
            1_709_251_199,
            999_999_999,
            "2024-02-29T23:59:59.999999999+00:00",
            "2024-02-29T23:59:59.999999999Z",
        ),
        (0, 0, "1970-01-01T00:00:00+00:00", "1970-01-01T00:00:00Z"),
        (
            4_102_444_799,
            500_000_000,
            "2099-12-31T23:59:59.500+00:00",
            "2099-12-31T23:59:59.500Z",
        ),
        (
            1_796_117_404,
            1_000,
            "2026-12-01T09:30:04.000001+00:00",
            "2026-12-01T09:30:04.000001Z",
        ),
        (
            1_796_117_405,
            1,
            "2026-12-01T09:30:05.000000001+00:00",
            "2026-12-01T09:30:05.000000001Z",
        ),
        (
            1_796_117_406,
            1_000_000,
            "2026-12-01T09:30:06.001+00:00",
            "2026-12-01T09:30:06.001Z",
        ),
        (
            946_684_799,
            0,
            "1999-12-31T23:59:59+00:00",
            "1999-12-31T23:59:59Z",
        ),
        (
            951_782_400,
            10_000_000,
            "2000-02-29T00:00:00.010+00:00",
            "2000-02-29T00:00:00.010Z",
        ),
        (
            253_402_300_799,
            999_999_999,
            "9999-12-31T23:59:59.999999999+00:00",
            "9999-12-31T23:59:59.999999999Z",
        ),
        (
            -62_135_596_800,
            0,
            "0001-01-01T00:00:00+00:00",
            "0001-01-01T00:00:00Z",
        ),
    ];

    fn at(secs: i64, nanos: u32) -> Timestamp {
        Timestamp::from_unix_timestamp_nanos(i128::from(secs) * 1_000_000_000 + i128::from(nanos))
            .unwrap()
    }

    fn json(t: &Timestamp) -> String {
        serde_json::to_string(t).unwrap()
    }

    #[test]
    fn prints_exactly_what_chrono_printed() {
        for &(secs, nanos, hashed, stored) in FROM_CHRONO {
            let t = at(secs, nanos);
            assert_eq!(t.to_rfc3339(), hashed);
            assert_eq!(json(&t), format!("\"{stored}\""));
        }
    }

    #[test]
    fn reads_what_it_printed_and_what_chrono_printed() {
        for &(secs, nanos, hashed, stored) in FROM_CHRONO {
            let want = at(secs, nanos);
            assert_eq!(stored.parse::<Timestamp>().unwrap(), want);
            assert_eq!(hashed.parse::<Timestamp>().unwrap(), want);
            let back: Timestamp = serde_json::from_str(&format!("\"{stored}\"")).unwrap();
            assert_eq!(back, want);
        }
    }

    #[test]
    fn a_shorter_fraction_is_read_and_printed_in_the_canonical_width() {
        let t: Timestamp = "2026-12-01T09:30:01.5Z".parse().unwrap();
        assert_eq!(t, at(1_796_117_401, 500_000_000));
        assert_eq!(t.to_rfc3339(), "2026-12-01T09:30:01.500+00:00");
    }

    #[test]
    fn refuses_everything_that_is_not_a_utc_time_stamp() {
        for bad in [
            "",
            "2026-12-01",
            "2026-12-01T09:30:00",
            "2026-12-01T09:30:00z",
            "2026-12-01t09:30:00Z",
            "2026-12-01 09:30:00Z",
            "2026-12-01T09:30:00+01:00",
            "2026-12-01T09:30:00-00:00",
            "2026-12-01T09:30:00+0000",
            "2026-12-01T09:30:00.Z",
            "2026-12-01T09:30:00.1234567890Z",
            "2026-12-01T09:30:00ZZ",
            "2026-12-01T09:30:00Z ",
            " 2026-12-01T09:30:00Z",
            "2026-02-30T09:30:00Z",
            "2025-02-29T09:30:00Z",
            "2026-13-01T09:30:00Z",
            "2026-00-01T09:30:00Z",
            "2026-12-00T09:30:00Z",
            "2026-12-01T24:00:00Z",
            "2026-12-01T09:60:00Z",
            "2026-12-01T09:30:60Z",
            "+026-12-01T09:30:00Z",
            "2026-12-01T09:30:0\u{661}Z",
            "\u{2026}-12-01T09:30:00Z",
        ] {
            assert!(bad.parse::<Timestamp>().is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn no_prefix_of_a_valid_text_panics_or_is_accepted() {
        let full = "2026-12-01T09:30:01.123456789Z";
        for end in 0..full.len() {
            assert!(
                full[..end].parse::<Timestamp>().is_err(),
                "accepted {:?}",
                &full[..end]
            );
        }
        assert!(full.parse::<Timestamp>().is_ok());
    }

    #[test]
    fn only_years_0_to_9999_exist() {
        // 0000-01-01T00:00:00 is the first instant that exists, 9999-12-31T23:59:59.999999999 the last.
        let first = -62_167_219_200i128 * 1_000_000_000;
        let last = 253_402_300_800i128 * 1_000_000_000 - 1;
        assert_eq!(
            Timestamp::from_unix_timestamp_nanos(first)
                .unwrap()
                .to_rfc3339(),
            "0000-01-01T00:00:00+00:00"
        );
        assert_eq!(
            Timestamp::from_unix_timestamp_nanos(last)
                .unwrap()
                .to_rfc3339(),
            "9999-12-31T23:59:59.999999999+00:00"
        );
        assert!(Timestamp::from_unix_timestamp_nanos(first - 1).is_none());
        assert!(Timestamp::from_unix_timestamp_nanos(last + 1).is_none());
        assert!(Timestamp::from_unix_timestamp_nanos(i128::MAX).is_none());
        assert!(Timestamp::from_unix_timestamp_nanos(i128::MIN).is_none());
    }

    #[test]
    fn orders_and_copies_like_a_time() {
        let a = at(10, 0);
        let b = at(10, 1);
        let c = a;
        assert!(a < b);
        assert_eq!(a, c);
        assert_eq!(b.unix_timestamp_nanos() - a.unix_timestamp_nanos(), 1);
    }

    #[test]
    fn now_is_in_range_and_round_trips() {
        let t = Timestamp::now();
        let back: Timestamp = serde_json::from_str(&json(&t)).unwrap();
        assert_eq!(back, t);
        assert!(t.to_rfc3339().ends_with("+00:00"));
    }
}
