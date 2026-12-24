// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! The two date notations a mailbox holds (IMAP's INTERNALDATE and the `Date:` header) as seconds since
//! 1970-01-01 UTC, and back to a calendar day. No time zone database: a zone is a fixed offset.

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// Days from 1970-01-01 to the given civil date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A UTC time as JMAP writes it, `2024-03-18T12:00:00Z` (a fraction of a second is ignored).
pub fn parse_utc(text: &str) -> Option<i64> {
    let (day, time) = text.strip_suffix('Z')?.split_once('T')?;
    let numbers = |t: &str, sep: char| -> Option<[i64; 3]> {
        let v: Vec<i64> = t
            .split(sep)
            .map(|p| p.parse().ok())
            .collect::<Option<_>>()?;
        <[i64; 3]>::try_from(v).ok()
    };
    let [y, m, d] = numbers(day, '-')?;
    let [h, min, s] = numbers(time.split('.').next()?, ':')?;
    if !((1..=12).contains(&m) && (1..=31).contains(&d) && h < 24 && min < 60 && s <= 60) {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400 + h * 3600 + min * 60 + s)
}

/// The civil date of a day count since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A time as the `From ` line of an mbox file writes it: `Mon Mar 18 12:00:00 2024` (UTC).
pub fn asctime(epoch: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{} {} {d:2} {:02}:{:02}:{:02} {y}",
        WEEKDAYS[days.rem_euclid(7) as usize],
        MONTH_NAMES[(m - 1) as usize],
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// A time as a `Date:` header writes it, in UTC: `Mon, 18 Mar 2024 12:00:00 +0000`.
pub fn rfc2822(epoch: i64) -> String {
    let a = asctime(epoch);
    let w: Vec<&str> = a.split_whitespace().collect();
    format!("{}, {} {} {} {} +0000", w[0], w[2], w[1], w[4], w[3])
}

/// `2024-03-18` for a time in seconds since the epoch.
pub fn day(epoch: i64) -> String {
    let (y, m, d) = civil_from_days(epoch.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn year(epoch: i64) -> i64 {
    civil_from_days(epoch.div_euclid(86_400)).0
}

const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn month(word: &str) -> Option<i64> {
    let lower = word.get(..3)?.to_ascii_lowercase();
    MONTHS
        .iter()
        .position(|m| *m == lower)
        .map(|i| i as i64 + 1)
}

/// A zone as an offset in seconds: `+0200`, `-0500`, `GMT`, `UT`, `Z` and the old North American names.
fn zone(word: &str) -> Option<i64> {
    let w = word.trim_matches(|c| c == '(' || c == ')');
    if let Some(sign) = w.chars().next().filter(|c| matches!(c, '+' | '-')) {
        let digits = &w[1..];
        if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()) {
            let hh: i64 = digits[..2].parse().ok()?;
            let mm: i64 = digits[2..].parse().ok()?;
            let off = hh * 3600 + mm * 60;
            return Some(if sign == '-' { -off } else { off });
        }
        return None;
    }
    match w.to_ascii_uppercase().as_str() {
        "GMT" | "UT" | "UTC" | "Z" => Some(0),
        "EST" => Some(-5 * 3600),
        "EDT" => Some(-4 * 3600),
        "CST" => Some(-6 * 3600),
        "CDT" => Some(-5 * 3600),
        "MST" => Some(-7 * 3600),
        "MDT" => Some(-6 * 3600),
        "PST" => Some(-8 * 3600),
        "PDT" => Some(-7 * 3600),
        _ => None,
    }
}

fn clock(word: &str) -> Option<i64> {
    let mut parts = word.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let s: i64 = parts.next().map_or(Some(0), |s| s.parse().ok())?;
    ((0..24).contains(&h) && (0..60).contains(&m) && (0..=60).contains(&s))
        .then_some(h * 3600 + m * 60 + s)
}

/// `18-Mar-2024 12:00:00 +0000`, as IMAP gives it.
pub fn parse_internaldate(text: &str) -> Option<i64> {
    let mut words = text.split_whitespace();
    let mut date = words.next()?.split('-');
    let d: i64 = date.next()?.trim().parse().ok()?;
    let m = month(date.next()?)?;
    let y: i64 = date.next()?.parse().ok()?;
    let secs = clock(words.next()?)?;
    let off = words.next().and_then(zone).unwrap_or(0);
    Some(days_from_civil(y, m, d) * 86_400 + secs - off)
}

/// A `Date:` header: `Mon, 18 Mar 2024 12:00:00 +0100 (CET)`; the weekday and the seconds are optional.
pub fn parse_rfc2822(text: &str) -> Option<i64> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let start = usize::from(words.first()?.ends_with(','));
    let d: i64 = words.get(start)?.parse().ok()?;
    let m = month(words.get(start + 1)?)?;
    let mut y: i64 = words.get(start + 2)?.parse().ok()?;
    if y < 50 {
        y += 2000;
    } else if y < 100 {
        y += 1900;
    }
    let secs = clock(words.get(start + 3)?)?;
    let off = words.get(start + 4).and_then(|z| zone(z)).unwrap_or(0);
    (1..=31).contains(&d).then_some(())?;
    Some(days_from_civil(y, m, d) * 86_400 + secs - off)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_round_trip_through_day_counts() {
        for (y, m, d) in [(1970, 1, 1), (2000, 2, 29), (2024, 3, 18), (1999, 12, 31)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2024, 3, 18), 19_800);
    }

    #[test]
    fn imap_dates_are_read_with_their_zone() {
        let utc = parse_internaldate("18-Mar-2024 12:00:00 +0000").unwrap();
        assert_eq!(day(utc), "2024-03-18");
        assert_eq!(utc, 19_800 * 86_400 + 12 * 3600);
        let east = parse_internaldate(" 1-Jan-2021 00:30:00 +0100").unwrap();
        assert_eq!(
            day(east),
            "2020-12-31",
            "00:30 at +0100 is the evening before in UTC"
        );
        assert_eq!(parse_internaldate("garbage"), None);
    }

    #[test]
    fn date_headers_with_and_without_weekday_and_seconds() {
        let a = parse_rfc2822("Mon, 18 Mar 2024 12:00:00 +0000 (UTC)").unwrap();
        assert_eq!(day(a), "2024-03-18");
        assert_eq!(parse_rfc2822("18 Mar 2024 12:00 GMT"), Some(a));
        assert_eq!(parse_rfc2822("Mon, 18 Mar 24 13:00:00 +0100"), Some(a));
        assert_eq!(parse_rfc2822("Mon, 18 Mar 2024 07:00:00 EST"), Some(a));
        assert_eq!(parse_rfc2822("not a date"), None);
        assert_eq!(year(a), 2024);
    }

    #[test]
    fn times_are_written_the_way_mbox_and_mail_headers_want_them() {
        let t = days_from_civil(2024, 3, 18) * 86_400 + 12 * 3600;
        assert_eq!(asctime(t), "Mon Mar 18 12:00:00 2024");
        assert_eq!(rfc2822(t), "Mon, 18 Mar 2024 12:00:00 +0000");
        assert_eq!(asctime(0), "Thu Jan  1 00:00:00 1970");
        assert_eq!(parse_rfc2822(&rfc2822(t)), Some(t));
    }

    #[test]
    fn a_utc_time_as_jmap_writes_it() {
        assert_eq!(parse_utc("1970-01-02T00:00:01Z"), Some(86_401));
        assert_eq!(
            parse_utc("2024-03-18T12:00:00.5Z").map(day).as_deref(),
            Some("2024-03-18")
        );
        assert_eq!(parse_utc("2024-03-18"), None);
        assert_eq!(parse_utc("2024-13-18T12:00:00Z"), None);
    }
}
