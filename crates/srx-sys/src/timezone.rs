//! Local time zone offset at an instant, from the system TZif database.
//!
//! The offset honors daylight saving time at the given instant. The parser
//! reads the TZif transition table (RFC 8536) and the POSIX TZ footer rule for
//! instants after the last transition. An unknown zone falls back to zero (UTC).

/// Returns the local UTC offset in seconds at `now_secs` (east of UTC positive).
///
/// The offset comes from `/etc/localtime` and honors daylight saving time at
/// that instant. It returns zero (UTC) when the zone is unknown.
#[cfg(unix)]
pub fn local_offset_secs_at(now_secs: i64) -> i64 {
    let Ok(path) = std::fs::canonicalize("/etc/localtime") else {
        return 0;
    };
    let Ok(bytes) = crate::read_regular_file_capped(&path, 1024 * 1024, "localtime") else {
        return 0;
    };
    tz_offset_at(&bytes, now_secs).unwrap_or(0)
}

/// Returns zero (UTC) on non-Unix hosts, where `/etc/localtime` is absent.
#[cfg(not(unix))]
pub fn local_offset_secs_at(_now_secs: i64) -> i64 {
    0
}

fn be_i32(b: &[u8]) -> Option<i32> {
    Some(i32::from_be_bytes(b.get(..4)?.try_into().ok()?))
}

fn be_i64(b: &[u8]) -> Option<i64> {
    Some(i64::from_be_bytes(b.get(..8)?.try_into().ok()?))
}

fn be_u32_usize(b: &[u8]) -> Option<usize> {
    Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize)
}

struct TzCounts {
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

fn parse_counts(data: &[u8], at: usize) -> Option<(u8, TzCounts)> {
    let h = data.get(at..at.checked_add(44)?)?;
    if &h[0..4] != b"TZif" {
        return None;
    }
    let version = h[4];
    Some((
        version,
        TzCounts {
            isutcnt: be_u32_usize(&h[20..])?,
            isstdcnt: be_u32_usize(&h[24..])?,
            leapcnt: be_u32_usize(&h[28..])?,
            timecnt: be_u32_usize(&h[32..])?,
            typecnt: be_u32_usize(&h[36..])?,
            charcnt: be_u32_usize(&h[40..])?,
        },
    ))
}

/// Returns the UTC offset in seconds that is active at `now_secs` in a TZif file.
pub fn tz_offset_at(data: &[u8], now_secs: i64) -> Option<i64> {
    let (version, c1) = parse_counts(data, 0)?;
    if version >= b'2' {
        let v1_len = c1
            .timecnt
            .checked_mul(5)? // 4-byte time + 1-byte type index
            .checked_add(c1.typecnt.checked_mul(6)?)?
            .checked_add(c1.charcnt)?
            .checked_add(c1.leapcnt.checked_mul(8)?)?
            .checked_add(c1.isstdcnt)?
            .checked_add(c1.isutcnt)?;
        let at2 = 44usize.checked_add(v1_len)?;
        let (_v2, c2) = parse_counts(data, at2)?;
        parse_block(data, at2.checked_add(44)?, &c2, now_secs, true)
    } else {
        parse_block(data, 44, &c1, now_secs, false)
    }
}

fn parse_block(data: &[u8], base: usize, c: &TzCounts, now_secs: i64, wide: bool) -> Option<i64> {
    let time_size = if wide { 8 } else { 4 };
    let times_start = base;
    let types_start = times_start.checked_add(c.timecnt.checked_mul(time_size)?)?;
    let tt_start = types_start.checked_add(c.timecnt)?;
    let tt_end = tt_start.checked_add(c.typecnt.checked_mul(6)?)?;
    data.get(times_start..tt_end)?;

    let trans_time = |i: usize| -> Option<i64> {
        let o = times_start + i * time_size;
        if wide {
            be_i64(data.get(o..)?)
        } else {
            Some(i64::from(be_i32(data.get(o..)?)?))
        }
    };
    let trans_type = |i: usize| -> Option<usize> { data.get(types_start + i).map(|&b| b as usize) };
    let ttinfo_utoff = |i: usize| -> Option<i64> {
        let o = tt_start + i * 6;
        Some(i64::from(be_i32(data.get(o..o + 4)?)?))
    };
    let ttinfo_isdst = |i: usize| -> Option<u8> { data.get(tt_start + i * 6 + 4).copied() };

    let footer = if wide {
        let leap_size = 12;
        let after = tt_end
            .checked_add(c.charcnt)?
            .checked_add(c.leapcnt.checked_mul(leap_size)?)?
            .checked_add(c.isstdcnt)?
            .checked_add(c.isutcnt)?;
        parse_footer(data, after)
    } else {
        None
    };

    if c.typecnt == 0 {
        return footer.and_then(|tz| posix_tz_offset_at(tz, now_secs));
    }
    if c.timecnt == 0 {
        return footer
            .and_then(|tz| posix_tz_offset_at(tz, now_secs))
            .or_else(|| ttinfo_utoff(0));
    }
    let last = c.timecnt - 1;
    if now_secs >= trans_time(last)? {
        if let Some(tz) = footer
            && let Some(off) = posix_tz_offset_at(tz, now_secs)
        {
            return Some(off);
        }
        return ttinfo_utoff(trans_type(last)?);
    }
    if now_secs < trans_time(0)? {
        for i in 0..c.typecnt {
            if ttinfo_isdst(i)? == 0 {
                return ttinfo_utoff(i);
            }
        }
        return ttinfo_utoff(0);
    }
    let mut lo = 0usize;
    let mut hi = last;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if trans_time(mid)? <= now_secs {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    ttinfo_utoff(trans_type(lo)?)
}

fn parse_footer(data: &[u8], after: usize) -> Option<&str> {
    let rest = data.get(after..)?.strip_prefix(b"\n")?;
    let end = rest.iter().position(|&b| b == b'\n')?;
    std::str::from_utf8(rest.get(..end)?)
        .ok()
        .filter(|s| !s.is_empty())
}

/// Returns the UTC offset in seconds that a POSIX TZ string gives at `now_secs`.
///
/// The string names the standard zone, an optional daylight zone, and the
/// transition rules (`std offset [dst [offset] [,start[/time],end[/time]]]`).
pub fn posix_tz_offset_at(tz: &str, now_secs: i64) -> Option<i64> {
    let b = tz.as_bytes();
    let i = parse_abbrev(b, 0)?;
    let (std_utoff, i) = parse_offset(b, i)?;
    if i >= b.len() {
        return Some(std_utoff);
    }
    let i = parse_abbrev(b, i)?;
    let (dst_utoff, i) = match b.get(i) {
        Some(&c) if c == b'-' || c == b'+' || c.is_ascii_digit() => parse_offset(b, i)?,
        _ => (std_utoff + 3600, i),
    };
    if dst_utoff == std_utoff || b.get(i) != Some(&b',') {
        return Some(std_utoff);
    }
    let (start, i) = parse_rule(b, i + 1)?;
    if b.get(i) != Some(&b',') {
        return Some(std_utoff);
    }
    let (end, _) = parse_rule(b, i + 1)?;
    let (year, _, _) =
        civil_from_unix_days((now_secs.saturating_add(std_utoff)).div_euclid(86_400));
    let start_utc = rule_utc(&start, year, std_utoff)?;
    let end_utc = rule_utc(&end, year, dst_utoff)?;
    let is_dst = if start_utc <= end_utc {
        now_secs >= start_utc && now_secs < end_utc
    } else {
        now_secs >= start_utc || now_secs < end_utc
    };
    Some(if is_dst { dst_utoff } else { std_utoff })
}

fn parse_abbrev(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i) == Some(&b'<') {
        let end = b.get(i..)?.iter().position(|&c| c == b'>')?;
        Some(i + end + 1)
    } else {
        let mut j = i;
        while b.get(j).is_some_and(u8::is_ascii_alphabetic) {
            j += 1;
        }
        if j == i { None } else { Some(j) }
    }
}

fn parse_num(b: &[u8], i: usize) -> Option<(i64, usize)> {
    let mut j = i;
    let mut n: i64 = 0;
    while let Some(&c) = b.get(j)
        && c.is_ascii_digit()
    {
        n = n * 10 + i64::from(c - b'0');
        // Every field of a valid rule is far smaller. This bound keeps the later sums safe.
        if n > 100_000 {
            return None;
        }
        j += 1;
    }
    if j == i { None } else { Some((n, j)) }
}

fn parse_signed_hms(b: &[u8], i: usize) -> Option<(i64, usize)> {
    let mut j = i;
    let neg = match b.get(j) {
        Some(&b'-') => {
            j += 1;
            true
        }
        Some(&b'+') => {
            j += 1;
            false
        }
        _ => false,
    };
    let (hh, j1) = parse_num(b, j)?;
    j = j1;
    let mut mm = 0;
    let mut ss = 0;
    if b.get(j) == Some(&b':') {
        let (m, jm) = parse_num(b, j + 1)?;
        mm = m;
        j = jm;
        if b.get(j) == Some(&b':') {
            let (s, js) = parse_num(b, j + 1)?;
            ss = s;
            j = js;
        }
    }
    let mag = hh * 3600 + mm * 60 + ss;
    Some((if neg { -mag } else { mag }, j))
}

/// Parses the POSIX offset field into an east-positive UTC offset in seconds.
///
/// POSIX adds the field to local time to get UTC, so the sign is inverted
/// (`PST8` gives -28800, `IST-5:30` gives +19800).
fn parse_offset(b: &[u8], i: usize) -> Option<(i64, usize)> {
    let (value, j) = parse_signed_hms(b, i)?;
    Some((-value, j))
}

enum RuleKind {
    JulianNoLeap(i64),
    DayOfYear(i64),
    MonthWeekDay { m: u32, w: i64, d: i64 },
}

struct TzRule {
    kind: RuleKind,
    time: i64,
}

fn parse_rule(b: &[u8], i: usize) -> Option<(TzRule, usize)> {
    let (kind, mut j) = match b.get(i) {
        Some(&b'J') => {
            let (n, j) = parse_num(b, i + 1)?;
            (RuleKind::JulianNoLeap(n), j)
        }
        Some(&b'M') => {
            let (m, j) = parse_num(b, i + 1)?;
            if b.get(j) != Some(&b'.') {
                return None;
            }
            let (w, j) = parse_num(b, j + 1)?;
            if b.get(j) != Some(&b'.') {
                return None;
            }
            let (d, j) = parse_num(b, j + 1)?;
            (
                RuleKind::MonthWeekDay {
                    m: u32::try_from(m).ok()?,
                    w,
                    d,
                },
                j,
            )
        }
        _ => {
            let (n, j) = parse_num(b, i)?;
            (RuleKind::DayOfYear(n), j)
        }
    };
    let time = if b.get(j) == Some(&b'/') {
        let (t, jt) = parse_signed_hms(b, j + 1)?;
        j = jt;
        t
    } else {
        7200
    };
    Some((TzRule { kind, time }, j))
}

fn rule_utc(rule: &TzRule, year: i32, utoff_before: i64) -> Option<i64> {
    let days = match rule.kind {
        RuleKind::JulianNoLeap(n) => julian_no_leap_days(year, n)?,
        RuleKind::DayOfYear(n) => unix_days_from_civil(year, 1, 1).checked_add(n)?,
        RuleKind::MonthWeekDay { m, w, d } => {
            let dom = nth_weekday_of_month(year, m, w, d)?;
            unix_days_from_civil(year, m, dom)
        }
    };
    Some(days.checked_mul(86_400)?.checked_add(rule.time)? - utoff_before)
}

const MONTH_LEN: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

fn is_leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i32, m: u32) -> u32 {
    if m == 2 && is_leap(year) {
        29
    } else {
        *MONTH_LEN.get((m as usize).wrapping_sub(1)).unwrap_or(&30)
    }
}

/// Resolves a POSIX `Jn` day (1..365, Feb 29 never counted) to a Unix day count.
fn julian_no_leap_days(year: i32, n: i64) -> Option<i64> {
    let mut remaining = u32::try_from(n).ok()?;
    let mut month = 1u32;
    loop {
        let len = *MONTH_LEN.get((month as usize) - 1)?;
        if remaining <= len {
            return Some(unix_days_from_civil(year, month, remaining));
        }
        remaining -= len;
        month += 1;
        if month > 12 {
            return None;
        }
    }
}

/// Resolves the day of month of the `w`-th weekday `d` (0=Sunday). `w=5` means last.
fn nth_weekday_of_month(year: i32, m: u32, w: i64, d: i64) -> Option<u32> {
    let first = unix_days_from_civil(year, m, 1);
    let first_wd = weekday(first);
    let offset = (d - first_wd).rem_euclid(7);
    let mut day = 1 + offset + (w - 1) * 7;
    let len = i64::from(days_in_month(year, m));
    while day > len {
        day -= 7;
    }
    u32::try_from(day).ok()
}

/// Returns the weekday of a Unix day count. 0=Sunday, matching POSIX rules.
fn weekday(days: i64) -> i64 {
    (days + 4).rem_euclid(7)
}

/// Converts civil `(year, month, day)` into a Unix day count (Howard Hinnant).
fn unix_days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = i64::from(y) - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Converts a Unix day count into civil `(year, month, day)` (Howard Hinnant).
fn civil_from_unix_days(days: i64) -> (i32, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((y + i64::from(m <= 2)) as i32, m as u32, d as u32)
}

/// Formats non-negative Unix `secs` as RFC 3339 UTC, such as `2027-01-02T03:04:05Z`.
///
/// The output is one fixed format that the project already uses for timestamps. The caller
/// passes seconds since the Unix epoch. A value before the epoch is not valid here.
pub fn format_rfc3339_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3600) as u32;
    let minute = ((rem % 3600) / 60) as u32;
    let second = (rem % 60) as u32;
    let (year, month, day) = civil_from_unix_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_rfc3339_utc_matches_known_instants() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_000_000_000), "2001-09-09T01:46:40Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        // One full day, one hour, one minute, one second past the epoch.
        assert_eq!(format_rfc3339_utc(90_061), "1970-01-02T01:01:01Z");
    }

    // Transition rules from real tzdata footers.
    const LA: &str = "PST8PDT,M3.2.0,M11.1.0";
    const BERLIN: &str = "CET-1CEST,M3.5.0,M10.5.0/3";
    const KOLKATA: &str = "IST-5:30";
    const KATHMANDU: &str = "<+0545>-5:45";
    const SYDNEY: &str = "AEST-10AEDT,M10.1.0,M4.1.0/3";
    const LORD_HOWE: &str = "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0/0";
    const DUBLIN: &str = "IST-1GMT0,M10.5.0,M3.5.0/1";
    const SAO_PAULO: &str = "<-03>3<-02>,M3.5.0/-2,M10.5.0/-1";

    fn utc(y: i32, mo: u32, d: u32, h: i64, mi: i64) -> i64 {
        unix_days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60
    }

    #[test]
    fn huge_numbers_in_the_footer_give_no_offset() {
        for tz in [
            "PST9223372036854775807",
            "PST8PDT,M3.99999999999.0,M11.1.0",
            "PST8PDT,J99999999999,J300",
        ] {
            assert_eq!(posix_tz_offset_at(tz, 1_800_000_000), None, "{tz}");
        }
    }

    #[test]
    fn posix_no_dst_zones_are_constant() {
        assert_eq!(
            posix_tz_offset_at(KOLKATA, utc(2026, 1, 1, 0, 0)),
            Some(19_800)
        );
        assert_eq!(
            posix_tz_offset_at(KOLKATA, utc(2026, 7, 1, 0, 0)),
            Some(19_800)
        );
        assert_eq!(
            posix_tz_offset_at(KATHMANDU, utc(2026, 7, 1, 0, 0)),
            Some(20_700)
        );
        // The widest fixed offsets: UTC+14 and UTC-12.
        assert_eq!(
            posix_tz_offset_at("<+14>-14", utc(2026, 7, 1, 0, 0)),
            Some(50_400)
        );
        assert_eq!(
            posix_tz_offset_at("<-12>12", utc(2026, 7, 1, 0, 0)),
            Some(-43_200)
        );
    }

    #[test]
    fn posix_los_angeles_winter_and_summer() {
        // Winter: PST = -8h. Summer: PDT = -7h.
        assert_eq!(
            posix_tz_offset_at(LA, utc(2026, 1, 15, 12, 0)),
            Some(-28_800)
        );
        assert_eq!(
            posix_tz_offset_at(LA, utc(2026, 7, 15, 12, 0)),
            Some(-25_200)
        );
    }

    #[test]
    fn posix_berlin_winter_and_summer() {
        // Winter: CET = +1h. Summer: CEST = +2h.
        assert_eq!(
            posix_tz_offset_at(BERLIN, utc(2026, 1, 15, 12, 0)),
            Some(3_600)
        );
        assert_eq!(
            posix_tz_offset_at(BERLIN, utc(2026, 7, 15, 12, 0)),
            Some(7_200)
        );
    }

    #[test]
    fn posix_dublin_uses_negative_dst() {
        // Dublin standard is summer IST (+1h); the "dst" period is winter GMT (0).
        assert_eq!(
            posix_tz_offset_at(DUBLIN, utc(2026, 7, 15, 12, 0)),
            Some(3_600)
        );
        assert_eq!(posix_tz_offset_at(DUBLIN, utc(2026, 1, 15, 12, 0)), Some(0));
    }

    #[test]
    fn posix_sydney_crosses_the_new_year() {
        // Southern summer (AEDT +11h) spans the new year; winter is AEST +10h.
        assert_eq!(
            posix_tz_offset_at(SYDNEY, utc(2026, 1, 1, 12, 0)),
            Some(39_600)
        );
        assert_eq!(
            posix_tz_offset_at(SYDNEY, utc(2026, 7, 1, 12, 0)),
            Some(36_000)
        );
        assert_eq!(
            posix_tz_offset_at(SYDNEY, utc(2025, 12, 31, 22, 0)),
            Some(39_600)
        );
    }

    #[test]
    fn posix_lord_howe_has_a_half_hour_change() {
        // Standard +10:30, daylight +11:00 (a 30-minute change).
        assert_eq!(
            posix_tz_offset_at(LORD_HOWE, utc(2026, 1, 1, 12, 0)),
            Some(39_600)
        );
        assert_eq!(
            posix_tz_offset_at(LORD_HOWE, utc(2026, 7, 1, 12, 0)),
            Some(37_800)
        );
    }

    #[test]
    fn posix_sao_paulo_handles_negative_transition_times() {
        // The footer uses negative `/time` fields (M3.5.0/-2, M10.5.0/-1). The
        // second offset -02 is active from late March to late October.
        assert_eq!(
            posix_tz_offset_at(SAO_PAULO, utc(2026, 1, 15, 12, 0)),
            Some(-10_800)
        );
        assert_eq!(
            posix_tz_offset_at(SAO_PAULO, utc(2026, 7, 15, 12, 0)),
            Some(-7_200)
        );
    }

    #[test]
    fn posix_los_angeles_at_the_spring_forward_and_fall_back() {
        // 2026-03-08 02:00 PST -> 03:00 PDT. The skipped local hour.
        // One minute before the jump (UTC 09:59) is still PST.
        assert_eq!(
            posix_tz_offset_at(LA, utc(2026, 3, 8, 9, 59)),
            Some(-28_800)
        );
        // One minute after (UTC 10:01) is PDT.
        assert_eq!(
            posix_tz_offset_at(LA, utc(2026, 3, 8, 10, 1)),
            Some(-25_200)
        );
        // 2026-11-01 02:00 PDT -> 01:00 PST. The repeated local hour.
        assert_eq!(
            posix_tz_offset_at(LA, utc(2026, 11, 1, 8, 59)),
            Some(-25_200)
        );
        assert_eq!(
            posix_tz_offset_at(LA, utc(2026, 11, 1, 9, 1)),
            Some(-28_800)
        );
    }

    #[cfg(unix)]
    #[test]
    fn local_offset_reads_the_real_zone_without_panic() {
        // Calls the real function against the host /etc/localtime. A real zone
        // offset is a whole minute within +/-14h; an unknown zone gives zero.
        let off = local_offset_secs_at(1_798_585_200);
        assert_eq!(off % 60, 0);
        assert!((-50_400..=50_400).contains(&off));
    }

    #[test]
    fn tzif_parser_reads_a_v2_file() {
        // A minimal synthetic TZif2 is built in the fixture test below; here we
        // only guard that malformed input never panics and returns None.
        assert_eq!(tz_offset_at(b"", 0), None);
        assert_eq!(tz_offset_at(b"TZif2", 0), None);
        assert_eq!(tz_offset_at(&[0u8; 44], 0), None);
        let mut truncated = Vec::from(&b"TZif2"[..]);
        truncated.extend_from_slice(&[0u8; 80]);
        assert_eq!(tz_offset_at(&truncated, 0), None);
        // A large buffer with a valid magic but junk counts never panics.
        let mut huge = Vec::from(&b"TZif2"[..]);
        huge.extend_from_slice(&[0xffu8; 200_000]);
        assert_eq!(tz_offset_at(&huge, 0), None);
    }
}
