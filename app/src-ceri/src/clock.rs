//! wall-clock helpers for the quiet first day and the card snooze. local time
//! is the UTC time plus the offset Windows applies now, which is all a time of
//! day on a tray label needs.

const HOUR_MS: u64 = 3_600_000;
pub const DAY_MS: u64 = 24 * HOUR_MS;
/// "until tomorrow" ends at this local hour
const MORNING_HOUR: u64 = 8;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// how far local time runs ahead of UTC, in milliseconds (negative west of it)
#[cfg(windows)]
pub fn local_offset_ms() -> i64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::Storage::FileSystem::FileTimeToLocalFileTime;
    // 100ns ticks from 1601 to 1970
    const EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    let ticks = EPOCH_TICKS + now_ms() * 10_000;
    let utc = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let mut local = FILETIME::default();
    if unsafe { FileTimeToLocalFileTime(&utc, &mut local) }.is_err() {
        return 0;
    }
    let local = (u64::from(local.dwHighDateTime) << 32) | u64::from(local.dwLowDateTime);
    (local as i64 - ticks as i64) / 10_000
}

#[cfg(not(windows))]
pub fn local_offset_ms() -> i64 {
    0
}

fn local(ms: u64, offset: i64) -> u64 {
    ms.saturating_add_signed(offset)
}

/// the next local 08:00 at least an hour away, so "until tomorrow" snoozed at
/// 2am still means the morning, and at 7:30am means the next one
pub fn next_morning(now: u64, offset: i64) -> u64 {
    let today = local(now, offset) / DAY_MS * DAY_MS;
    let mut morning = today + MORNING_HOUR * HOUR_MS;
    while morning < local(now, offset) + HOUR_MS {
        morning += DAY_MS;
    }
    morning.saturating_add_signed(-offset)
}

/// "15:40", or "tomorrow 08:00" when it falls on the next local day
pub fn until_label(until: u64, now: u64, offset: i64) -> String {
    let (at, today) = (local(until, offset), local(now, offset) / DAY_MS);
    let minutes = at % DAY_MS / 60_000;
    let time = format!("{:02}:{:02}", minutes / 60, minutes % 60);
    match at / DAY_MS - today {
        0 => time,
        1 => format!("tomorrow {time}"),
        days => format!("in {days} days, {time}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-18 00:00 UTC
    const MIDNIGHT: u64 = 1_797_552_000_000;

    #[test]
    fn tomorrow_means_the_next_morning() {
        // 23:00 local, an hour east of UTC: the morning after
        let offset = HOUR_MS as i64;
        let evening = MIDNIGHT + 22 * HOUR_MS;
        assert_eq!(next_morning(evening, offset), MIDNIGHT + DAY_MS + 7 * HOUR_MS);
        // 02:00 local: the same day's morning is still ahead
        let night = MIDNIGHT + HOUR_MS;
        assert_eq!(next_morning(night, offset), MIDNIGHT + 7 * HOUR_MS);
        // 07:30 local is too close to the morning to count
        let early = MIDNIGHT + 6 * HOUR_MS + HOUR_MS / 2;
        assert_eq!(next_morning(early, offset), MIDNIGHT + DAY_MS + 7 * HOUR_MS);
    }

    #[test]
    fn labels_say_the_local_time_and_the_day() {
        let offset = -5 * HOUR_MS as i64;
        let now = MIDNIGHT + 20 * HOUR_MS; // 15:00 local
        assert_eq!(until_label(now + 40 * 60_000, now, offset), "15:40");
        assert_eq!(until_label(now + 17 * HOUR_MS, now, offset), "tomorrow 08:00");
        assert_eq!(until_label(now + 3 * DAY_MS, now, offset), "in 3 days, 15:00");
    }

    #[test]
    fn the_offset_is_whole_minutes() {
        assert_eq!(local_offset_ms() % 60_000, 0);
    }
}
