use std::fs::Metadata;
use std::path::Path;
use std::time::{Instant, SystemTime};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;

const HTTP_DATE_FORMAT: &[time::format_description::FormatItem<'static>] = format_description!(
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
);
const LOCAL_DATETIME_FORMAT: &[time::format_description::FormatItem<'static>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");

/// Get the timestamp of the file's last modification as a UTC `time::OffsetDateTime`.
pub fn file_time_modified_p(f: &Path) -> OffsetDateTime {
    file_time_modified(&f.metadata().expect("Failed to get file metadata"))
}

/// Get the timestamp of the file's creation as a UTC `time::OffsetDateTime`.
pub fn file_time_created_p(f: &Path) -> OffsetDateTime {
    file_time_created(&f.metadata().expect("Failed to get file metadata"))
}

/// Get the timestamp of the file's last access as a UTC `time::OffsetDateTime`.
pub fn file_time_accessed_p(f: &Path) -> OffsetDateTime {
    file_time_accessed(&f.metadata().expect("Failed to get file metadata"))
}

/// Get the timestamp of the file's last modification as a UTC `time::OffsetDateTime`.
pub fn file_time_modified(m: &Metadata) -> OffsetDateTime {
    file_time_impl(m.modified().expect("Failed to get file last modified date"))
}

/// Get the timestamp of the file's creation as a UTC `time::OffsetDateTime`.
pub fn file_time_created(m: &Metadata) -> OffsetDateTime {
    file_time_impl(
        m.created()
            .or_else(|_| m.modified())
            .expect("Failed to get file created date"),
    )
}

/// Get the timestamp of the file's last access as a UTC `time::OffsetDateTime`.
pub fn file_time_accessed(m: &Metadata) -> OffsetDateTime {
    file_time_impl(m.accessed().expect("Failed to get file accessed date"))
}

fn file_time_impl(sys_time: SystemTime) -> OffsetDateTime {
    OffsetDateTime::from(sys_time).to_offset(time::UtcOffset::UTC)
}

/// Format a UTC timestamp as an IMF-fixdate HTTP date (`%a, %d %b %Y %T GMT`).
pub fn format_http_date(dt: OffsetDateTime) -> String {
    dt.to_offset(time::UtcOffset::UTC)
        .format(HTTP_DATE_FORMAT)
        .unwrap_or_default()
}

/// Format a timestamp in RFC 3339 UTC (`Z` suffix).
pub fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_default()
}

/// Format a timestamp as `YYYY-MM-DD HH:MM:SS`.
pub fn format_datetime(dt: OffsetDateTime) -> String {
    dt.format(LOCAL_DATETIME_FORMAT).unwrap_or_default()
}

/// Return current local time formatted as `YYYY-MM-DD HH:MM:SS`.
pub fn now_local_formatted() -> String {
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    format_datetime(now)
}

/// Return timestamp in milliseconds since the Unix epoch.
pub fn timestamp_millis(dt: OffsetDateTime) -> i64 {
    (dt.unix_timestamp_nanos() / 1_000_000) as i64
}

/// Monotonic process-relative timestamp in nanoseconds.
pub fn precise_time_ns() -> u64 {
    static EPOCH: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    EPOCH.elapsed().as_nanos() as u64
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn precise_time_ns_is_monotonic_and_advances() {
        let first = precise_time_ns();
        let second = precise_time_ns();
        assert!(second >= first);
        std::thread::sleep(Duration::from_millis(2));
        let third = precise_time_ns();
        assert!(third > second);
    }
}
