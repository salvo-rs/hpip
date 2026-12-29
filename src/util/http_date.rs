use time::format_description::FormatItem;
use time::format_description::well_known::Rfc2822;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset, Weekday};

const IMF_FIXDATE: &[FormatItem<'static>] = format_description!(
    "[day] [month repr:short case_sensitive:true] [year] [hour]:[minute]:[second] GMT"
);

pub(crate) fn parse_http_date(raw: &str) -> Option<OffsetDateTime> {
    let trimmed = raw.trim_matches([' ', '\t']);
    if let Some((weekday_str, rest)) = trimmed.split_once(", ") {
        let expected_weekday = match weekday_str {
            "Mon" => Some(Weekday::Monday),
            "Tue" => Some(Weekday::Tuesday),
            "Wed" => Some(Weekday::Wednesday),
            "Thu" => Some(Weekday::Thursday),
            "Fri" => Some(Weekday::Friday),
            "Sat" => Some(Weekday::Saturday),
            "Sun" => Some(Weekday::Sunday),
            _ => None,
        };
        if let Some(expected) = expected_weekday
            && let Ok(dt) = PrimitiveDateTime::parse(rest, IMF_FIXDATE)
            && dt.weekday() == expected
        {
            return Some(dt.assume_utc());
        }
    }
    OffsetDateTime::parse(trimmed, &Rfc2822)
        .ok()
        .map(|date| date.to_offset(UtcOffset::UTC))
}

/// Date conditions are single-valued; repeated lines are an invalid list of dates.
pub(crate) fn request_date(req: &salvo::Request, name: &str) -> Option<OffsetDateTime> {
    let mut values = req.headers().get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    parse_http_date(value.to_str().ok()?)
}
