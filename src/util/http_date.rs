use time::format_description::well_known::Rfc2822;
use time::{OffsetDateTime, UtcOffset};

/// Date conditions are single-valued; repeated lines are an invalid list of dates.
pub(crate) fn request_date(req: &salvo::Request, name: &str) -> Option<OffsetDateTime> {
    let mut values = req.headers().get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    OffsetDateTime::parse(value.to_str().ok()?, &Rfc2822)
        .ok()
        .map(|date| date.to_offset(UtcOffset::UTC))
}
