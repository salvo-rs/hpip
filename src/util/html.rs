#![allow(clippy::too_many_arguments)]

use std::fmt;

pub trait HtmlResponseElement {
    fn commit(self, data: &mut Vec<u8>);
}

impl HtmlResponseElement for &str {
    fn commit(self, data: &mut Vec<u8>) {
        data.extend(self.as_bytes());
    }
}

impl HtmlResponseElement for String {
    fn commit(self, data: &mut Vec<u8>) {
        data.extend(self.as_bytes());
    }
}

impl<'s> HtmlResponseElement for fmt::Arguments<'s> {
    fn commit(self, data: &mut Vec<u8>) {
        use std::io::Write as _;
        let _ = data.write_fmt(self);
    }
}

impl<F: FnOnce(&mut Vec<u8>)> HtmlResponseElement for F {
    fn commit(self, data: &mut Vec<u8>) {
        self(data)
    }
}

// The generic HTML page to use as response to errors.
include!(concat!(env!("OUT_DIR"), "/error.html.rs"));

/// Render untrusted error details as text, keeping the raw template for trusted markup.
pub fn error_html_text(
    title: &str,
    message: impl fmt::Display,
    details: impl fmt::Display,
) -> String {
    fn escaped(value: impl fmt::Display) -> String {
        let mut output = String::new();
        for character in value.to_string().chars() {
            match character {
                '&' => output.push_str("&amp;"),
                '<' => output.push_str("&lt;"),
                '>' => output.push_str("&gt;"),
                '"' => output.push_str("&quot;"),
                '\'' => output.push_str("&#39;"),
                _ => output.push(character),
            }
        }
        output
    }
    let title = escaped(title);
    error_html(title.as_str(), escaped(message), escaped(details))
}

// The HTML page to use as template for a requested directory's listing.
include!(concat!(env!("OUT_DIR"), "/directory_listing.html.rs"));

#[cfg(test)]
mod error_text_tests {
    use super::HtmlResponseElement;

    #[test]
    fn dynamic_error_fields_are_text_even_in_attributes() {
        let html = super::error_html_text("Error \"<&", "<img data-review='marker'>", "a&b");
        assert!(!html.contains("<img"));
        assert!(html.contains("Error &quot;&lt;&amp;"));
        assert!(html.contains("&lt;img data-review=&#39;marker&#39;&gt;"));
        assert!(html.contains("a&amp;b"));
    }

    #[test]
    fn arguments_commit_and_html_templates_handle_non_utf8_bytes_safely() {
        let mut raw = vec![0xff, 0xfe];
        format_args!("value={}", 42).commit(&mut raw);
        assert_eq!(raw, b"\xff\xfevalue=42");

        let err_page = super::error_html(
            "400 Bad Request",
            |out: &mut Vec<u8>| out.extend_from_slice(b"bad-\xff-byte"),
            format_args!("detail={}", 7),
        );
        assert!(err_page.contains("bad-\u{fffd}-byte"));
        assert!(err_page.contains("detail=7"));

        let listing_page = super::directory_listing_html(
            "/",
            "",
            "",
            "",
            |_: &mut Vec<u8>| {},
            |out: &mut Vec<u8>| out.extend_from_slice(b"<tr><td>\x80</td></tr>"),
            "",
            "",
            "",
            "",
        );
        assert!(listing_page.contains("<tr><td>\u{fffd}</td></tr>"));
    }
}
