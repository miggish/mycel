//! What the commands share: API paths and output.

use mycel::store::Enrollment;
use serde::Serialize;

use super::args::Args;

/// The enrollment token and how long it is valid.
pub(crate) fn print_enrollment_token(enrollment: &Enrollment) {
    let hours = (enrollment.expires_at - mycel::store::now()).max(0) / 3600;
    println!();
    println!("Enrollment token, single use, valid for {hours} h:");
    println!("  {}", enrollment.token);
    println!();
}

/// A path segment, percent-encoded.
pub(crate) fn seg(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub(crate) fn owner_path(args: &Args, rest: &str) -> String {
    format!("/v1/owners/{}/{rest}", seg(&args.owner))
}

/// The path of `site` (name or ID) under the owner, then `rest`.
pub(crate) fn site_path(args: &Args, site: &str, rest: &str) -> String {
    owner_path(args, &format!("sites/{}{rest}", seg(site)))
}

/// Prints `value` as JSON with `--json`, else runs `text`.
pub(crate) fn output(args: &Args, value: &impl Serialize, text: impl FnOnce()) {
    if args.json {
        print_json(value);
    } else {
        text();
    }
}

pub(crate) fn print_json(value: &impl Serialize) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).expect("API types serialize")
    );
}

pub(crate) const NONE: Option<&()> = None;

/// `2026-11-16 14:03 UTC`.
pub(crate) fn format_time(unix: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(unix) {
        Ok(t) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute()
        ),
        Err(_) => unix.to_string(),
    }
}

/// `1.5 MB`: bytes in decimal units.
pub(crate) fn bytes_text(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    match unit {
        0 => format!("{bytes} B"),
        _ => format!("{value:.1} {}", UNITS[unit]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(bytes_text(999), "999 B");
        assert_eq!(bytes_text(1_500_000), "1.5 MB");
    }

    #[test]
    fn path_segments() {
        assert_eq!(seg("acme:1"), "acme:1");
        assert_eq!(seg("a/b?c"), "a%2Fb%3Fc");
    }
}
