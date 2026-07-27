//! Pure display formatting shared by every screen.

use flence_protocol::{StringEncoding, SymbolKind, Timestamp};

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

pub fn format_timestamp(timestamp: Timestamp) -> String {
    let seconds = timestamp.unix_millis / 1000;
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    let clock = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        clock / 3600,
        (clock % 3600) / 60,
        clock % 60
    )
}

/// Howard Hinnant's civil-from-days algorithm (public domain).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = (shifted - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

pub fn hex_option(value: Option<u64>) -> String {
    value.map_or_else(|| "-".into(), |value| format!("0x{value:x}"))
}

pub fn escaped(value: &str) -> String {
    value.chars().flat_map(char::escape_default).collect()
}

/// Preserves line breaks while making every other terminal control character
/// visible instead of allowing captured guest output to act on the terminal.
pub fn terminal_safe_multiline(value: &str) -> String {
    value
        .chars()
        .flat_map(|character| {
            if character == '\n' {
                "\n".chars().collect::<Vec<_>>()
            } else if character.is_control() {
                character.escape_default().collect()
            } else {
                vec![character]
            }
        })
        .collect()
}

pub const fn encoding_label(encoding: StringEncoding) -> &'static str {
    match encoding {
        StringEncoding::Ascii => "ascii",
        StringEncoding::Utf8 => "utf8",
        StringEncoding::Utf16Le => "utf16-le",
        StringEncoding::Utf16Be => "utf16-be",
    }
}

pub const fn symbol_kind_label(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "function",
        SymbolKind::ImportedFunction => "imported-function",
        SymbolKind::Data => "data",
        SymbolKind::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flence_protocol::{StringEncoding, SymbolKind, Timestamp};

    #[test]
    fn sizes_are_humanized() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(10 * 1024 * 1024), "10.0 MiB");
    }

    #[test]
    fn timestamps_render_as_utc_datetime() {
        assert_eq!(
            format_timestamp(Timestamp::from_unix_millis(0)),
            "1970-01-01 00:00:00"
        );
        assert_eq!(
            format_timestamp(Timestamp::from_unix_millis(1_704_067_200_000)),
            "2024-01-01 00:00:00"
        );
        assert_eq!(
            format_timestamp(Timestamp::from_unix_millis(1_704_067_200_000 + 3_723_000)),
            "2024-01-01 01:02:03"
        );
    }

    #[test]
    fn hex_and_escape_helpers() {
        assert_eq!(hex_option(Some(0x1234)), "0x1234");
        assert_eq!(hex_option(None), "-");
        assert_eq!(escaped("a\nb"), "a\\nb");
        assert_eq!(encoding_label(StringEncoding::Utf16Le), "utf16-le");
        assert_eq!(
            symbol_kind_label(SymbolKind::ImportedFunction),
            "imported-function"
        );
    }

    #[test]
    fn runtime_output_preserves_lines_but_escapes_terminal_controls() {
        assert_eq!(
            terminal_safe_multiline("line\n\u{1b}]52;clipboard\u{7}\tend"),
            "line\n\\u{1b}]52;clipboard\\u{7}\\tend"
        );
    }
}
