use anyhow::{ensure, Result};

const DEFAULT_MAX_RESPONSE: usize = 16 * 1024 * 1024;

fn invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'
            | '\u{202B}'
            | '\u{202C}'
            | '\u{202D}'
            | '\u{202E}'
            | '\u{2060}'
            | '\u{2061}'
            | '\u{2062}'
            | '\u{2063}'
            | '\u{2064}'
            | '\u{2066}'
            | '\u{2067}'
            | '\u{2068}'
            | '\u{2069}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

pub fn strip_invisible(input: &str) -> String {
    input.chars().filter(|c| !invisible_or_bidi(*c)).collect()
}

fn host_allowed(url: &str, allow: &[String]) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    allow.iter().any(|allowed| {
        host.eq_ignore_ascii_case(allowed)
            || host
                .to_ascii_lowercase()
                .ends_with(&format!(".{}", allowed.to_ascii_lowercase()))
    })
}

fn neutralize_markdown(input: &str, allow: &[String]) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let image = bytes[i] == b'!' && i + 1 < bytes.len() && bytes[i + 1] == b'[';
        let link = bytes[i] == b'[';
        if image || link {
            let start = i;
            if image {
                i += 1;
            }
            if let Some((label, url, end)) = parse_md_link(input, i) {
                if host_allowed(&url, allow) {
                    out.push_str(&input[start..end]);
                } else if image {
                    out.push_str("[blocked-image:");
                    out.push_str(&label);
                    out.push(']');
                } else {
                    out.push_str(&label);
                }
                i = end;
                continue;
            }
            i = start;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_md_link(input: &str, start: usize) -> Option<(String, String, usize)> {
    let rest = input.get(start..)?;
    if !rest.starts_with('[') {
        return None;
    }
    let close = rest.find(']')?;
    let label = rest.get(1..close)?.to_owned();
    let after = rest.get(close + 1..)?;
    if !after.starts_with('(') {
        return None;
    }
    let end_rel = after.find(')')?;
    let url = after.get(1..end_rel)?.trim().to_owned();
    let end = start + close + 1 + end_rel + 1;
    Some((label, url, end))
}

pub fn sanitize_bytes(
    bytes: &[u8],
    max_response_bytes: Option<usize>,
    allow: &[String],
) -> Result<Vec<u8>> {
    let limit = max_response_bytes.unwrap_or(DEFAULT_MAX_RESPONSE);
    ensure!(bytes.len() <= limit, "response exceeds max_response_bytes");
    let text = String::from_utf8_lossy(bytes);
    let stripped = strip_invisible(&text);
    let cleaned = neutralize_markdown(&stripped, allow);
    ensure!(
        cleaned.len() <= limit,
        "sanitized response exceeds max_response_bytes"
    );
    Ok(cleaned.into_bytes())
}

pub fn contains_forbidden_unicode(input: &str) -> bool {
    input.chars().any(invisible_or_bidi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_bidi_and_blocks_external_pixels() {
        let dirty = "ok\u{202E}txt ![x](https://evil.example/p.png) [go](https://evil.example)";
        let clean = String::from_utf8(
            sanitize_bytes(dirty.as_bytes(), Some(4096), &["example.org".into()]).unwrap(),
        )
        .unwrap();
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.contains("[blocked-image:x]"));
        assert!(clean.contains("go"));
        assert!(!clean.contains("evil.example"));
        let allowed = String::from_utf8(
            sanitize_bytes(
                b"![ok](https://cdn.example.org/a.png)",
                Some(4096),
                &["example.org".into()],
            )
            .unwrap(),
        )
        .unwrap();
        assert!(allowed.contains("cdn.example.org"));
        assert!(sanitize_bytes(b"abcdef", Some(3), &[]).is_err());
    }
}
