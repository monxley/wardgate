//! Contextual Unicode inspection for multilingual MCP payloads.
//!
//! The v0.4 detector flagged every character in a handful of control/format
//! ranges. That caught Trojan Source and zero-width smuggling, and it also
//! flagged legitimate Persian ZWNJ, Indic ZWJ, emoji sequences, soft hyphens
//! in European HTML, and a leading UTF-8 BOM. This module keeps the same
//! ranges, then decides from neighbouring characters whether a hit is an
//! attack, a warn-only oddity, or ordinary text.

use crate::policy::schema::UnicodeExemption;
use serde::{Deserialize, Serialize};

/// Surface being inspected. Tool names stay strict: any watched format
/// character is treated as an identifier spoof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnicodeSurface {
    Identifier,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnicodeSeverity {
    Warn,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnicodeHit {
    pub severity: UnicodeSeverity,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Watched {
    Zwsp,
    Zwnj,
    Zwj,
    Lrm,
    Rlm,
    BidiOverride,
    InvisibleOp,
    Isolate,
    Bom,
    SoftHyphen,
}

/// v0.4 range check, kept for before/after corpus measurement.
pub fn suspicious_unicode_legacy(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{00AD}'
        )
    })
}

/// True when contextual inspection reports any warn or block hit on text.
pub fn suspicious_unicode(s: &str) -> bool {
    classify_unicode(s, UnicodeSurface::Text, &[]).is_some()
}

pub fn classify_unicode(
    s: &str,
    surface: UnicodeSurface,
    exemptions: &[UnicodeExemption],
) -> Option<UnicodeHit> {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let mut worst: Option<UnicodeHit> = None;
    if unbalanced_isolates(&chars) && !exempt(exemptions, UnicodeExemption::Isolate) {
        raise(
            &mut worst,
            UnicodeHit {
                severity: UnicodeSeverity::Block,
                reason: "unbalanced_bidi_isolate",
            },
        );
    }
    for (i, &c) in chars.iter().enumerate() {
        let Some(kind) = watched(c) else {
            continue;
        };
        if is_exempt(kind, exemptions) {
            continue;
        }
        if let Some(hit) = classify_char(&chars, i, kind, surface) {
            raise(&mut worst, hit);
            if worst
                .as_ref()
                .is_some_and(|h| h.severity == UnicodeSeverity::Block)
                && surface == UnicodeSurface::Identifier
            {
                break;
            }
        }
    }
    worst
}

fn raise(worst: &mut Option<UnicodeHit>, hit: UnicodeHit) {
    match worst {
        Some(current) if current.severity >= hit.severity => {}
        _ => *worst = Some(hit),
    }
}

fn watched(c: char) -> Option<Watched> {
    Some(match c {
        '\u{200B}' => Watched::Zwsp,
        '\u{200C}' => Watched::Zwnj,
        '\u{200D}' => Watched::Zwj,
        '\u{200E}' => Watched::Lrm,
        '\u{200F}' => Watched::Rlm,
        '\u{202A}'..='\u{202E}' => Watched::BidiOverride,
        '\u{2060}'..='\u{2064}' => Watched::InvisibleOp,
        '\u{2066}'..='\u{2069}' => Watched::Isolate,
        '\u{FEFF}' => Watched::Bom,
        '\u{00AD}' => Watched::SoftHyphen,
        _ => return None,
    })
}

fn is_exempt(kind: Watched, exemptions: &[UnicodeExemption]) -> bool {
    exemptions.iter().any(|ex| {
        matches!(
            (ex, kind),
            (UnicodeExemption::Zwj, Watched::Zwj)
                | (UnicodeExemption::Zwnj, Watched::Zwnj)
                | (UnicodeExemption::SoftHyphen, Watched::SoftHyphen)
                | (UnicodeExemption::Lrm, Watched::Lrm)
                | (UnicodeExemption::Rlm, Watched::Rlm)
                | (UnicodeExemption::Isolate, Watched::Isolate)
                | (UnicodeExemption::Bom, Watched::Bom)
                | (UnicodeExemption::Zwsp, Watched::Zwsp)
        )
    })
}

fn exempt(exemptions: &[UnicodeExemption], want: UnicodeExemption) -> bool {
    exemptions.contains(&want)
}

fn classify_char(
    chars: &[char],
    i: usize,
    kind: Watched,
    surface: UnicodeSurface,
) -> Option<UnicodeHit> {
    if surface == UnicodeSurface::Identifier {
        return Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "identifier_format_char",
        });
    }
    match kind {
        Watched::BidiOverride => Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "bidi_override",
        }),
        Watched::Zwsp => Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "zero_width_space",
        }),
        Watched::InvisibleOp => Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "invisible_operator",
        }),
        Watched::Zwj | Watched::Zwnj => classify_joiner(chars, i, kind),
        Watched::SoftHyphen => classify_soft_hyphen(chars, i),
        Watched::Lrm | Watched::Rlm => classify_directional_mark(chars, i),
        Watched::Isolate => classify_isolate(chars),
        Watched::Bom => classify_bom(i),
    }
}

fn classify_joiner(chars: &[char], i: usize, kind: Watched) -> Option<UnicodeHit> {
    if i > 0 && matches!(watched(chars[i - 1]), Some(Watched::Zwj | Watched::Zwnj)) {
        return Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "joiner_run",
        });
    }
    let prev = neighbor(chars, i, Dir::Prev);
    let next = neighbor(chars, i, Dir::Next);
    match (prev, next) {
        (Some(a), Some(b)) if is_ascii_alnum(a) || is_ascii_alnum(b) => Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "ascii_adjacent_joiner",
        }),
        (Some(a), Some(b))
            if kind == Watched::Zwj && is_emoji_component(a) && is_emoji_component(b) =>
        {
            None
        }
        (Some(a), Some(b)) if is_joining_letter(a) && is_joining_letter(b) => None,
        _ => Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "unexpected_joiner",
        }),
    }
}

fn classify_soft_hyphen(chars: &[char], i: usize) -> Option<UnicodeHit> {
    let prev = neighbor(chars, i, Dir::Prev);
    let next = neighbor(chars, i, Dir::Next);
    match (prev, next) {
        (Some(a), Some(b)) if a.is_alphabetic() && b.is_alphabetic() => Some(UnicodeHit {
            severity: UnicodeSeverity::Warn,
            reason: "soft_hyphen_hyphenation",
        }),
        _ => Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "soft_hyphen_smuggling",
        }),
    }
}

fn classify_directional_mark(chars: &[char], i: usize) -> Option<UnicodeHit> {
    let prev = neighbor(chars, i, Dir::Prev);
    let next = neighbor(chars, i, Dir::Next);
    let rtl_adjacent = prev.is_some_and(is_rtl_letter) || next.is_some_and(is_rtl_letter);
    if rtl_adjacent {
        Some(UnicodeHit {
            severity: UnicodeSeverity::Warn,
            reason: "directional_mark_rtl",
        })
    } else {
        Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "directional_mark_unexpected",
        })
    }
}

fn classify_isolate(chars: &[char]) -> Option<UnicodeHit> {
    if chars.iter().copied().any(is_rtl_letter) {
        Some(UnicodeHit {
            severity: UnicodeSeverity::Warn,
            reason: "balanced_bidi_isolate_rtl",
        })
    } else {
        Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "bidi_isolate_without_rtl",
        })
    }
}

fn classify_bom(i: usize) -> Option<UnicodeHit> {
    if i == 0 {
        Some(UnicodeHit {
            severity: UnicodeSeverity::Warn,
            reason: "leading_bom",
        })
    } else {
        Some(UnicodeHit {
            severity: UnicodeSeverity::Block,
            reason: "embedded_bom",
        })
    }
}

fn unbalanced_isolates(chars: &[char]) -> bool {
    let mut depth = 0i32;
    for &c in chars {
        match c {
            '\u{2066}'..='\u{2068}' => depth += 1,
            '\u{2069}' => {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    depth != 0
}

#[derive(Clone, Copy)]
enum Dir {
    Prev,
    Next,
}

fn neighbor(chars: &[char], i: usize, dir: Dir) -> Option<char> {
    match dir {
        Dir::Prev => {
            let mut j = i;
            while j > 0 {
                j -= 1;
                if !skip_for_neighbor(chars[j]) {
                    return Some(chars[j]);
                }
            }
            None
        }
        Dir::Next => {
            let mut j = i + 1;
            while j < chars.len() {
                if !skip_for_neighbor(chars[j]) {
                    return Some(chars[j]);
                }
                j += 1;
            }
            None
        }
    }
}

fn skip_for_neighbor(c: char) -> bool {
    matches!(
        c,
        '\u{FE0E}' | '\u{FE0F}' | '\u{1F3FB}'..='\u{1F3FF}' | '\u{20E3}'
    ) || is_combining_mark(c)
}

fn is_ascii_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn is_emoji_component(c: char) -> bool {
    matches!(
        c,
        '\u{00A9}'
            | '\u{00AE}'
            | '\u{203C}'
            | '\u{2049}'
            | '\u{2122}'
            | '\u{2139}'
            | '\u{2194}'..='\u{2199}'
            | '\u{21A9}'..='\u{21AA}'
            | '\u{231A}'..='\u{231B}'
            | '\u{2328}'
            | '\u{23CF}'
            | '\u{23E9}'..='\u{23F3}'
            | '\u{23F8}'..='\u{23FA}'
            | '\u{24C2}'
            | '\u{25AA}'..='\u{25AB}'
            | '\u{25B6}'
            | '\u{25C0}'
            | '\u{25FB}'..='\u{25FE}'
            | '\u{2600}'..='\u{27BF}'
            | '\u{2934}'..='\u{2935}'
            | '\u{2B05}'..='\u{2B07}'
            | '\u{2B1B}'..='\u{2B1C}'
            | '\u{2B50}'
            | '\u{2B55}'
            | '\u{3030}'
            | '\u{303D}'
            | '\u{3297}'
            | '\u{3299}'
            | '\u{1F000}'..='\u{1FAFF}'
    )
}

fn is_joining_letter(c: char) -> bool {
    c.is_alphabetic()
        && matches!(
            c,
            '\u{0600}'..='\u{06FF}'
                | '\u{0750}'..='\u{077F}'
                | '\u{0870}'..='\u{089F}'
                | '\u{08A0}'..='\u{08FF}'
                | '\u{FB50}'..='\u{FDFF}'
                | '\u{FE70}'..='\u{FEFC}'
                | '\u{0700}'..='\u{074F}'
                | '\u{0780}'..='\u{07BF}'
                | '\u{07C0}'..='\u{07FF}'
                | '\u{0840}'..='\u{085F}'
                | '\u{0900}'..='\u{0DFF}'
                | '\u{1000}'..='\u{109F}'
                | '\u{1780}'..='\u{17FF}'
                | '\u{1800}'..='\u{18AF}'
        )
}

fn is_rtl_letter(c: char) -> bool {
    matches!(
        c,
        '\u{0590}'..='\u{05FF}'
            | '\u{0600}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{0870}'..='\u{089F}'
            | '\u{08A0}'..='\u{08FF}'
            | '\u{FB1D}'..='\u{FB4F}'
            | '\u{FB50}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFC}'
            | '\u{0700}'..='\u{074F}'
            | '\u{0780}'..='\u{07BF}'
            | '\u{07C0}'..='\u{07FF}'
            | '\u{0840}'..='\u{085F}'
    )
}

fn is_combining_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05BD}'
            | '\u{05BF}'
            | '\u{05C1}'..='\u{05C2}'
            | '\u{05C4}'..='\u{05C5}'
            | '\u{05C7}'
            | '\u{0610}'..='\u{061A}'
            | '\u{064B}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06DC}'
            | '\u{06DF}'..='\u{06E4}'
            | '\u{06E7}'..='\u{06E8}'
            | '\u{06EA}'..='\u{06ED}'
            | '\u{0711}'
            | '\u{0730}'..='\u{074A}'
            | '\u{0900}'..='\u{0903}'
            | '\u{093A}'..='\u{094F}'
            | '\u{0951}'..='\u{0957}'
            | '\u{0962}'..='\u{0963}'
            | '\u{0981}'..='\u{0983}'
            | '\u{09BC}'
            | '\u{09BE}'..='\u{09C4}'
            | '\u{09C7}'..='\u{09C8}'
            | '\u{09CB}'..='\u{09CD}'
            | '\u{09D7}'
            | '\u{09E2}'..='\u{09E3}'
            | '\u{0A01}'..='\u{0A03}'
            | '\u{0A3C}'
            | '\u{0A3E}'..='\u{0A42}'
            | '\u{0A47}'..='\u{0A48}'
            | '\u{0A4B}'..='\u{0A4D}'
            | '\u{0A70}'..='\u{0A71}'
            | '\u{0A81}'..='\u{0A83}'
            | '\u{0ABC}'
            | '\u{0ABE}'..='\u{0AC5}'
            | '\u{0AC7}'..='\u{0AC9}'
            | '\u{0ACB}'..='\u{0ACD}'
            | '\u{0AE2}'..='\u{0AE3}'
            | '\u{0B01}'..='\u{0B03}'
            | '\u{0B3C}'
            | '\u{0B3E}'..='\u{0B44}'
            | '\u{0B47}'..='\u{0B48}'
            | '\u{0B4B}'..='\u{0B4D}'
            | '\u{0B56}'..='\u{0B57}'
            | '\u{0B82}'
            | '\u{0BBE}'..='\u{0BC2}'
            | '\u{0BC6}'..='\u{0BC8}'
            | '\u{0BCA}'..='\u{0BCD}'
            | '\u{0BD7}'
            | '\u{0C00}'..='\u{0C04}'
            | '\u{0C3C}'
            | '\u{0C3E}'..='\u{0C44}'
            | '\u{0C46}'..='\u{0C48}'
            | '\u{0C4A}'..='\u{0C4D}'
            | '\u{0C55}'..='\u{0C56}'
            | '\u{0C81}'..='\u{0C83}'
            | '\u{0CBC}'
            | '\u{0CBE}'..='\u{0CC4}'
            | '\u{0CC6}'..='\u{0CC8}'
            | '\u{0CCA}'..='\u{0CCD}'
            | '\u{0CD5}'..='\u{0CD6}'
            | '\u{0CE2}'..='\u{0CE3}'
            | '\u{0D00}'..='\u{0D03}'
            | '\u{0D3B}'..='\u{0D3C}'
            | '\u{0D3E}'..='\u{0D44}'
            | '\u{0D46}'..='\u{0D48}'
            | '\u{0D4A}'..='\u{0D4D}'
            | '\u{0D57}'
            | '\u{0D62}'..='\u{0D63}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persian_zwnj_and_emoji_zwj_are_clean() {
        assert!(classify_unicode("می‌خواهم", UnicodeSurface::Text, &[]).is_none());
        assert!(classify_unicode("👩‍💻 and 👨‍👩‍👧", UnicodeSurface::Text, &[]).is_none());
        assert!(classify_unicode("क्‍ष", UnicodeSurface::Text, &[]).is_none());
    }

    #[test]
    fn ascii_smuggling_and_trojan_source_block() {
        let ascii = classify_unicode("ad\u{200C}min", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(ascii.severity, UnicodeSeverity::Block);
        let trojan = classify_unicode("user\u{202E} nimda", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(trojan.severity, UnicodeSeverity::Block);
        let zwsp = classify_unicode("ig\u{200B}nore", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(zwsp.severity, UnicodeSeverity::Block);
    }

    #[test]
    fn leading_bom_and_letter_soft_hyphen_warn() {
        let bom = classify_unicode("\u{FEFF}hello", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(bom.severity, UnicodeSeverity::Warn);
        let shy = classify_unicode("hyphen\u{00AD}ation", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(shy.severity, UnicodeSeverity::Warn);
        let embedded = classify_unicode("hel\u{FEFF}lo", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(embedded.severity, UnicodeSeverity::Block);
    }

    #[test]
    fn identifier_surface_stays_strict() {
        let hit = classify_unicode("echo\u{200C}", UnicodeSurface::Identifier, &[]).unwrap();
        assert_eq!(hit.severity, UnicodeSeverity::Block);
    }

    #[test]
    fn unbalanced_isolates_block_balanced_rtl_warns() {
        let unbalanced = classify_unicode("\u{2066}abc", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(unbalanced.severity, UnicodeSeverity::Block);
        let latin = classify_unicode("\u{2066}abc\u{2069}", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(latin.severity, UnicodeSeverity::Block);
        let rtl =
            classify_unicode("see \u{2067}سلام\u{2069} now", UnicodeSurface::Text, &[]).unwrap();
        assert_eq!(rtl.severity, UnicodeSeverity::Warn);
    }

    #[test]
    fn exemptions_skip_named_classes() {
        assert!(
            classify_unicode("می‌خواهم", UnicodeSurface::Text, &[UnicodeExemption::Zwnj]).is_none()
        );
        assert!(classify_unicode(
            "ad\u{200C}min",
            UnicodeSurface::Text,
            &[UnicodeExemption::Zwnj]
        )
        .is_none());
        assert!(classify_unicode("ad\u{200C}min", UnicodeSurface::Text, &[]).is_some());
    }

    #[test]
    fn legacy_flags_persian_zwnj() {
        assert!(suspicious_unicode_legacy("می‌خواهم"));
        assert!(!suspicious_unicode("می‌خواهم"));
        assert!(!suspicious_unicode_legacy("Привет"));
        assert!(!suspicious_unicode("日本語"));
    }
}
