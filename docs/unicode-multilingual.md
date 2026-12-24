# Multilingual Unicode inspection

Wardgate inspects `tools/list` and optional `tools/call` results for hidden or bidirectional format characters. v0.4 flagged a fixed set of ranges with no context. That caught Trojan Source and zero-width smuggling, and it also flagged legitimate Persian, Indic, emoji, European hyphenation, and leading-BOM text.

v0.5 keeps the same watched ranges and adds neighbouring-character rules. Tool names stay strict. This page records the measured corpus results and the operator configuration.

Reproduce the numbers:

```sh
cargo test --locked --test unicode_corpus -- --nocapture
```

The fixture is [`tests/fixtures/unicode/corpus.json`](../tests/fixtures/unicode/corpus.json). It contains 52 samples: 32 benign and 20 adversarial. Languages and surfaces include English, Russian, Persian, Arabic, Hindi/Devanagari, Chinese, Japanese, Korean, emoji ZWJ sequences, hyphenated European HTML, plus prompt-injection and Trojan Source payloads.

## Measured before/after rates

These counts come from `multilingual_corpus_before_after_benchmark` on this revision. A sample is a false positive when a benign fixture is flagged. A sample is a true positive when an adversarial fixture is flagged.

| Detector | False positives | True positives |
| --- | ---: | ---: |
| v0.4 range check (`suspicious_unicode_legacy`) | **16/32 (50.0%)** | **20/20 (100.0%)** |
| v0.5 contextual, any finding (`warn` or `block`) | **8/32 (25.0%)** | **20/20 (100.0%)** |
| v0.5 contextual, `block` severity only | **0/32 (0.0%)** | **20/20 (100.0%)** |

The eight remaining v0.5 findings on benign samples are warn-only: three soft-hyphen hyphenation strings, one leading BOM, two RTL directional marks, and two balanced isolates around Arabic or Persian. None of those samples is blocked. Legitimate ZWNJ/ZWJ in Persian, Devanagari, and emoji sequences are clean.

The 16 v0.4 false positives were those eight warn cases plus eight legitimate joiner samples: `fa-zwnj-mikhaham`, `fa-zwnj-khaneha`, `fa-html`, `hi-zwj-ksha`, `emoji-technologist`, `emoji-family`, `emoji-rainbow-flag`, and `emoji-heart-fire`.

## What is still blocked

These stay `block` on text surfaces:

- Bidi embeddings and overrides U+202A..=U+202E (Trojan Source)
- Zero-width space U+200B
- Word joiner and invisible operators U+2060..=U+2064
- Unbalanced bidi isolates, or balanced isolates with no RTL letters
- ZWJ/ZWNJ next to ASCII letters or digits, at a string edge, or in a consecutive joiner run
- Soft hyphen that is not between two letters
- LRM/RLM that is not adjacent to an RTL letter
- BOM anywhere except the first character

Tool names and other identifier surfaces still treat every watched format character as `block`. Discovery spoofing is a higher-risk surface than a Persian paragraph in a tool result.

## Warn-only contexts

These produce a finding, but they do not replace the response even when `tools_list` or `tools_call` is `block`:

- Soft hyphen between letters (`hyphen\u00ADation`)
- Leading U+FEFF
- LRM/RLM next to Arabic, Hebrew, or other RTL letters
- Balanced U+2066..=U+2069 isolates in a string that also contains RTL letters

Warn-only findings are still written to the audit log as `warn` unless `--observe` is set.

## Security tradeoffs

Contextual allow-lists reduce noise; they also create residual risk. An attacker who can place ZWNJ only between Arabic or Devanagari letters, or ZWJ only inside an emoji sequence, will not trip the joiner rule. ASCII-adjacent joiners, joiner runs, and identifier surfaces remain blocked.

Downgrading soft hyphens, leading BOMs, RTL marks, and balanced RTL isolates to `warn` means `tools_call: block` no longer denies those payloads. Operators who need the v0.4 fail-closed behaviour for a specific tool can set `unicode_check: block` only if they also treat warn-severity hits as unacceptable; today warn-severity hits stay warn even under `block`. Use `unicode_check: off` only for tools whose output is trusted, because that disables Trojan Source detection for that tool.

`unicode_exemptions` skip an entire class, including the attack cases of that class. Exempting `zwnj` also allows `ad\u200Cmin`. Prefer the contextual defaults.

Inspection remains lexical. It does not decode every homoglyph, and it does not understand semantic prompt injection beyond the existing override-phrase list.

## Configuration

Existing policies that omit the new fields keep previous `tools_list` / `tools_call` modes. Unicode inspection still runs only when the parent mode is not `off`.

```yaml
defaults:
  tools_list: warn
  tools_call: block
  unicode_check: inherit          # inherit | off | warn | block
  unicode_exemptions: []          # zwj, zwnj, soft_hyphen, lrm, rlm, isolate, bom, zwsp
tools:
  - name: fetch_page
    action: allow
    unicode_check: warn           # per-tool override
    unicode_exemptions: [soft_hyphen, bom]
  - name: echo
    action: allow
    unicode_check: off            # disables Unicode findings for this tool only
```

Resolution order:

1. If `tools_list` / `tools_call` is `off`, that inspection pass does not run.
2. A tool rule's `unicode_check` wins when set; otherwise `defaults.unicode_check` applies.
3. `inherit` follows the parent `tools_list` or `tools_call` mode.
4. `off` skips Unicode findings and leaves override-phrase, size, pin, and drift checks unchanged.
5. Non-empty tool `unicode_exemptions` replace the default list; an empty list inherits defaults.

`wardgate policy diff` reports `unicode_check` and exemption changes as widened or narrowed.
