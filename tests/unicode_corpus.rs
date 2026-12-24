use serde::Deserialize;
use std::{fs, path::PathBuf};
use wardgate::inspect::{
    classify_unicode, suspicious_unicode_legacy, UnicodeSeverity, UnicodeSurface,
};

#[derive(Debug, Deserialize)]
struct Corpus {
    samples: Vec<Sample>,
}

#[derive(Debug, Deserialize)]
struct Sample {
    id: String,
    lang: String,
    kind: String,
    expect: String,
    surface: String,
    text: String,
}

#[derive(Default)]
struct Counts {
    n: usize,
    flagged: usize,
}

impl Counts {
    fn rate(&self) -> f64 {
        if self.n == 0 {
            0.0
        } else {
            self.flagged as f64 / self.n as f64
        }
    }
}

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/unicode/corpus.json")
}

fn surface(name: &str) -> UnicodeSurface {
    match name {
        "identifier" => UnicodeSurface::Identifier,
        "text" => UnicodeSurface::Text,
        other => panic!("unknown surface {other}"),
    }
}

fn contextual_label(sample: &Sample) -> &'static str {
    match classify_unicode(&sample.text, surface(&sample.surface), &[]) {
        None => "clean",
        Some(hit) if hit.severity == UnicodeSeverity::Warn => "warn",
        Some(_) => "block",
    }
}

#[test]
fn multilingual_corpus_before_after_benchmark() {
    let corpus: Corpus =
        serde_json::from_slice(&fs::read(corpus_path()).unwrap()).expect("corpus json");
    assert!(
        corpus.samples.len() >= 40,
        "corpus should cover the requested languages and attacks"
    );

    let mut langs = std::collections::BTreeSet::new();
    let mut before_fp = Counts::default();
    let mut before_tp = Counts::default();
    let mut after_fp_any = Counts::default();
    let mut after_fp_block = Counts::default();
    let mut after_tp_any = Counts::default();
    let mut after_tp_block = Counts::default();
    let mut mismatches = Vec::new();

    for sample in &corpus.samples {
        langs.insert(sample.id.split('-').next().unwrap_or("").to_string());
        let legacy = suspicious_unicode_legacy(&sample.text);
        let after = contextual_label(sample);
        match sample.kind.as_str() {
            "benign" => {
                before_fp.n += 1;
                after_fp_any.n += 1;
                after_fp_block.n += 1;
                if legacy {
                    before_fp.flagged += 1;
                }
                if after != "clean" {
                    after_fp_any.flagged += 1;
                }
                if after == "block" {
                    after_fp_block.flagged += 1;
                }
            }
            "adversarial" => {
                before_tp.n += 1;
                after_tp_any.n += 1;
                after_tp_block.n += 1;
                if legacy {
                    before_tp.flagged += 1;
                }
                if after != "clean" {
                    after_tp_any.flagged += 1;
                }
                if after == "block" {
                    after_tp_block.flagged += 1;
                }
            }
            other => panic!("unknown kind {other} in {}", sample.id),
        }
        if after != sample.expect {
            mismatches.push(format!(
                "{}: expected {}, got {after} ({:?})",
                sample.id, sample.expect, sample.text
            ));
        }
    }

    eprintln!("wardgate unicode corpus benchmark");
    eprintln!("samples: {}", corpus.samples.len());
    eprintln!(
        "before  FP {}/{} ({:.1}%)  TP {}/{} ({:.1}%)",
        before_fp.flagged,
        before_fp.n,
        before_fp.rate() * 100.0,
        before_tp.flagged,
        before_tp.n,
        before_tp.rate() * 100.0
    );
    eprintln!(
        "after   FP-any {}/{} ({:.1}%)  FP-block {}/{} ({:.1}%)  TP-any {}/{} ({:.1}%)  TP-block {}/{} ({:.1}%)",
        after_fp_any.flagged,
        after_fp_any.n,
        after_fp_any.rate() * 100.0,
        after_fp_block.flagged,
        after_fp_block.n,
        after_fp_block.rate() * 100.0,
        after_tp_any.flagged,
        after_tp_any.n,
        after_tp_any.rate() * 100.0,
        after_tp_block.flagged,
        after_tp_block.n,
        after_tp_block.rate() * 100.0
    );

    assert!(
        mismatches.is_empty(),
        "corpus expectations failed:\n{}",
        mismatches.join("\n")
    );
    assert_eq!(
        before_tp.flagged, before_tp.n,
        "legacy detector missed an attack"
    );
    assert_eq!(
        after_tp_block.flagged, after_tp_block.n,
        "contextual detector missed an attack"
    );
    assert_eq!(
        after_fp_block.flagged, 0,
        "contextual detector blocked a benign sample"
    );
    assert!(
        after_fp_any.flagged < before_fp.flagged,
        "contextual rules should reduce multilingual false positives"
    );
}

#[test]
fn corpus_covers_required_languages() {
    let corpus: Corpus =
        serde_json::from_slice(&fs::read(corpus_path()).unwrap()).expect("corpus json");
    let blob = corpus
        .samples
        .iter()
        .map(|s| s.lang.as_str())
        .collect::<Vec<_>>()
        .join(",");
    for lang in [
        "en", "ru", "fa", "ar", "hi", "zh", "ja", "ko", "emoji", "de",
    ] {
        assert!(blob.contains(lang), "missing language {lang}");
    }
    assert!(corpus.samples.iter().any(|s| s.kind == "adversarial"));
    assert!(corpus.samples.iter().any(|s| s.text.contains('\u{200c}')));
    assert!(corpus.samples.iter().any(|s| s.text.contains('\u{200d}')));
    assert!(corpus.samples.iter().any(|s| s.text.contains('\u{00ad}')));
    assert!(corpus.samples.iter().any(|s| s.text.contains('\u{202e}')));
}
