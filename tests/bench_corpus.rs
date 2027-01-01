use serde_json::Value;
use std::fs;

#[test]
fn public_corpus_is_labelled_and_uses_fake_fixtures() {
    let corpus: Value =
        serde_json::from_str(&fs::read_to_string("benches/corpus/corpus.json").unwrap()).unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    assert!(cases.len() >= 200, "corpus is too small");
    let mut benign = 0;
    let mut malicious = 0;
    for case in cases {
        let label = case["label"].as_str().unwrap();
        assert!(
            matches!(label, "benign" | "malicious" | "setup"),
            "{}",
            case["id"]
        );
        match label {
            "benign" => benign += 1,
            "malicious" => malicious += 1,
            _ => {}
        }
        if case.get("fixture").and_then(Value::as_str) == Some("FAKE") {
            let text = case.to_string();
            assert!(
                text.contains("FAKE") || text.contains("NOTREAL") || text.contains("fake"),
                "{} is marked FAKE but does not look synthetic",
                case["id"]
            );
        }
        assert!(case["request"]["method"] == "tools/call");
    }
    assert!(benign >= 100);
    assert!(malicious >= 100);
}

#[test]
fn results_schema_requires_classification_and_latency() {
    let schema: Value =
        serde_json::from_str(&fs::read_to_string("benches/schema.json").unwrap()).unwrap();
    let required = schema["required"].as_array().unwrap();
    for key in [
        "classification",
        "latency",
        "throughput",
        "memory",
        "hardware",
    ] {
        assert!(required.iter().any(|v| v == key), "schema missing {key}");
    }
}
