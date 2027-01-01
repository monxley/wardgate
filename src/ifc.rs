use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Confidentiality {
    #[default]
    Public,
    Internal,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Integrity {
    Untrusted,
    #[default]
    Trusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Label {
    pub confidentiality: Confidentiality,
    pub integrity: Integrity,
}

impl Label {
    pub fn join(self, other: Self) -> Self {
        Self {
            confidentiality: self.confidentiality.max(other.confidentiality),
            integrity: self.integrity.min(other.integrity),
        }
    }

    pub fn secret_untrusted(self) -> bool {
        self.confidentiality == Confidentiality::Secret && self.integrity == Integrity::Untrusted
    }
}

pub fn parse_confidentiality(raw: Option<&str>) -> Confidentiality {
    match raw.map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("public") => Confidentiality::Public,
        Some("internal") => Confidentiality::Internal,
        Some("secret") | Some(_) => Confidentiality::Secret,
    }
}

pub fn parse_integrity(raw: Option<&str>) -> Integrity {
    match raw.map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("trusted") => Integrity::Trusted,
        Some("untrusted") | Some(_) => Integrity::Untrusted,
    }
}

/// Tools that can send data out, run a shell, or write state.
/// Override-phrase and loopback detectors deny on these tools and only warn elsewhere.
pub fn sink_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    infer_from_tool(name).1
        || [
            "shell", "exec", "bash", "write", "delete", "unlink", "rename", "chmod",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
}

pub fn infer_from_tool(name: &str) -> (Label, bool) {
    let lower = name.to_ascii_lowercase();
    let sink = [
        "http", "fetch", "webhook", "curl", "upload", "post", "send", "email", "slack",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    let secret = ["secret", "credential", "token", "password", ".env", "ssh"]
        .iter()
        .any(|needle| lower.contains(needle));
    let untrusted = sink
        || ["fetch", "browse", "web", "search", "http"]
            .iter()
            .any(|needle| lower.contains(needle));
    (
        Label {
            confidentiality: if secret {
                Confidentiality::Secret
            } else {
                Confidentiality::Public
            },
            integrity: if untrusted {
                Integrity::Untrusted
            } else {
                Integrity::Trusted
            },
        },
        sink,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_and_untrusted_join() {
        let secret = Label {
            confidentiality: Confidentiality::Secret,
            integrity: Integrity::Trusted,
        };
        let untrusted = Label {
            confidentiality: Confidentiality::Public,
            integrity: Integrity::Untrusted,
        };
        let joined = secret.join(untrusted);
        assert!(joined.secret_untrusted());
        assert!(infer_from_tool("http_fetch").1);
        assert_eq!(
            infer_from_tool("read_secret").0.confidentiality,
            Confidentiality::Secret
        );
    }

    #[test]
    fn unknown_labels_fail_closed() {
        assert_eq!(parse_confidentiality(None), Confidentiality::Public);
        assert_eq!(
            parse_confidentiality(Some("public")),
            Confidentiality::Public
        );
        assert_eq!(
            parse_confidentiality(Some("secrete")),
            Confidentiality::Secret
        );
        assert_eq!(parse_integrity(None), Integrity::Trusted);
        assert_eq!(parse_integrity(Some("trusted")), Integrity::Trusted);
        assert_eq!(parse_integrity(Some("untrustworthy")), Integrity::Untrusted);
    }
}
