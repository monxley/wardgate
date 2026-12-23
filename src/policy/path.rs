use super::engine::normalize_path;
use std::path::{Path, PathBuf};

/// Lexical normalization plus symlink confinement for absolute paths.
///
/// Residual boundaries:
/// - Checks are advisory. The child can still race a rename or symlink swap
///   after authorization (TOCTOU). Landlock remains the enforcement point.
/// - Relative paths are rejected when path constraints apply; the gateway
///   working directory may differ from the child.
/// - Non-existent write targets resolve the longest existing prefix, then
///   append the missing suffix. A later-created symlink on that suffix is
///   not visible at check time.
/// - Bind mounts, `/proc` magic links and namespace changes are out of scope.
pub fn confine_path(path: &str) -> Option<String> {
    let lexical = normalize_path(path)?;
    if !lexical.starts_with('/') {
        return None;
    }
    resolve_prefix(Path::new(&lexical)).and_then(|p| p.into_os_string().into_string().ok())
}

fn resolve_prefix(path: &Path) -> Option<PathBuf> {
    let mut missing = Vec::new();
    let mut current = path.to_path_buf();
    while !current.exists() {
        missing.push(current.file_name()?.to_string_lossy().into_owned());
        if !current.pop() {
            return None;
        }
    }
    let mut out = current.canonicalize().ok()?;
    for name in missing.iter().rev() {
        if name == ".." || name == "." || name.is_empty() {
            return None;
        }
        out.push(name);
    }
    Some(out)
}

const PATH_KEYS: &[&str] = &[
    "path",
    "file",
    "filepath",
    "file_path",
    "filename",
    "target",
    "dest",
    "destination",
    "src",
    "source",
    "dst",
    "directory",
    "dir",
    "from",
    "to",
];

pub fn looks_like_path_key(key: &str) -> bool {
    PATH_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

pub fn collect_paths(args: &serde_json::Value, file_uri: Option<String>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(path) = file_uri {
        out.push(path);
    }
    collect(args, &mut out);
    out
}

fn collect(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if let Some(s) = child.as_str() {
                    if looks_like_path_key(key) || s.starts_with('/') {
                        out.push(s.to_owned());
                    }
                } else {
                    collect(child, out);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect(item, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn rejects_relative_and_resolves_missing_suffix() {
        assert!(confine_path("relative/file").is_none());
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let missing = root.join("new/file.txt");
        let confined = confine_path(missing.to_str().unwrap()).unwrap();
        assert_eq!(confined, missing.to_str().unwrap());
    }
    #[cfg(unix)]
    #[test]
    fn follows_symlink_out_of_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let inside = root.join("data");
        fs::create_dir(&inside).unwrap();
        let outside = root.join("secret");
        fs::write(&outside, "nope").unwrap();
        std::os::unix::fs::symlink(&outside, inside.join("link")).unwrap();
        let confined = confine_path(inside.join("link").to_str().unwrap()).unwrap();
        assert_eq!(confined, outside.to_str().unwrap());
    }
}
