use std::{fs, path::Path};
use wardgate::inspect::sanitize::contains_forbidden_unicode;
use wardgate::profiles::{lint_external, load_file, CatalogProfile, Tier};

fn catalog_files() -> Vec<std::path::PathBuf> {
    let dir = Path::new("profiles/catalog");
    let mut out = Vec::new();
    if !dir.exists() {
        return out;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("yaml") {
            out.push(path);
        }
    }
    out
}

#[test]
fn catalog_profiles_are_opt_in_and_strict() {
    let files = catalog_files();
    assert!(!files.is_empty(), "expected profiles/catalog/*.yaml");
    for path in files {
        let yaml = fs::read_to_string(&path).unwrap();
        assert!(
            !contains_forbidden_unicode(&yaml),
            "{} contains invisible or bidi Unicode",
            path.display()
        );
        for forbidden in ["command:", "args:", "env:", "url:", "webhook:", "script:"] {
            for line in yaml.lines() {
                let trimmed = line.trim_start();
                if trimmed.starts_with('#') {
                    continue;
                }
                assert!(
                    !trimmed.starts_with(forbidden),
                    "{} contains forbidden key {forbidden}",
                    path.display()
                );
            }
        }
        let profile = load_file(&path).unwrap_or_else(|e| panic!("{}: {e:#}", path.display()));
        assert!(profile.opt_in, "{} must set opt_in: true", path.display());
        if profile.tier == Tier::External {
            lint_external(&profile.policy).unwrap();
            assert_eq!(
                profile.policy.defaults.action,
                wardgate::policy::Action::Deny
            );
            for rule in &profile.policy.tools {
                assert!(
                    !rule.name.contains('*'),
                    "{} external allow cannot use wildcard",
                    rule.name
                );
                if rule.action == wardgate::policy::Action::Allow {
                    let lower = rule.name.to_ascii_lowercase();
                    for banned in [
                        "remote",
                        "direct-command",
                        "exec",
                        "shell",
                        "http",
                        "fetch",
                        "webhook",
                    ] {
                        assert!(
                            !lower.contains(banned),
                            "external profile allows dangerous tool {}",
                            rule.name
                        );
                    }
                }
            }
        }
        let _: CatalogProfile = profile;
    }
}

#[test]
fn external_must_deny_fixtures() {
    let bad = r#"
id: bad
tier: external
opt_in: true
policy:
  version: 1
  defaults: {action: allow}
  tools:
    - {name: "*", action: allow}
"#;
    assert!(wardgate::profiles::load_yaml(bad).is_err());
    let shell = r#"
id: shellish
tier: external
opt_in: true
policy:
  version: 1
  defaults: {action: deny}
  tools:
    - {name: shell_exec, action: allow}
"#;
    assert!(wardgate::profiles::load_yaml(shell).is_err());
}
