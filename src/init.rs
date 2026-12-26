use anyhow::Result;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

pub const PRESETS: &[&str] = &["cursor", "claude-desktop", "filesystem", "github"];

pub fn preset_yaml(name: &str) -> Result<&'static str> {
    Ok(match name {
        "cursor" => CURSOR,
        "claude-desktop" => CLAUDE,
        "filesystem" => FILESYSTEM,
        "github" => GITHUB,
        other => anyhow::bail!(
            "unknown preset {other}; choose one of {}",
            PRESETS.join(", ")
        ),
    })
}

pub fn write_yaml(dir: &Path, yaml: &str, force: bool) -> Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let path = dir.join("policy.yaml");
    write_policy_file(&path, yaml, force)?;
    Ok(path)
}

fn write_policy_file(path: &Path, yaml: &str, force: bool) -> Result<()> {
    if path.try_exists()? && !force {
        anyhow::bail!(
            "{} already exists; re-run with --force to overwrite",
            path.display()
        );
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let mut file = options.open(path)?;
    file.write_all(yaml.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub fn write_policy(dir: &Path, preset: &str, force: bool) -> Result<PathBuf> {
    let yaml = preset_yaml(preset)?;
    write_yaml(dir, yaml, force)
}

pub fn next_steps(preset: &str, policy: &Path) -> String {
    format!(
        "Wrote {} preset to {}\n\
         Next:\n\
         1. Review the policy, especially path and domain allowlists.\n\
         2. Dry-run against a real server:\n\
            wardgate wrap --observe --policy {} -- <mcp-server>\n\
         3. Enforce after the audit log looks right:\n\
            wardgate wrap --policy {} -- <mcp-server>\n\
         4. Optional signed audit:\n\
            wardgate keygen --out-dir keys --origin gateway.local\n",
        preset,
        policy.display(),
        policy.display(),
        policy.display()
    )
}

pub fn list_presets() -> String {
    PRESETS
        .iter()
        .map(|name| format!("  {name}"))
        .collect::<Vec<_>>()
        .join("\n")
}

const CURSOR: &str = r#"version: 1
# Safe starter policy for Cursor MCP servers. Default deny.
defaults:
  action: deny
  max_calls: 500
  max_payload_bytes: 65536
  rate_per_second: 8
  burst: 16
  redact_secrets_in_responses: true
  tools_list: warn
tools:
  - {name: echo, action: allow}
  - name: "read*"
    action: allow
  - name: "list*"
    action: allow
  - name: "search*"
    action: allow
  - {name: shell_exec, action: deny}
  - {name: run_terminal_cmd, action: require_approval}
"#;

const CLAUDE: &str = r#"version: 1
# Safe starter policy for Claude Desktop MCP servers. Default deny.
defaults:
  action: deny
  max_calls: 500
  max_payload_bytes: 65536
  rate_per_second: 8
  burst: 16
  redact_secrets_in_responses: true
  tools_list: warn
tools:
  - name: "read*"
    action: allow
  - name: "list*"
    action: allow
  - name: "get*"
    action: allow
  - {name: write_file, action: require_approval}
  - {name: execute, action: deny}
"#;

const FILESYSTEM: &str = r#"version: 1
# Filesystem MCP starter. Adjust the allow roots before use.
defaults:
  action: deny
  max_calls: 1000
  max_payload_bytes: 65536
  redact_secrets_in_responses: true
  tools_list: warn
sandbox:
  read_only: [/srv/data]
  read_write: [/tmp/wardgate]
tools:
  - name: "fs_read*"
    action: allow
    path_allow: ["/srv/data/**"]
    path_deny: ["/srv/data/private", "/srv/data/private/**", "**/.env", "**/.ssh/**"]
  - name: "fs_write*"
    action: require_approval
    path_allow: ["/tmp/wardgate/**"]
    path_deny: ["**/.env", "**/.ssh/**"]
  - name: "fs_list*"
    action: allow
    path_allow: ["/srv/data/**"]
"#;

const GITHUB: &str = r#"version: 1
# GitHub MCP starter. Read operations are allowed; writes need approval.
defaults:
  action: deny
  max_calls: 300
  max_payload_bytes: 65536
  rate_per_second: 4
  burst: 8
  redact_secrets_in_responses: true
  tools_list: warn
tools:
  - {name: get_file_contents, action: allow}
  - {name: search_code, action: allow}
  - {name: list_issues, action: allow}
  - {name: get_issue, action: allow}
  - {name: list_pull_requests, action: allow}
  - {name: create_issue, action: require_approval}
  - {name: create_pull_request, action: require_approval}
  - {name: push_files, action: deny}
  - {name: delete_file, action: deny}
"#;
