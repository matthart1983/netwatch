use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use super::{BlockList, EgressPolicy, ProcessRule};

// Top-level JSON structure for one OpenSnitch rule file.
// #[derive(...)] asks Rust to automatically generate helper code for these traits:
// - Debug: allows printing the struct with {:?}
// - Clone: lets us make a copy of a value explicitly with .clone()
// - PartialEq, Eq: lets us compare two structs with == (very useful in tests)
// - Serialize: lets `serde_json` convert this Rust struct into JSON text
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenSnitchRule {
    // Unique-ish rule identifier used as part of the filename too.
    pub name: String,
    // Human-readable note explaining where this rule came from.
    // `skip_serializing_if` means: if `description` is empty `""`, omit `"description"` from JSON.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    // Whether OpenSnitch should actively enforce this rule.
    pub enabled: bool,
    // OpenSnitch action: `"allow"` or `"deny"`.
    pub action: String,
    // How long the rule lasts: `"always"` for persistent policy rules.
    pub duration: String,
    // Root condition tree that decides whether a network connection matches this rule.
    pub operator: RuleOperator,
}

// OpenSnitch uses a tree of "operators":
// - Leaf operators check one value (e.g. `type: "simple"`, `operand: "dest.port"`, `data: "443"`).
// - List operators combine multiple child operators (e.g. `type: "list"`, `operand: "list"` or logical grouping).
// Because `RuleOperator` can contain `Vec<RuleOperator>` (a list of itself), it is recursive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleOperator {
    // Rename Rust's `type` field in JSON to `"type"` because `type` is a reserved keyword in Rust!
    #[serde(rename = "type")]
    pub op_type: String,
    // `Option<T>` means "either `Some(value)` or `None`".
    // `skip_serializing_if = "Option::is_none"` keeps JSON clean by omitting `None` fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<Vec<RuleOperator>>,
}

// Holds exported rules plus non-fatal warnings to report to the user (e.g., on stderr).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReport {
    // Each entry is `(file_stem_or_name, OpenSnitchRule)`.
    pub rules: Vec<(String, OpenSnitchRule)>,
    pub warnings: Vec<String>,
}

// Configures how process names map to OpenSnitch `process.path` conditions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportOptions {
    // Maps a NetWatch process name (like `"curl"`) to an exact executable path (like `"/usr/bin/curl"`).
    // `BTreeMap` keeps keys sorted alphabetically, which makes output deterministic.
    pub process_paths: BTreeMap<String, String>,
    // If true and a process is not in `process_paths`, fall back to a regex matching `.*/<escaped_name>$`.
    // If false and a process is missing from `process_paths`, return an error so the user supplies the path.
    pub allow_name_regex: bool,
}

// Fails before generating or writing any rules if the policy contains ASN entries.
// Why? OpenSnitch has no ASN operand; silently skipping an ASN entry could turn an allowlist
// into a much broader rule or drop a block.
pub fn reject_unsupported_asns(policy: &EgressPolicy) -> Result<()> {
    if !policy.block.asn.is_empty() {
        bail!("OpenSnitch export does not support global block.asn entries in V1");
    }
    for (proc_name, rule) in &policy.process {
        if !rule.allow_asn.is_empty() {
            bail!(
                "OpenSnitch export does not support allow_asn for process '{proc_name}' in V1"
            );
        }
        if !rule.block.asn.is_empty() {
            bail!(
                "OpenSnitch export does not support block.asn for process '{proc_name}' in V1"
            );
        }
    }
    Ok(())
}

// Escapes characters that have special meaning in regular expressions (like `.` or `+`).
// For example, `api.example.com` becomes `api\.example\.com` so `.` means a literal dot.
pub fn escape_regex_literal(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

// Converts a NetWatch SNI pattern into an OpenSnitch `dest.host` operator.
// - Leading `*.example.com` becomes a case-insensitive regex `(?i)^(.+\.)?example\.com$`
//   so it matches both subdomains (`a.example.com`) and the apex (`example.com`).
// - Exact hostnames use `type: "simple"` with lowercase normalization.
pub fn sni_to_operator(pattern: &str) -> RuleOperator {
    if let Some(domain) = pattern.strip_prefix("*.") {
        let escaped = escape_regex_literal(domain);
        RuleOperator {
            op_type: "regexp".to_string(),
            operand: Some("dest.host".to_string()),
            data: Some(format!(r"(?i)^(.+\.)?{escaped}$")),
            list: None,
        }
    } else {
        RuleOperator {
            op_type: "simple".to_string(),
            operand: Some("dest.host".to_string()),
            data: Some(pattern.to_ascii_lowercase()),
            list: None,
        }
    }
}

// Converts an IP address or CIDR range into an OpenSnitch operator.
// - Entries containing `/` (like `10.0.0.0/8`) map to `operand: "dest.network"`, `type: "network"`.
// - Single IPs (like `93.184.216.34`) map to `operand: "dest.ip"`, `type: "simple"`.
pub fn ip_or_cidr_to_operator(entry: &str) -> RuleOperator {
    if entry.contains('/') {
        RuleOperator {
            op_type: "network".to_string(),
            operand: Some("dest.network".to_string()),
            data: Some(entry.to_string()),
            list: None,
        }
    } else {
        RuleOperator {
            op_type: "simple".to_string(),
            operand: Some("dest.ip".to_string()),
            data: Some(entry.to_string()),
            list: None,
        }
    }
}

// Converts a single port number into an OpenSnitch `dest.port` simple operator.
pub fn port_to_operator(port: u16) -> RuleOperator {
    RuleOperator {
        op_type: "simple".to_string(),
        operand: Some("dest.port".to_string()),
        data: Some(port.to_string()),
        list: None,
    }
}

// Builds a `process.path` operator for a process rule.
// Returns `Ok((operator, optional_warning))`.
fn build_process_operator(
    proc_name: &str,
    options: &ExportOptions,
) -> Result<(RuleOperator, Option<String>)> {
    if let Some(full_path) = options.process_paths.get(proc_name) {
        let op = RuleOperator {
            op_type: "simple".to_string(),
            operand: Some("process.path".to_string()),
            data: Some(full_path.clone()),
            list: None,
        };
        Ok((op, None))
    } else if options.allow_name_regex {
        let escaped = escape_regex_literal(proc_name);
        let pattern = format!(r".*/{escaped}$");
        let op = RuleOperator {
            op_type: "regexp".to_string(),
            operand: Some("process.path".to_string()),
            data: Some(pattern.clone()),
            list: None,
        };
        let warning = format!(
            "process '{proc_name}' has no explicit path; using regex '{pattern}' which may match any binary with that name"
        );
        Ok((op, Some(warning)))
    } else {
        bail!(
            "missing executable path for process '{proc_name}'; pass --process-path {proc_name}=/path/to/bin or --allow-name-regex"
        );
    }
}

// Helper to wrap multiple conditions into a list operator when there are 2+ items,
// or return the single item directly if there is only 1.
fn combine_list(op_type: &str, mut items: Vec<RuleOperator>) -> Option<RuleOperator> {
    match items.len() {
        0 => None,
        1 => items.pop(),
        _ => Some(RuleOperator {
            op_type: op_type.to_string(),
            operand: Some(op_type.to_string()),
            data: None,
            list: Some(items),
        }),
    }
}

// Builds a `BlockList` operator matching *any* configured block criterion (SNI, IP/CIDR, or port),
// optionally scoped to a process operator.
fn build_block_operator(
    process_op: Option<RuleOperator>,
    block: &BlockList,
) -> Option<RuleOperator> {
    let mut match_any: Vec<RuleOperator> = Vec::new();
    for sni in &block.sni {
        match_any.push(sni_to_operator(sni));
    }
    for ip in &block.ip {
        match_any.push(ip_or_cidr_to_operator(ip));
    }
    for port in &block.ports {
        match_any.push(port_to_operator(*port));
    }

    let dest_or_port = combine_list("list", match_any)?;

    match process_op {
        Some(proc_op) => combine_list("list", vec![proc_op, dest_or_port]),
        None => Some(dest_or_port),
    }
}

// Builds an allow operator for one `ProcessRule`, preserving:
// `process` AND (`allow_ports` if non-empty) AND (`allow_sni` / `allow_ip` if non-empty).
fn build_allow_operator(proc_op: RuleOperator, rule: &ProcessRule) -> Option<RuleOperator> {
    let mut dest_candidates: Vec<RuleOperator> = Vec::new();
    for sni in &rule.allow_sni {
        dest_candidates.push(sni_to_operator(sni));
    }
    for ip in &rule.allow_ip {
        dest_candidates.push(ip_or_cidr_to_operator(ip));
    }

    let has_dest_filter = !dest_candidates.is_empty();
    let has_port_filter = !rule.allow_ports.is_empty();

    // If neither destination nor port is restricted, skip emitting an overly broad allow-all rule.
    if !has_dest_filter && !has_port_filter {
        return None;
    }

    let mut all_conditions = vec![proc_op];

    if let Some(dest_op) = combine_list("list", dest_candidates) {
        all_conditions.push(dest_op);
    }

    if has_port_filter {
        let port_ops: Vec<RuleOperator> = rule.allow_ports.iter().copied().map(port_to_operator).collect();
        if let Some(port_op) = combine_list("list", port_ops) {
            all_conditions.push(port_op);
        }
    }

    combine_list("list", all_conditions)
}

// Makes a safe filesystem filename stem from a rule name (letters, digits, `-`, `_`).
fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

// Translates an `EgressPolicy` into OpenSnitch rules.
// Block rules are emitted first so they take precedence over overlapping allow rules.
pub fn export_policy(policy: &EgressPolicy, options: &ExportOptions) -> Result<ExportReport> {
    reject_unsupported_asns(policy)?;

    let mut rules: Vec<(String, OpenSnitchRule)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // 1. Global block rules first (applies across all processes).
    if let Some(global_block_op) = build_block_operator(None, &policy.block) {
        let name = "netwatch-global-block".to_string();
        rules.push((
            sanitize_filename(&name),
            OpenSnitchRule {
                name,
                description: "Global egress block exported from NetWatch policy".to_string(),
                enabled: true,
                action: "deny".to_string(),
                duration: "always".to_string(),
                operator: global_block_op,
            },
        ));
    }

    // 2. Per-process rules (sorted via BTreeMap for deterministic order).
    let sorted_procs: BTreeMap<&String, &ProcessRule> = policy.process.iter().collect();
    for (proc_name, proc_rule) in sorted_procs {
        let (proc_op, maybe_warn) = build_process_operator(proc_name, options)?;
        if let Some(w) = maybe_warn {
            warnings.push(w);
        }

        // Per-process block rule (emitted before allow rule for precedence).
        if let Some(proc_block_op) = build_block_operator(Some(proc_op.clone()), &proc_rule.block) {
            let name = format!("netwatch-block-{proc_name}");
            rules.push((
                sanitize_filename(&name),
                OpenSnitchRule {
                    name,
                    description: format!("Per-process egress block for '{proc_name}'"),
                    enabled: true,
                    action: "deny".to_string(),
                    duration: "always".to_string(),
                    operator: proc_block_op,
                },
            ));
        }

        // Per-process allow rule.
        if let Some(proc_allow_op) = build_allow_operator(proc_op, proc_rule) {
            let name = format!("netwatch-allow-{proc_name}");
            rules.push((
                sanitize_filename(&name),
                OpenSnitchRule {
                    name,
                    description: format!("Per-process egress allow for '{proc_name}'"),
                    enabled: true,
                    action: "allow".to_string(),
                    duration: "always".to_string(),
                    operator: proc_allow_op,
                },
            ));
        }
    }

    Ok(ExportReport { rules, warnings })
}

// Writes each exported rule as `<out_dir>/<stem>.json` (creating `out_dir` if needed).
// Returns the list of written file paths.
pub fn write_rules_to_dir(out_dir: &Path, report: &ExportReport) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create output directory '{}'", out_dir.display()))?;

    let mut written = Vec::with_capacity(report.rules.len());
    for (stem, rule) in &report.rules {
        let path = out_dir.join(format!("{stem}.json"));
        let json = serde_json::to_string_pretty(rule)
            .with_context(|| format!("failed to serialize OpenSnitch rule '{}'", rule.name))?;
        fs::write(&path, format!("{json}\n"))
            .with_context(|| format!("failed to write OpenSnitch rule file '{}'", path.display()))?;
        written.push(path);
    }

    Ok(written)
}
#[cfg(test)]
mod tests {
    use super::*;

    // Verifies that *.example.com escapes dots and matches both subdomains and apex.
    #[test]
    fn wildcard_sni_matches_subdomains_and_apex() {
        let op = sni_to_operator("*.example.com");
        assert_eq!(op.op_type, "regexp");
        assert_eq!(op.operand.as_deref(), Some("dest.host"));
        assert_eq!(op.data.as_deref(), Some(r"(?i)^(.+\.)?example\.com$"));
    }

    // Verifies that regex metacharacters in a domain or process name are escaped.
    #[test]
    fn regex_escape_protects_special_chars() {
        assert_eq!(escape_regex_literal("foo.bar+baz[1]"), r"foo\.bar\+baz\[1\]");
    }

    // Verifies single IP vs CIDR classification.
    #[test]
    fn ip_and_cidr_operators_match_expected_types() {
        let ip_op = ip_or_cidr_to_operator("203.0.113.10");
        assert_eq!(ip_op.op_type, "simple");
        assert_eq!(ip_op.operand.as_deref(), Some("dest.ip"));

        let cidr_op = ip_or_cidr_to_operator("203.0.113.0/24");
        assert_eq!(cidr_op.op_type, "network");
        assert_eq!(cidr_op.operand.as_deref(), Some("dest.network"));
    }

    // Verifies ASN entries fail explicitly instead of being silently dropped.
    #[test]
    fn asn_entries_are_rejected() {
        let mut policy = EgressPolicy::default();
        policy.block.asn.push("AS13335".to_string());

        let err = reject_unsupported_asns(&policy).unwrap_err();
        let msg = err.to_string().to_ascii_lowercase();
        assert!(msg.contains("asn"), "unexpected error message: {msg}");
    }

    // Verifies missing process path fails unless --allow-name-regex is enabled,
    // and emits a warning when name-regex fallback is used.
    #[test]
    fn missing_process_path_errors_without_fallback_and_warns_with_fallback() {
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "curl".to_string(),
            ProcessRule {
                allow_ports: vec![443],
                ..Default::default()
            },
        );

        let strict_opts = ExportOptions::default();
        assert!(export_policy(&policy, &strict_opts).is_err());

        let fallback_opts = ExportOptions {
            process_paths: BTreeMap::new(),
            allow_name_regex: true,
        };
        let report = export_policy(&policy, &fallback_opts).unwrap();
        assert_eq!(report.rules.len(), 1);
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("curl"));
    }
}

// Verifies combined destination + port rules and block-before-allow ordering.
    #[test]
    fn combined_port_and_dest_with_overlapping_block_ordering() {
        let mut policy = EgressPolicy::default();
        policy.block.sni.push("blocked.example.com".to_string());

        policy.process.insert(
            "curl".to_string(),
            ProcessRule {
                allow_sni: vec!["blocked.example.com".to_string(), "ok.example.com".to_string()],
                allow_ports: vec![443],
                block: BlockList {
                    ports: vec![8443],
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let mut opts = ExportOptions::default();
        opts.process_paths
            .insert("curl".to_string(), "/usr/bin/curl".to_string());

        let report = export_policy(&policy, &opts).unwrap();
        assert_eq!(report.rules.len(), 3);
        assert_eq!(report.rules[0].1.name, "netwatch-global-block");
        assert_eq!(report.rules[0].1.action, "deny");
        assert_eq!(report.rules[1].1.name, "netwatch-block-curl");
        assert_eq!(report.rules[1].1.action, "deny");
        assert_eq!(report.rules[2].1.name, "netwatch-allow-curl");
        assert_eq!(report.rules[2].1.action, "allow");
    }

    // Verifies process names with regex metacharacters are escaped under --allow-name-regex.
    #[test]
    fn process_name_regex_escapes_metacharacters() {
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "my+app.bin".to_string(),
            ProcessRule {
                allow_ports: vec![443],
                ..Default::default()
            },
        );

        let opts = ExportOptions {
            process_paths: BTreeMap::new(),
            allow_name_regex: true,
        };
        let report = export_policy(&policy, &opts).unwrap();
        let op = &report.rules[0].1.operator;
        let serialized = serde_json::to_string(op).unwrap();
        assert!(
            serialized.contains(r".*/my\\+app\\.bin$"),
            "unexpected serialized operator: {serialized}"
        );
    }