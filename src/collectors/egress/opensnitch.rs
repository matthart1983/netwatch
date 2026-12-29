use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use super::{BlockList, EgressPolicy, ProcessRule};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenSnitchRule {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub enabled: bool,
    pub action: String,
    pub duration: String,
    pub operator: RuleOperator,
}

// OpenSnitch evaluates `list` operators as logical AND across all child entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleOperator {
    #[serde(rename = "type")]
    pub op_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<Vec<RuleOperator>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReport {
    pub rules: Vec<(String, OpenSnitchRule)>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportOptions {
    pub process_paths: BTreeMap<String, String>,
    pub allow_name_regex: bool,
}

// Fail before writing output if ASN entries are present; dropping them could widen
// allowlists or remove blocks because OpenSnitch has no ASN operand.
pub fn reject_unsupported_asns(policy: &EgressPolicy) -> Result<()> {
    if !policy.block.asn.is_empty() {
        bail!("OpenSnitch export does not support global block.asn entries in V1");
    }
    for (proc_name, rule) in &policy.process {
        if !rule.allow_asn.is_empty() {
            bail!("OpenSnitch export does not support allow_asn for process '{proc_name}' in V1");
        }
        if !rule.block.asn.is_empty() {
            bail!("OpenSnitch export does not support block.asn for process '{proc_name}' in V1");
        }
    }
    Ok(())
}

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

// Wildcard prefixes like `*.example.com` match subdomains and the apex case-insensitively.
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

pub fn port_to_operator(port: u16) -> RuleOperator {
    RuleOperator {
        op_type: "simple".to_string(),
        operand: Some("dest.port".to_string()),
        data: Some(port.to_string()),
        list: None,
    }
}

// Multiple allowed ports collapse into a single `dest.port` regex (`^(80|443)$`)
// so they compose cleanly inside an AND `list` operator.
fn ports_to_operator(ports: &[u16]) -> Option<RuleOperator> {
    match ports.len() {
        0 => None,
        1 => Some(port_to_operator(ports[0])),
        _ => {
            let joined = ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("|");
            Some(RuleOperator {
                op_type: "regexp".to_string(),
                operand: Some("dest.port".to_string()),
                data: Some(format!("^({joined})$")),
                list: None,
            })
        }
    }
}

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

fn and_operator(mut items: Vec<RuleOperator>) -> Option<RuleOperator> {
    match items.len() {
        0 => None,
        1 => items.pop(),
        _ => Some(RuleOperator {
            op_type: "list".to_string(),
            operand: Some("list".to_string()),
            data: None,
            list: Some(items),
        }),
    }
}

// Emit one operator per block alternative because OpenSnitch `list` is logical AND.
fn block_entry_operators(
    process_op: Option<&RuleOperator>,
    block: &BlockList,
) -> Vec<RuleOperator> {
    let mut entries: Vec<RuleOperator> = Vec::new();

    for sni in &block.sni {
        entries.push(sni_to_operator(sni));
    }
    for ip in &block.ip {
        entries.push(ip_or_cidr_to_operator(ip));
    }
    for port in &block.ports {
        entries.push(port_to_operator(*port));
    }

    match process_op {
        Some(proc_op) => entries
            .into_iter()
            .filter_map(|entry_op| and_operator(vec![proc_op.clone(), entry_op]))
            .collect(),
        None => entries,
    }
}

// Emit one allow operator per destination combined with process and optional port filter.
// If no allow filters are set, emit a process-only allow rule so empty allow lists stay
// unrestricted under OpenSnitch default-deny.
fn build_allow_operators(proc_op: &RuleOperator, rule: &ProcessRule) -> Vec<RuleOperator> {
    let mut dest_ops: Vec<RuleOperator> = Vec::new();
    for sni in &rule.allow_sni {
        dest_ops.push(sni_to_operator(sni));
    }
    for ip in &rule.allow_ip {
        dest_ops.push(ip_or_cidr_to_operator(ip));
    }

    let port_op = ports_to_operator(&rule.allow_ports);

    if dest_ops.is_empty() {
        let mut conds = vec![proc_op.clone()];
        if let Some(p) = port_op {
            conds.push(p);
        }
        return and_operator(conds).into_iter().collect();
    }

    dest_ops
        .into_iter()
        .filter_map(|dest_op| {
            let mut conds = vec![proc_op.clone(), dest_op];
            if let Some(ref p) = port_op {
                conds.push(p.clone());
            }
            and_operator(conds)
        })
        .collect()
}

// Escapes rather than replaces, so two process names never share a file: `a.b` and `a_b`
// are different rules, and one overwriting the other would drop a block.
fn sanitize_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// OpenSnitch sorts rules by name and evaluates matching deny rules ahead of allow rules.
pub fn export_policy(policy: &EgressPolicy, options: &ExportOptions) -> Result<ExportReport> {
    reject_unsupported_asns(policy)?;

    let mut rules: Vec<(String, OpenSnitchRule)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    for (proc_name, path) in &options.process_paths {
        if !policy.process.contains_key(proc_name) {
            warnings.push(format!(
                "--process-path '{proc_name}={path}' does not match any process in policy"
            ));
        }
    }

    for (idx, global_block_op) in block_entry_operators(None, &policy.block)
        .into_iter()
        .enumerate()
    {
        let name = format!("netwatch-global-block-{idx}");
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

    let sorted_procs: BTreeMap<&String, &ProcessRule> = policy.process.iter().collect();
    for (proc_name, proc_rule) in sorted_procs {
        let (proc_op, maybe_warn) = build_process_operator(proc_name, options)?;
        if let Some(w) = maybe_warn {
            warnings.push(w);
        }

        for (idx, proc_block_op) in block_entry_operators(Some(&proc_op), &proc_rule.block)
            .into_iter()
            .enumerate()
        {
            let name = format!("netwatch-block-{proc_name}-{idx}");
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

        for (idx, proc_allow_op) in build_allow_operators(&proc_op, proc_rule)
            .into_iter()
            .enumerate()
        {
            let name = format!("netwatch-allow-{proc_name}-{idx}");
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

// Writes current rules and removes stale `netwatch-*.json` files left over in `out_dir`.
pub fn write_rules_to_dir(out_dir: &Path, report: &ExportReport) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create output directory '{}'", out_dir.display()))?;

    let mut written = Vec::with_capacity(report.rules.len());
    let mut expected_files: HashSet<String> = HashSet::with_capacity(report.rules.len());

    for (stem, rule) in &report.rules {
        let filename = format!("{stem}.json");
        expected_files.insert(filename.clone());
        let path = out_dir.join(&filename);
        let json = serde_json::to_string_pretty(rule)
            .with_context(|| format!("failed to serialize OpenSnitch rule '{}'", rule.name))?;
        fs::write(&path, format!("{json}\n")).with_context(|| {
            format!("failed to write OpenSnitch rule file '{}'", path.display())
        })?;
        written.push(path);
    }

    for entry in fs::read_dir(out_dir)
        .with_context(|| format!("failed to read output directory '{}'", out_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if filename.starts_with("netwatch-")
            && filename.ends_with(".json")
            && !expected_files.contains(filename)
        {
            fs::remove_file(&path).with_context(|| {
                format!("failed to remove stale rule file '{}'", path.display())
            })?;
        }
    }

    Ok(written)
}
// Executes `netwatch egress export-opensnitch` before logging starts, so policy
// load errors, unknown-key warnings, and caveats are printed directly to stderr.
pub fn command(args: &[String]) -> Result<()> {
    let opts = crate::cli::parse_egress_export_opensnitch(args)?;

    let policy_path = match opts.policy {
        Some(path) => path,
        None => super::default_policy_path()
            .ok_or_else(|| anyhow::anyhow!("could not determine default egress policy path"))?,
    };

    let Some(policy) = super::load_policy_file(&policy_path) else {
        if policy_path.exists() {
            bail!(
                "egress policy found at {} but could not be loaded (check permissions/mode such as 0644 or TOML syntax)",
                policy_path.display()
            );
        }
        bail!("no egress policy found at {}", policy_path.display());
    };

    if !policy.load_warnings.is_empty() {
        for warning in &policy.load_warnings {
            eprintln!("policy warning: {warning}");
        }
        bail!(
            "refusing to export OpenSnitch rules while {} policy load warning(s) exist",
            policy.load_warnings.len()
        );
    }

    let export_opts = ExportOptions {
        process_paths: opts.process_paths.into_iter().collect(),
        allow_name_regex: opts.allow_name_regex,
    };
    let report = export_policy(&policy, &export_opts)?;

    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }

    eprintln!(
        "note: these rules assume OpenSnitch denies by default, which also stops programs and DNS lookups that no rule allows; hostname rules match the name OpenSnitch saw in DNS, not TLS SNI"
    );

    if opts.dry_run {
        for (stem, rule) in &report.rules {
            let json = serde_json::to_string_pretty(rule)?;
            println!("--- {stem}.json ---\n{json}");
        }
        eprintln!(
            "dry-run: {} OpenSnitch rule(s) prepared (not written)",
            report.rules.len()
        );
    } else {
        let out_dir = opts
            .out
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("export-opensnitch requires --out <DIR>"))?;
        let written = write_rules_to_dir(out_dir, &report)?;
        eprintln!(
            "wrote {} OpenSnitch rule(s) to {} (stale netwatch-*.json files removed)",
            written.len(),
            out_dir.display()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_sni_matches_subdomains_and_apex() {
        let op = sni_to_operator("*.example.com");
        assert_eq!(op.op_type, "regexp");
        assert_eq!(op.operand.as_deref(), Some("dest.host"));
        assert_eq!(op.data.as_deref(), Some(r"(?i)^(.+\.)?example\.com$"));
        assert!(op.list.is_none());
    }

    #[test]
    fn regex_escape_protects_special_chars() {
        assert_eq!(
            escape_regex_literal("foo.bar+baz[1]"),
            r"foo\.bar\+baz\[1\]"
        );
    }

    #[test]
    fn ip_and_cidr_operators_match_expected_types() {
        let ip_op = ip_or_cidr_to_operator("203.0.113.10");
        assert_eq!(ip_op.op_type, "simple");
        assert_eq!(ip_op.operand.as_deref(), Some("dest.ip"));
        assert_eq!(ip_op.data.as_deref(), Some("203.0.113.10"));

        let cidr_op = ip_or_cidr_to_operator("203.0.113.0/24");
        assert_eq!(cidr_op.op_type, "network");
        assert_eq!(cidr_op.operand.as_deref(), Some("dest.network"));
        assert_eq!(cidr_op.data.as_deref(), Some("203.0.113.0/24"));
    }

    #[test]
    fn multi_entry_blocks_emit_separate_deny_rules() {
        let mut policy = EgressPolicy::default();
        policy.block.sni = vec!["evil.example".to_string(), "tracker.example".to_string()];
        policy.block.ports = vec![23];

        let report = export_policy(&policy, &ExportOptions::default()).unwrap();
        assert_eq!(report.rules.len(), 3);

        for (_, rule) in &report.rules {
            assert_eq!(rule.action, "deny");
        }

        assert_eq!(
            report.rules[0].1.operator,
            RuleOperator {
                op_type: "simple".to_string(),
                operand: Some("dest.host".to_string()),
                data: Some("evil.example".to_string()),
                list: None,
            }
        );
        assert_eq!(
            report.rules[1].1.operator,
            RuleOperator {
                op_type: "simple".to_string(),
                operand: Some("dest.host".to_string()),
                data: Some("tracker.example".to_string()),
                list: None,
            }
        );
        assert_eq!(
            report.rules[2].1.operator,
            RuleOperator {
                op_type: "simple".to_string(),
                operand: Some("dest.port".to_string()),
                data: Some("23".to_string()),
                list: None,
            }
        );
    }

    #[test]
    fn multi_destination_and_port_allows_emit_one_rule_per_destination() {
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "cargo".to_string(),
            ProcessRule {
                allow_sni: vec!["api.github.com".to_string(), "*.crates.io".to_string()],
                allow_ip: vec!["93.184.216.34".to_string()],
                allow_ports: vec![80, 443],
                ..Default::default()
            },
        );

        let mut opts = ExportOptions::default();
        opts.process_paths
            .insert("cargo".to_string(), "/usr/bin/cargo".to_string());

        let report = export_policy(&policy, &opts).unwrap();
        assert_eq!(report.rules.len(), 3);

        let expected_proc = RuleOperator {
            op_type: "simple".to_string(),
            operand: Some("process.path".to_string()),
            data: Some("/usr/bin/cargo".to_string()),
            list: None,
        };
        let expected_ports = RuleOperator {
            op_type: "regexp".to_string(),
            operand: Some("dest.port".to_string()),
            data: Some("^(80|443)$".to_string()),
            list: None,
        };

        assert_eq!(report.rules[0].1.action, "allow");
        assert_eq!(
            report.rules[0].1.operator,
            RuleOperator {
                op_type: "list".to_string(),
                operand: Some("list".to_string()),
                data: None,
                list: Some(vec![
                    expected_proc.clone(),
                    RuleOperator {
                        op_type: "simple".to_string(),
                        operand: Some("dest.host".to_string()),
                        data: Some("api.github.com".to_string()),
                        list: None,
                    },
                    expected_ports.clone(),
                ]),
            }
        );

        assert_eq!(
            report.rules[1].1.operator,
            RuleOperator {
                op_type: "list".to_string(),
                operand: Some("list".to_string()),
                data: None,
                list: Some(vec![
                    expected_proc.clone(),
                    RuleOperator {
                        op_type: "regexp".to_string(),
                        operand: Some("dest.host".to_string()),
                        data: Some(r"(?i)^(.+\.)?crates\.io$".to_string()),
                        list: None,
                    },
                    expected_ports.clone(),
                ]),
            }
        );

        assert_eq!(
            report.rules[2].1.operator,
            RuleOperator {
                op_type: "list".to_string(),
                operand: Some("list".to_string()),
                data: None,
                list: Some(vec![
                    expected_proc,
                    RuleOperator {
                        op_type: "simple".to_string(),
                        operand: Some("dest.ip".to_string()),
                        data: Some("93.184.216.34".to_string()),
                        list: None,
                    },
                    expected_ports,
                ]),
            }
        );
    }

    #[test]
    fn process_with_only_block_emits_process_only_allow_rule() {
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "firefox".to_string(),
            ProcessRule {
                block: BlockList {
                    sni: vec!["tracker.example".to_string()],
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let mut opts = ExportOptions::default();
        opts.process_paths
            .insert("firefox".to_string(), "/usr/bin/firefox".to_string());

        let report = export_policy(&policy, &opts).unwrap();
        assert_eq!(report.rules.len(), 2);

        let proc_op = RuleOperator {
            op_type: "simple".to_string(),
            operand: Some("process.path".to_string()),
            data: Some("/usr/bin/firefox".to_string()),
            list: None,
        };

        assert_eq!(report.rules[0].1.action, "deny");
        assert_eq!(
            report.rules[0].1.operator,
            RuleOperator {
                op_type: "list".to_string(),
                operand: Some("list".to_string()),
                data: None,
                list: Some(vec![
                    proc_op.clone(),
                    RuleOperator {
                        op_type: "simple".to_string(),
                        operand: Some("dest.host".to_string()),
                        data: Some("tracker.example".to_string()),
                        list: None,
                    },
                ]),
            }
        );

        assert_eq!(report.rules[1].1.action, "allow");
        assert_eq!(report.rules[1].1.operator, proc_op);
    }

    #[test]
    fn empty_policy_emits_no_rules() {
        let policy = EgressPolicy::default();
        let report = export_policy(&policy, &ExportOptions::default()).unwrap();
        assert!(report.rules.is_empty());
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn asn_entries_are_rejected() {
        let mut policy = EgressPolicy::default();
        policy.block.asn.push("AS13335".to_string());
        assert!(reject_unsupported_asns(&policy).is_err());

        let mut proc_allow_asn = EgressPolicy::default();
        proc_allow_asn.process.insert(
            "curl".to_string(),
            ProcessRule {
                allow_asn: vec!["AS13335".to_string()],
                ..Default::default()
            },
        );
        assert!(reject_unsupported_asns(&proc_allow_asn).is_err());

        let mut proc_block_asn = EgressPolicy::default();
        proc_block_asn.process.insert(
            "curl".to_string(),
            ProcessRule {
                block: BlockList {
                    asn: vec!["AS13335".to_string()],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        assert!(reject_unsupported_asns(&proc_block_asn).is_err());
    }

    #[test]
    fn missing_process_path_errors_without_fallback_and_warns_with_fallback() {
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "my+app.bin".to_string(),
            ProcessRule {
                allow_ports: vec![443],
                ..Default::default()
            },
        );

        assert!(export_policy(&policy, &ExportOptions::default()).is_err());

        let fallback_opts = ExportOptions {
            process_paths: BTreeMap::new(),
            allow_name_regex: true,
        };
        let report = export_policy(&policy, &fallback_opts).unwrap();
        assert_eq!(report.rules.len(), 1);
        assert_eq!(report.warnings.len(), 1);
        assert_eq!(
            report.rules[0].1.operator,
            RuleOperator {
                op_type: "list".to_string(),
                operand: Some("list".to_string()),
                data: None,
                list: Some(vec![
                    RuleOperator {
                        op_type: "regexp".to_string(),
                        operand: Some("process.path".to_string()),
                        data: Some(r".*/my\+app\.bin$".to_string()),
                        list: None,
                    },
                    RuleOperator {
                        op_type: "simple".to_string(),
                        operand: Some("dest.port".to_string()),
                        data: Some("443".to_string()),
                        list: None,
                    },
                ]),
            }
        );
    }

    #[test]
    fn unused_process_path_emits_warning() {
        let policy = EgressPolicy::default();
        let mut opts = ExportOptions::default();
        opts.process_paths
            .insert("typo-proc".to_string(), "/usr/bin/curl".to_string());

        let report = export_policy(&policy, &opts).unwrap();
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("typo-proc"));
    }

    #[test]
    fn similar_process_names_get_their_own_files() {
        let mut policy = EgressPolicy::default();
        let mut opts = ExportOptions::default();
        for name in ["a.b", "a_b", "a b", "a/b", "a%20b", "é"] {
            policy.process.insert(
                name.to_string(),
                ProcessRule {
                    allow_ports: vec![443],
                    ..Default::default()
                },
            );
            opts.process_paths
                .insert(name.to_string(), format!("/opt/{name}"));
        }

        let report = export_policy(&policy, &opts).unwrap();
        let files: HashSet<&String> = report.rules.iter().map(|(stem, _)| stem).collect();
        assert_eq!(files.len(), 6);
        assert!(files.iter().all(|f| !f.contains('/')));
    }

    #[test]
    fn stale_netwatch_rules_are_removed_on_rewrite() {
        let temp_dir =
            std::env::temp_dir().join(format!("netwatch-opensnitch-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let stale_path = temp_dir.join("netwatch-allow-removed-0.json");
        let unrelated_path = temp_dir.join("custom-user-rule.json");
        fs::write(&stale_path, "{}\n").unwrap();
        fs::write(&unrelated_path, "{}\n").unwrap();

        let mut policy = EgressPolicy::default();
        policy.block.ports = vec![23];
        let report = export_policy(&policy, &ExportOptions::default()).unwrap();

        write_rules_to_dir(&temp_dir, &report).unwrap();

        assert!(!stale_path.exists());
        assert!(unrelated_path.exists());
        assert!(temp_dir.join("netwatch-global-block-0.json").exists());

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
