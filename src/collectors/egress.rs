//! Observe-mode egress profiling (Horizon 3, phase 0).
//!
//! Builds per-process profiles of *what each program talks to* by joining
//! three signals that otherwise live apart:
//!   - the process name + remote endpoint (from the connection table),
//!   - the destination hostname (TLS/QUIC SNI from the ClientHello, or the
//!     cleartext HTTP `Host`), and
//!   - the destination's autonomous-system org (from the geo/ASN database).
//!
//! This is the learned baseline the egress policy linter is authored from
//! ("observe → promote → warn on drift"). It is **observe only** — it
//! records what egress looks like, it never blocks. SNI is cleartext in the
//! ClientHello, so meaningful profiles form on the vast majority of traffic
//! with no decryption and no keylog.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::connections::Connection;
use super::geo::{is_private_ip, GeoCache};
use crate::dpi::AppProtocol;

mod policy;
pub mod opensnitch;


// Re-exported so `collectors::egress::EgressPolicy` (and friends) keep
// resolving for every existing caller — the split is an internal
// reorganisation, not an API change.
use policy::write_owner_only;
pub use policy::{
    default_policy_path, default_policy_warnings, load_policy_file, merge_rules_into_policy_file,
    remove_rules_from_policy_file, rule_diff, save_policy_file, wildcard_suggestions, AlertMode,
    BlockList, EgressPolicy, ProcessRule,
};
use policy::{ip_matches, sni_matches};

/// Cap on distinct processes profiled. A fork-storm of short-lived
/// process names can't grow the map without bound.
pub(crate) const MAX_PROCESSES: usize = 256;
/// Length at which the kernel truncates a process's `comm`. PKTAP carries
/// `pth_comm[MAXCOMLEN+1]` on macOS and procfs `comm` is `TASK_COMM_LEN-1`
/// on Linux, while `lsof` reports the untruncated name — so the same program
/// arrives under two spellings depending on which attribution source won the
/// tick, and gets two profiles. A name of exactly this length is therefore
/// *suspected* truncation; see `canonical_process`.
#[cfg(target_os = "macos")]
const COMM_TRUNCATE_LEN: usize = 16;
/// FreeBSD's MAXCOMLEN (sys/param.h) is 19, feeding sockstat's COMMAND
/// column (`ki_comm`). Unverified against a live FreeBSD `ps`/`sockstat`.
#[cfg(target_os = "freebsd")]
const COMM_TRUNCATE_LEN: usize = 19;
#[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
const COMM_TRUNCATE_LEN: usize = 15;
/// Samples kept per destination for the inline activity sparkline — one
/// per connection tick, so roughly the last minute at the 1 s default.
pub(crate) const ACTIVITY_SAMPLES: usize = 40;
/// Cap on distinct destinations tracked per process.
const MAX_DESTS_PER_PROCESS: usize = 128;
/// Re-warn at most this often for the same (process, destination, port)
/// policy violation, so a continuously-violating flow doesn't alert-storm.
const VIOLATION_COOLDOWN_SECS: u64 = 300;
/// Persisted destinations not seen for this long are dropped at load time,
/// so the baseline ages out instead of accreting forever.
const STALE_DEST_SECS: u64 = 30 * 24 * 3600;
/// Write the learned baseline to disk at most this often (plus once at quit).
const PERSIST_INTERVAL_SECS: u64 = 60;
/// Under `strict = true`, how many observation ticks (~1 s each) a process
/// must persist before its lack of a rule is reported.
///
/// Set low on purpose. The noise it exists to suppress is a fork storm of
/// short-lived build tooling, each member appearing for a single tick; the
/// thing it must *not* suppress is a burst of exfiltration, which cannot
/// move meaningful volume in under a few seconds. Erring high would trade
/// the feature's whole point for tidiness.
const UNDECLARED_SETTLE_TICKS: u64 = 3;
/// Schema tag stamped on the NDJSON export's `_meta` line. Additive fields do
/// not change it, as with the other stable outputs: it stays v1.1 until a
/// breaking change, which needs 2.0. The managed ingest keys off this.
pub const EGRESS_EXPORT_SCHEMA: &str = "netwatch.egress.v1.1";

/// One observed destination for a process.
#[derive(Clone, Debug)]
pub struct EgressDest {
    /// Destination hostname — TLS/QUIC SNI, or cleartext HTTP `Host`. `None`
    /// when the flow carried no name we could read (e.g. raw-IP traffic).
    pub sni: Option<String>,
    /// Autonomous-system organization of the remote IP (e.g. `Google LLC`),
    /// when the ASN database resolved it.
    pub asn_org: Option<String>,
    pub port: u16,
    /// Most recent remote IP observed for this destination. Always populated
    /// (an SNI/CDN destination fronts many IPs; this is the last one seen).
    /// Shown so a nameless row isn't a useless "(ip)" placeholder, and so the
    /// export carries the concrete endpoint.
    pub last_ip: String,
    /// True when this destination was (ever) reached with an Encrypted
    /// ClientHello — the inner SNI is hidden by design, so a policy miss on
    /// this row may be "name unreadable", not real drift. Sticky once seen.
    pub ech: bool,
    /// True when a flow named this destination with a cleartext HTTP `Host`
    /// rather than a ClientHello, so the export's `proto` must not say `tls`.
    /// Sticky once seen.
    pub http_host: bool,
    /// Wall-clock times, not `Instant`: the evidence a human reviews at
    /// promote time ("known for 3 weeks" vs "showed up 40 seconds ago")
    /// must survive restarts, and the persisted baseline serializes them.
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    /// Connection-ticks: `observe` runs once per ~1 s connection tick and adds
    /// one for each connection to this dest. A single long-lived connection
    /// accrues one per second it stays open, and six connections open for one
    /// tick add six. So it is neither a count of connections nor a time. The UI
    /// renders it as a duration, which holds for one connection at a time;
    /// don't relabel it "hits".
    pub count: u64,
    /// Bytes attributed to this destination, accumulated from the per-tick
    /// rates on the connection table (`rate × elapsed`). Approximate by
    /// construction — the rates are themselves per-tick averages — and only
    /// populated when packet capture is running, since that is what produces
    /// the rates. Zero with no capture, which the UI shows as `—` rather
    /// than a misleading 0 B.
    pub bytes_out: u64,
    pub bytes_in: u64,
    /// Recent outbound bytes, one sample a refresh since it was first seen
    /// this session, zeros included, newest last, for the inline sparkline.
    /// Bounded to `ACTIVITY_SAMPLES`. Deliberately not persisted
    /// — it is a live-session signal, and restoring one would be a lie
    /// about what is happening now.
    pub activity: VecDeque<u64>,
}

/// Identity of a destination within a process profile: the most specific
/// name available (SNI → ASN org → raw IP) paired with the port. Mirrors the
/// roadmap's rule granularity — prefer SNI, fall back to ASN, avoid raw IP.
/// `(label, port)`, where `label` is `sni.or(asn_org).unwrap_or(ip)` at the
/// moment the destination was first seen.
///
/// The label is not a redundant copy of the fields below it — when a
/// destination has neither an SNI nor an ASN, it is the *only* surviving
/// record of the address it was learned from, and both `load_profiles` and
/// the Egress table fall back to it to repair rows whose `last_ip` is blank.
/// Don't "simplify" it away.
type DestKey = (String, u16);

/// How a destination stands against the declared policy.
///
/// The distinction that matters is `Sni`/`Ip` versus `Asn`. A hostname or
/// address match is a statement about *one endpoint*; an autonomous-system
/// match admits everything that AS operates, which for a hyperscaler is
/// effectively unbounded. Collapsing both into a single "ok" is what let a
/// promoted rule quietly allow all of Google Cloud, so they are separate
/// states and render differently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Matched a declared hostname — precise.
    Sni,
    /// Matched a declared IP — precise.
    Ip,
    /// Matched only by autonomous system — broad. Carries the org so the UI
    /// can name what was actually admitted.
    Asn(String),
    /// Encrypted ClientHello: the real name is hidden by design, so this is
    /// "cannot judge", not "bad".
    Ech,
    /// Matched an explicit block entry. Carries the reason (which entry).
    /// Checked before the allowlist, so a blocked destination is never
    /// reported as merely allowed or drifting.
    Blocked(String),
    /// Outside the allowlist.
    Drift,
    /// The process has no rule, so nothing was checked. Distinct from
    /// `NoPolicy` — here the operator has a policy and simply never declared
    /// this program.
    NoRule,
    /// The process has no rule and the policy claims to be complete
    /// (`strict = true`), so the absence *is* the finding. Distinct from
    /// `NoRule`, which is the same fact without the claim: unchecked versus
    /// checked-and-unexpected.
    Undeclared,
    /// No policy loaded at all; observe-only.
    NoPolicy,
}

impl Verdict {
    /// Short glyph + label for the table's verdict column.
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Sni => "\u{2713} sni",
            Verdict::Ip => "\u{2713} ip",
            Verdict::Asn(_) => "~ asn",
            Verdict::Ech => "? ech",
            Verdict::Blocked(_) => "\u{2717} blocked",
            Verdict::Drift => "\u{2717} drift",
            Verdict::NoRule => "\u{2014} no rule",
            Verdict::Undeclared => "\u{2717} undeclared",
            Verdict::NoPolicy => "\u{2014}",
        }
    }
    /// True for states the operator should look at: broad matches and
    /// outright drift. Drives colour and the header tally.
    pub fn is_notable(&self) -> bool {
        matches!(
            self,
            Verdict::Asn(_)
                | Verdict::Blocked(_)
                | Verdict::Drift
                | Verdict::NoRule
                | Verdict::Undeclared
        )
    }
}

/// Per-process egress profile: the set of distinct destinations observed.
#[derive(Clone, Debug)]
pub struct EgressProfile {
    pub process: String,
    pub dests: HashMap<DestKey, EgressDest>,
    pub last_seen: SystemTime,
}

/// One attributed egress flow-summary plus its policy verdict — the unit of
/// the structured export ([`EGRESS_EXPORT_SCHEMA`]). Metadata only; no payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressRecord {
    pub process: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn_org: Option<String>,
    /// Most recent concrete remote IP for this destination.
    pub ip: String,
    pub port: u16,
    /// Coarse L7 class: `tls` when a ClientHello named the destination and no
    /// flow to it has carried a cleartext HTTP `Host`, else `other`. The `Host`
    /// is sticky, so a destination that saw both stays `other`.
    /// Kept coarse on purpose — no payload inspection.
    pub proto: String,
    pub ech: bool,
    /// Unix seconds.
    pub first_seen: u64,
    pub last_seen: u64,
    pub count: u64,
    /// Policy verdict at export time: `ok` | `drift` | `blocked` (matched an
    /// explicit block entry) | `unreadable` (ECH, name hidden) | `unchecked`
    /// (no rule for this process, observe mode) | `undeclared` (no rule, under
    /// a policy declaring itself complete).
    pub verdict: String,
    /// Which dimension admitted an `ok` verdict — `sni` | `ip` | `asn`.
    /// `None` for anything not admitted.
    ///
    /// Additive in schema v1.1. This is the breadth signal: `asn` means the
    /// rule admitted an entire autonomous system, not one endpoint, so a
    /// consumer can distinguish a precise allowlist from a rule that lets
    /// through everything a hyperscaler operates.
    pub matched_by: Option<String>,
    /// Bytes attributed to this destination. Approximate (derived from
    /// per-tick rates) and zero when packet capture isn't running.
    pub bytes_out: u64,
    pub bytes_in: u64,
}

/// A flow that violated a declared egress rule. Surfaced as a warning —
/// the linter never blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    pub process: String,
    /// The destination identity that violated — SNI, ASN org, or IP.
    pub dest: String,
    pub port: u16,
    pub reason: String,
    /// Matched an explicit block entry, rather than missing the allowlist.
    pub blocked: bool,
}

/// A retained violation for on-screen display (the Egress tab shows these,
/// separate from the drained `pending` queue that feeds the alert stream).
#[derive(Clone, Debug)]
pub struct RecentViolation {
    pub process: String,
    pub dest: String,
    pub port: u16,
    pub reason: String,
    pub when: SystemTime,
}

/// How many recent violations to retain for the on-screen warnings panel.
const RECENT_VIOLATIONS_CAP: usize = 100;

/// Accumulates per-process egress profiles across connection refreshes, and
/// (when a policy is loaded) flags flows that drift from the declared rules.
pub struct EgressProfiler {
    profiles: HashMap<String, EgressProfile>,
    /// Declared egress policy, if any. `None` ⇒ pure observe mode.
    policy: Option<EgressPolicy>,
    policy_error: Option<String>,
    policy_revision: Option<String>,
    last_wall: Option<SystemTime>,
    /// Cooldown per violating (process, dest, port) so a steady violation
    /// warns periodically, not every tick. Configurable via
    /// `egress_violation_cooldown_secs` in config.toml.
    violation_cooldown: HashMap<(String, String, u16), Instant>,
    cooldown: Duration,
    /// Newly-detected violations awaiting drain by the caller.
    pending: Vec<Violation>,
    /// Retained recent violations for the on-screen warnings panel (bounded
    /// ring). Distinct from `pending`, which the caller drains each tick.
    recent: std::collections::VecDeque<RecentViolation>,
    /// When `observe` last ran, so byte deltas can be derived from rates.
    last_observe: Option<Instant>,
    /// Cumulative violation count per process (post-cooldown, so it tracks
    /// the alert stream). Bounded: only processes with a declared rule can
    /// violate. Feeds `netwatch_policy_violations_total` on /metrics.
    violation_totals: HashMap<String, u64>,
    /// Last time the baseline was written to disk (rate-limits `maybe_persist`).
    last_persist: Option<Instant>,
}

impl Default for EgressProfiler {
    fn default() -> Self {
        Self {
            profiles: HashMap::new(),
            policy: None,
            policy_error: None,
            policy_revision: None,
            last_wall: None,
            violation_cooldown: HashMap::new(),
            cooldown: Duration::from_secs(VIOLATION_COOLDOWN_SECS),
            pending: Vec::new(),
            recent: std::collections::VecDeque::new(),
            last_observe: None,
            violation_totals: HashMap::new(),
            last_persist: None,
        }
    }
}

impl EgressProfiler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the per-flow re-warn cooldown (config:
    /// `egress_violation_cooldown_secs`; 0 ⇒ warn on every tick).
    pub fn set_violation_cooldown(&mut self, secs: u64) {
        self.cooldown = Duration::from_secs(secs);
    }

    /// Construct and load both the declared policy and the persisted learned
    /// baseline from their default paths, when present. A 20-minute session
    /// isn't a baseline — the profiles carry across restarts.
    pub fn with_default_policy() -> Self {
        let mut profiler = Self::new();
        if let Some(path) = default_policy_path() {
            profiler.reload_policy(&path);
        }
        if let Some(path) = default_profiles_path() {
            profiler.load_profiles(&path);
        }
        profiler
    }

    /// Fold the current connection table into the profiles. Call once per
    /// connection refresh. Only external (non-private) destinations that have
    /// an owning process are recorded — egress to the public internet is the
    /// thing we baseline; LAN/loopback chatter isn't.
    pub fn observe(&mut self, connections: &[Connection], geo: &GeoCache) {
        let now = Instant::now();
        let wall = SystemTime::now();
        self.last_wall = Some(wall);
        // Seconds since the previous observe, used to turn the connection
        // table's per-second rates into a byte delta for this tick. Clamped:
        // a long stall (laptop sleep, a slow lsof) must not credit a
        // destination with minutes of traffic it may not have sent.
        let elapsed = self
            .last_observe
            .map(|t| now.duration_since(t).as_secs_f64().clamp(0.0, 5.0))
            .unwrap_or(0.0);
        self.last_observe = Some(now);
        // One sample a refresh for every destination, whether or not it has a
        // connection now: the graph takes them to be evenly spaced.
        for dest in self
            .profiles
            .values_mut()
            .flat_map(|p| p.dests.values_mut())
        {
            if dest.activity.is_empty() {
                continue;
            }
            dest.activity.push_back(0);
            while dest.activity.len() > ACTIVITY_SAMPLES + crate::app::SPARE_SAMPLES {
                dest.activity.pop_front();
            }
        }
        for conn in connections {
            let Some(process) = conn.process_name.as_deref() else {
                continue;
            };
            if process.is_empty() {
                continue;
            }
            let (Some(ip), Some(port_str)) = crate::app::addr_parts(&conn.remote_addr) else {
                continue;
            };
            // Belt and braces with `addr_parts`, which no longer yields an
            // empty host — but `is_private_ip("")` is false, so an empty IP
            // would otherwise clear every guard here and be recorded as a real
            // destination with no name and no address.
            if ip.is_empty() || is_private_ip(ip) {
                continue;
            }
            let Ok(port) = port_str.parse::<u16>() else {
                continue;
            };

            let sni = dest_hostname(&conn.app_protocol);
            let ech = flow_ech(&conn.app_protocol);
            let http_host = flow_http_host(&conn.app_protocol);
            let asn_org = geo.lookup(ip).map(|g| g.org).filter(|o| !o.is_empty());
            // Rates are present only while packet capture is running, so
            // without it these stay zero and the UI shows "—" rather than a
            // confident 0 B.
            let out = (conn.tx_rate.unwrap_or(0.0) * elapsed).max(0.0) as u64;
            let inb = (conn.rx_rate.unwrap_or(0.0) * elapsed).max(0.0) as u64;
            self.record_observed(
                process,
                ip,
                port,
                sni.clone(),
                asn_org.clone(),
                ech,
                http_host,
                wall,
                out,
                inb,
            );
            self.check_policy(process, ip, port, &sni, &asn_org, ech, now);
        }
        self.evict_processes_if_needed();
        // Drop expired cooldown entries so the map stays bounded.
        let cooldown = self.cooldown;
        self.violation_cooldown
            .retain(|_, &mut t| now.duration_since(t) < cooldown);
    }

    /// Compare one observed flow against the loaded policy.
    ///
    /// By default only processes that *have* a declared rule are checked — an
    /// unlisted process has no rule to violate, so it never warns
    /// (deterministic, low-noise). Under `strict = true` the policy claims to
    /// be complete, so an undeclared process is itself the finding. A new
    /// violation is queued (subject to the per-flow cooldown).
    #[allow(clippy::too_many_arguments)]
    fn check_policy(
        &mut self,
        process: &str,
        ip: &str,
        port: u16,
        sni: &Option<String>,
        asn_org: &Option<String>,
        ech: bool,
        now: Instant,
    ) {
        if self.policy.is_none() {
            return;
        }
        // A policy may be authored against either spelling of a truncated
        // name — the user promoted whichever one the baseline held. Try the
        // observed name first, then its canonical form, so a flow attributed
        // under the truncated `comm` still matches a rule declared under the
        // full name (and vice versa). Computed before borrowing the policy.
        let canonical = self.canonical_process(process);
        // Under strict mode, has this process been around long enough to be
        // worth reporting? Computed before the policy borrow.
        let settled = self.process_is_settled(process);
        let Some(policy) = &self.policy else {
            return;
        };
        let rule = policy
            .process
            .get(process)
            .or_else(|| policy.process.get(canonical.as_ref()));
        let blocked = policy.blocked(rule, sni.as_deref(), asn_org.as_deref(), ip, port);
        let is_blocked = blocked.is_some();
        let mut reason = match (blocked, rule) {
            (Some(r), _) => r,
            // Anything short of an explicit block only alerts when the policy
            // opted in to allowlist alerting.
            (None, _) if policy.alert == AlertMode::Blocked => return,
            (None, Some(rule)) => {
                match rule.violation(sni.as_deref(), asn_org.as_deref(), ip, port) {
                    Some(r) => r,
                    None => return,
                }
            }
            // No rule. In observe mode that is silence by design; in strict
            // mode it is the whole point of the feature.
            (None, None) => {
                if !policy.strict || !settled {
                    return;
                }
                format!("{process} has no rule in the egress policy")
            }
        };
        // An ECH flow's inner SNI is hidden by design — the miss may be
        // "name unreadable", not real drift. Say so in the alert.
        if ech && sni.is_none() {
            reason.push_str(" (ECH — real name encrypted)");
        }
        let dest = sni
            .clone()
            .or_else(|| asn_org.clone())
            .unwrap_or_else(|| ip.to_string());

        let key = (process.to_string(), dest.clone(), port);
        if let Some(&last) = self.violation_cooldown.get(&key) {
            if now.duration_since(last) < self.cooldown {
                return;
            }
        }
        self.violation_cooldown.insert(key, now);
        *self
            .violation_totals
            .entry(process.to_string())
            .or_insert(0) += 1;
        self.pending.push(Violation {
            process: process.to_string(),
            dest: dest.clone(),
            port,
            reason: reason.clone(),
            blocked: is_blocked,
        });
        // Retain for the on-screen warnings panel (bounded ring).
        self.recent.push_front(RecentViolation {
            process: process.to_string(),
            dest,
            port,
            reason,
            when: SystemTime::now(),
        });
        self.recent.truncate(RECENT_VIOLATIONS_CAP);
    }

    /// Whether a process has been observed long enough for strict mode to
    /// report it as undeclared.
    ///
    /// `count` adds one per connection per tick, so the busiest destination
    /// stands in for how long the process has been talking, and several
    /// connections in one tick reach the limit sooner. Because the
    /// baseline persists, a program seen for hours in a previous session is
    /// settled immediately on restart — which is right: it is not new.
    fn process_is_settled(&self, process: &str) -> bool {
        self.profiles
            .get(process)
            .is_some_and(|p| p.dests.values().any(|d| d.count >= UNDECLARED_SETTLE_TICKS))
    }

    /// Recent violations retained for the on-screen warnings panel, newest
    /// first. Independent of `take_violations` (which drains the alert feed).
    pub fn recent_violations(&self) -> impl Iterator<Item = &RecentViolation> {
        self.recent.iter()
    }

    /// Number of retained recent violations.
    pub fn recent_violation_count(&self) -> usize {
        self.recent.len()
    }

    /// Install (or clear) the declared egress policy.
    pub fn set_policy(&mut self, policy: Option<EgressPolicy>) {
        let revision = policy.as_ref().map(|p| {
            let ordered: std::collections::BTreeMap<_, _> = p.process.iter().collect();
            // `alert` and the global block join the digest only when set, so a
            // policy that uses neither keeps the revision it had before they existed.
            let canonical = if p.alert == AlertMode::Blocked && p.block.is_empty() {
                serde_json::to_vec(&(p.strict, ordered))
            } else {
                serde_json::to_vec(&(p.strict, ordered, p.alert, &p.block))
            }
            .expect("policy serializes");
            ring::digest::digest(&ring::digest::SHA256, &canonical)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        });
        if self.policy_revision != revision {
            self.violation_cooldown.clear();
            self.pending.clear();
        }
        self.policy_revision = revision;
        self.policy_error = None;
        self.policy = policy;
    }

    /// Observe policy state without treating a failed load as an allow decision.
    pub fn reload_policy(&mut self, path: &Path) {
        let loaded = load_policy_file(path);
        let failed = loaded.is_none()
            && !matches!(std::fs::metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
        // Promoting reloads the file, so the log says each one once, not every
        // time.
        if let Some(policy) = &loaded {
            for warning in &policy.load_warnings {
                if !self.policy_warnings().contains(warning) {
                    warning.log();
                }
            }
        }
        self.set_policy(loaded);
        if failed {
            self.policy_error =
                Some("egress policy is unreadable, invalid, or has unsafe permissions".into());
        }
    }

    pub fn policy_revision(&self) -> Option<&str> {
        self.policy_revision.as_deref()
    }
    pub fn policy_error(&self) -> Option<&str> {
        self.policy_error.as_deref()
    }
    /// What the policy in force should have its owner told.
    pub fn policy_warnings(&self) -> &[crate::config::ConfigWarning] {
        self.policy.as_ref().map_or(&[], |p| &p.load_warnings)
    }
    pub fn last_observation_wall(&self) -> Option<SystemTime> {
        self.last_wall
    }

    /// Whether a policy is currently loaded.
    pub fn has_policy(&self) -> bool {
        self.policy.is_some()
    }

    /// Which findings alert. Blocked-only when no policy is loaded, so the
    /// default install alerts on nothing.
    pub fn alert_mode(&self) -> AlertMode {
        self.policy.as_ref().map(|p| p.alert).unwrap_or_default()
    }

    /// Policy verdict for one observed destination, for display: `None` when
    /// no policy is loaded or the process has no rule (nothing to check),
    /// `Some(true)` when allowed, `Some(false)` when it drifts.
    pub fn dest_allowed(&self, process: &str, dest: &EgressDest) -> Option<bool> {
        match self.verdict(process, dest) {
            Verdict::NoPolicy | Verdict::NoRule => None,
            // ECH is a policy *miss* whose cause is an encrypted name. It
            // stays `false` here so the export keeps reporting it as
            // "unreadable"; only the presentation differs from real drift.
            // `Undeclared` is a miss too — under a policy that claims to be
            // complete, "no rule" is a finding rather than a blind spot.
            Verdict::Blocked(_) | Verdict::Drift | Verdict::Ech | Verdict::Undeclared => {
                Some(false)
            }
            _ => Some(true),
        }
    }

    /// Full verdict for a destination, naming *why* it passed.
    ///
    /// `dest_allowed` flattens this to a bool for callers that only need
    /// pass/fail; the UI wants the reason, because "matched a hostname" and
    /// "matched an entire autonomous system" are very different assurances.
    pub fn verdict(&self, process: &str, dest: &EgressDest) -> Verdict {
        let Some(policy) = self.policy.as_ref() else {
            return Verdict::NoPolicy;
        };
        // Same both-spellings lookup as `check_policy`, so the table verdict
        // and the warnings panel can never disagree about a truncated name.
        let canonical = self.canonical_process(process);
        let rule = policy
            .process
            .get(process)
            .or_else(|| policy.process.get(canonical.as_ref()));
        if let Some(reason) = policy.blocked(
            rule,
            dest.sni.as_deref(),
            dest.asn_org.as_deref(),
            &dest.last_ip,
            dest.port,
        ) {
            return Verdict::Blocked(reason);
        }
        let Some(rule) = rule else {
            // Same fact, two readings: unchecked when the policy is partial,
            // a finding when it claims to be complete.
            return if policy.strict {
                Verdict::Undeclared
            } else {
                Verdict::NoRule
            };
        };
        if rule
            .violation(
                dest.sni.as_deref(),
                dest.asn_org.as_deref(),
                &dest.last_ip,
                dest.port,
            )
            .is_some()
        {
            // An ECH flow's inner name is encrypted, so a miss is "can't
            // read it", not "shouldn't be there".
            return if dest.ech && dest.sni.is_none() {
                Verdict::Ech
            } else {
                Verdict::Drift
            };
        }
        // Admitted — report the most precise dimension that did it, in the
        // same order `violation` checks them.
        if dest
            .sni
            .as_deref()
            .is_some_and(|h| rule.allow_sni.iter().any(|p| sni_matches(p, h)))
        {
            return Verdict::Sni;
        }
        if rule.allow_ip.iter().any(|x| ip_matches(x, &dest.last_ip)) {
            return Verdict::Ip;
        }
        if let Some(org) = dest.asn_org.as_deref() {
            if rule.allow_asn.iter().any(|x| x.eq_ignore_ascii_case(org)) {
                return Verdict::Asn(org.to_string());
            }
        }
        // Admitted because the rule declares no name restriction at all.
        Verdict::Sni
    }

    /// Drain the violations detected since the last call.
    pub fn take_violations(&mut self) -> Vec<Violation> {
        std::mem::take(&mut self.pending)
    }

    /// Ratify the current observed baseline into a declared policy — the
    /// "promote" step. The human reviews/edits the result before trusting
    /// it; that review is what defeats baseline poisoning (a profile learned
    /// on an already-compromised host).
    pub fn promote(&self) -> EgressPolicy {
        let mut policy = EgressPolicy::default();
        for profile in self.profiles.values() {
            policy
                .process
                .insert(profile.process.clone(), rule_from_profile(profile));
        }
        policy
    }

    /// Ratify a single process's observed baseline — selective promotion, so
    /// a reviewed rule can be adopted without blessing every other process's
    /// traffic along with it. `None` if the process has no profile.
    pub fn promote_one(&self, process: &str) -> Option<ProcessRule> {
        self.profiles.get(process).map(rule_from_profile)
    }

    /// The rule that allows one destination and leaves the rest of the
    /// process's traffic to be reviewed on its own.
    ///
    /// An empty list means "any", so a list the declared rule leaves empty
    /// stays empty: adding this destination's port to a rule that allows every
    /// port would have allowed that one port only.
    pub fn promote_dest(&self, process: &str, dest: &EgressDest) -> ProcessRule {
        let one = EgressProfile {
            process: process.to_string(),
            dests: HashMap::from([((String::new(), dest.port), dest.clone())]),
            last_seen: dest.last_seen,
        };
        let mut rule = rule_from_profile(&one);
        if let Some(declared) = self.declared_rule(process) {
            if declared.allow_ports.is_empty() {
                rule.allow_ports.clear();
            }
            if declared.allow_sni.is_empty()
                && declared.allow_asn.is_empty()
                && declared.allow_ip.is_empty()
            {
                rule.allow_sni.clear();
                rule.allow_asn.clear();
                rule.allow_ip.clear();
            }
        }
        rule
    }

    /// How many programs the policy has a rule for.
    pub fn rule_count(&self) -> usize {
        self.policy.as_ref().map_or(0, |p| p.process.len())
    }

    /// The currently-declared rule for a process, if any (for promote diffs).
    pub fn declared_rule(&self, process: &str) -> Option<&ProcessRule> {
        self.policy.as_ref()?.process.get(process)
    }

    /// Record one observed (process, destination) pair. Split out from
    /// `observe` so the join/key/eviction logic is testable without the geo
    /// resolver. The destination identity prefers the most specific name we
    /// have: SNI, then ASN org, then the raw IP.
    #[cfg(test)]
    pub(crate) fn record_for_test(
        &mut self,
        process: &str,
        ip: &str,
        port: u16,
        sni: Option<String>,
        now: SystemTime,
    ) {
        self.record(process, ip, port, sni, None, now);
    }

    /// Test-facing shorthand for `record_flow` with `ech: false`.
    #[cfg(test)]
    fn record(
        &mut self,
        process: &str,
        ip: &str,
        port: u16,
        sni: Option<String>,
        asn_org: Option<String>,
        now: SystemTime,
    ) {
        self.record_flow(process, ip, port, sni, asn_org, false, now, 0, 0);
    }

    /// Test-facing shorthand for `record_observed` with `http_host: false`.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn record_flow(
        &mut self,
        process: &str,
        ip: &str,
        port: u16,
        sni: Option<String>,
        asn_org: Option<String>,
        ech: bool,
        now: SystemTime,
        bytes_out: u64,
        bytes_in: u64,
    ) {
        self.record_observed(
            process, ip, port, sni, asn_org, ech, false, now, bytes_out, bytes_in,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_observed(
        &mut self,
        process: &str,
        ip: &str,
        port: u16,
        sni: Option<String>,
        asn_org: Option<String>,
        ech: bool,
        http_host: bool,
        now: SystemTime,
        bytes_out: u64,
        bytes_in: u64,
    ) {
        let label = sni
            .clone()
            .or_else(|| asn_org.clone())
            .unwrap_or_else(|| ip.to_string());
        self.upsert(
            process,
            (label, port),
            sni,
            asn_org,
            port,
            ip,
            ech,
            http_host,
            now,
            bytes_out,
            bytes_in,
        );
    }

    /// Resolve the profile key for an observed process name, folding a
    /// kernel-truncated `comm` into the full name when we've already seen it.
    ///
    /// Only a name of exactly `COMM_TRUNCATE_LEN` bytes is a truncation
    /// candidate — that's the one length the kernel could have cut. A shorter
    /// name is complete and must never be merged, which is what keeps VS
    /// Code's `Code Helper` (11 bytes, a real distinct process) separate from
    /// `Code Helper (Plu` (16 bytes, truncated `Code Helper (Plugin)`).
    ///
    /// When several known names share the prefix the truncation is genuinely
    /// ambiguous (`Google Chrome Helper` vs `Google Chrome Helper (GPU)` both
    /// truncate to `Google Chrome He`). Pick the shortest match so the choice
    /// is deterministic across runs rather than HashMap-order dependent.
    fn canonical_process<'a>(&self, process: &'a str) -> Cow<'a, str> {
        if process.len() != COMM_TRUNCATE_LEN {
            return Cow::Borrowed(process);
        }
        self.profiles
            .keys()
            .filter(|k| k.len() > process.len() && k.starts_with(process))
            .min_by(|a, b| {
                a.len()
                    .cmp(&b.len())
                    .then_with(|| a.as_str().cmp(b.as_str()))
            })
            .map_or(Cow::Borrowed(process), |full| Cow::Owned(full.clone()))
    }

    /// Fold an existing truncated profile into `full` when the untruncated
    /// name shows up later. Called when a longer name arrives and a profile
    /// keyed by its truncated form already exists — without this the merge
    /// only works in one direction and the split survives whichever order the
    /// two spellings happened to appear in.
    fn absorb_truncated(&mut self, full: &str) {
        if full.len() <= COMM_TRUNCATE_LEN {
            return;
        }
        let truncated = match full.get(..COMM_TRUNCATE_LEN) {
            Some(t) => t,
            // Not a char boundary — a multi-byte name the kernel would have
            // cut mid-character. Leave it alone rather than guess.
            None => return,
        };
        // Nothing to fold, which is nearly every call: this runs per row.
        if !self.profiles.contains_key(truncated) {
            return;
        }
        // Only fold when `full` is the name the truncation most plausibly
        // belongs to. Ambiguity is resolved the same way as
        // `canonical_process`: shortest candidate wins, ties broken
        // alphabetically, so the choice is stable across runs. `full` is a
        // candidate whether or not it already has a profile — it usually
        // doesn't yet, since this runs on the way to creating it.
        let shortest_claimant = self
            .profiles
            .keys()
            .map(String::as_str)
            .filter(|k| k.len() > COMM_TRUNCATE_LEN && k.starts_with(truncated))
            .chain(std::iter::once(full))
            .min_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        if shortest_claimant != Some(full) {
            return;
        }
        let Some(old) = self.profiles.remove(truncated) else {
            return;
        };
        let target = self
            .profiles
            .entry(full.to_string())
            .or_insert_with(|| EgressProfile {
                process: full.to_string(),
                dests: HashMap::new(),
                last_seen: old.last_seen,
            });
        target.last_seen = target.last_seen.max(old.last_seen);
        for (key, dest) in old.dests {
            match target.dests.get_mut(&key) {
                // Same destination under both spellings: keep one row with
                // the summed hit count and the widest time span.
                Some(existing) => {
                    existing.count += dest.count;
                    existing.first_seen = existing.first_seen.min(dest.first_seen);
                    existing.last_seen = existing.last_seen.max(dest.last_seen);
                    existing.ech |= dest.ech;
                    existing.http_host |= dest.http_host;
                    if existing.sni.is_none() {
                        existing.sni = dest.sni;
                    }
                    if existing.asn_org.is_none() {
                        existing.asn_org = dest.asn_org;
                    }
                    if existing.last_ip.is_empty() {
                        existing.last_ip = dest.last_ip;
                    }
                }
                None => {
                    if target.dests.len() < MAX_DESTS_PER_PROCESS {
                        target.dests.insert(key, dest);
                    }
                }
            }
        }
        // Violation tallies follow the profile, or the counter resets to zero
        // the moment the two spellings merge.
        if let Some(n) = self.violation_totals.remove(truncated) {
            *self.violation_totals.entry(full.to_string()).or_insert(0) += n;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert(
        &mut self,
        process: &str,
        key: DestKey,
        sni: Option<String>,
        asn_org: Option<String>,
        port: u16,
        ip: &str,
        ech: bool,
        http_host: bool,
        now: SystemTime,
        bytes_out: u64,
        bytes_in: u64,
    ) {
        // Fold kernel-truncated and untruncated spellings of the same program
        // onto one key, in whichever order they arrive.
        self.absorb_truncated(process);
        let process = self.canonical_process(process);
        let process = process.as_ref();

        let profile = match self.profiles.get_mut(process) {
            Some(profile) => profile,
            None => self
                .profiles
                .entry(process.to_string())
                .or_insert_with(|| EgressProfile {
                    process: process.to_string(),
                    dests: HashMap::new(),
                    last_seen: now,
                }),
        };
        profile.last_seen = now;

        if let Some(dest) = profile.dests.get_mut(&key) {
            dest.last_seen = now;
            dest.count += 1;
            dest.ech |= ech;
            dest.http_host |= http_host;
            // Only ever upgrade the endpoint. A flow whose address we couldn't
            // read must not downgrade a destination we already know the IP for
            // — that turned named rows into blank ones on disk.
            if !ip.is_empty() {
                dest.last_ip.clear();
                dest.last_ip.push_str(ip);
            }
            dest.bytes_out = dest.bytes_out.saturating_add(bytes_out);
            dest.bytes_in = dest.bytes_in.saturating_add(bytes_in);
            // Into this refresh's sample, which other connections share.
            match dest.activity.back_mut() {
                Some(sample) => *sample = sample.saturating_add(bytes_out),
                None => dest.activity.push_back(bytes_out),
            }
            // Backfill a name/ASN that wasn't resolved on first sight (SNI
            // appears once the ClientHello is parsed; ASN once geo resolves).
            if dest.sni.is_none() {
                dest.sni = sni;
            }
            if dest.asn_org.is_none() {
                dest.asn_org = asn_org;
            }
            return;
        }

        if profile.dests.len() >= MAX_DESTS_PER_PROCESS {
            if let Some(oldest) = profile
                .dests
                .iter()
                .min_by_key(|(_, d)| d.last_seen)
                .map(|(k, _)| k.clone())
            {
                profile.dests.remove(&oldest);
            }
        }
        profile.dests.insert(
            key,
            EgressDest {
                sni,
                asn_org,
                port,
                last_ip: ip.to_string(),
                ech,
                http_host,
                first_seen: now,
                last_seen: now,
                count: 1,
                bytes_out,
                bytes_in,
                activity: VecDeque::from(vec![bytes_out]),
            },
        );
    }

    /// Cumulative post-cooldown violation counts per process, sorted by
    /// process name — the `netwatch_policy_violations_total` series.
    pub fn violation_totals_sorted(&self) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = self
            .violation_totals
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn evict_processes_if_needed(&mut self) {
        while self.profiles.len() > MAX_PROCESSES {
            if let Some(oldest) = self
                .profiles
                .iter()
                .min_by_key(|(_, p)| p.last_seen)
                .map(|(k, _)| k.clone())
            {
                self.profiles.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Number of processes with a profile (drives the debug overlay).
    pub fn process_count(&self) -> usize {
        self.profiles.len()
    }

    /// Total distinct destinations across all profiles.
    pub fn dest_count(&self) -> usize {
        self.profiles.values().map(|p| p.dests.len()).sum()
    }

    /// Borrowed view of the profiles, sorted by process name.
    ///
    /// `snapshot` clones every profile, which the Egress tab used to do once
    /// per frame; the tree view borrows instead so rendering allocates
    /// nothing beyond the row list.
    pub fn profiles_ref(&self) -> Vec<&EgressProfile> {
        let mut out: Vec<&EgressProfile> = self.profiles.values().collect();
        out.sort_by(|a, b| a.process.cmp(&b.process));
        out
    }

    /// Snapshot of all profiles, sorted by process name. Each profile's
    /// destinations can be sorted by the caller; the map is returned as-is.
    pub fn snapshot(&self) -> Vec<EgressProfile> {
        let mut out: Vec<EgressProfile> = self.profiles.values().cloned().collect();
        out.sort_by(|a, b| a.process.cmp(&b.process));
        out
    }

    // ── Structured export (the cloud-ingest seam) ───────────────────────

    /// One exported egress record: an attributed flow-summary plus the
    /// current policy verdict. This is the schema the managed layer ingests
    /// — the seam between the OSS linter and the product. Versioned via the
    /// leading `_meta` line the NDJSON writer emits.
    ///
    /// Deliberately the same fields the tab shows; no raw payload, ever —
    /// metadata-only is the whole point of the redaction posture.
    pub fn export_records(&self) -> Vec<EgressRecord> {
        let mut out = Vec::new();
        for profile in self.snapshot() {
            for dest in profile.dests.values() {
                let v = self.verdict(&profile.process, dest);
                let verdict = match &v {
                    Verdict::Ech => "unreadable",
                    Verdict::Blocked(_) => "blocked",
                    Verdict::Drift => "drift",
                    // Its own value, not folded into `drift`: nothing was
                    // compared, so calling it drift would overstate what the
                    // linter knows. A consumer that wants findings takes
                    // `drift | undeclared`.
                    Verdict::Undeclared => "undeclared",
                    Verdict::NoRule | Verdict::NoPolicy => "unchecked",
                    _ => "ok",
                }
                .to_string();
                let matched_by = match &v {
                    Verdict::Sni => Some("sni".to_string()),
                    Verdict::Ip => Some("ip".to_string()),
                    Verdict::Asn(_) => Some("asn".to_string()),
                    _ => None,
                };
                out.push(EgressRecord {
                    process: profile.process.clone(),
                    sni: dest.sni.clone(),
                    asn_org: dest.asn_org.clone(),
                    ip: dest.last_ip.clone(),
                    port: dest.port,
                    proto: if dest.sni.is_some() && !dest.http_host {
                        "tls"
                    } else {
                        "other"
                    }
                    .to_string(),
                    ech: dest.ech,
                    first_seen: unix_secs(dest.first_seen),
                    last_seen: unix_secs(dest.last_seen),
                    count: dest.count,
                    verdict,
                    matched_by,
                    bytes_out: dest.bytes_out,
                    bytes_in: dest.bytes_in,
                });
            }
        }
        // Stable order (process, then destination label) so a diff of two
        // exports is meaningful.
        out.sort_by(|a, b| {
            a.process
                .cmp(&b.process)
                .then_with(|| a.sni.cmp(&b.sni))
                .then_with(|| a.port.cmp(&b.port))
        });
        out
    }

    /// Write the attributed egress records as NDJSON: one JSON object per
    /// line, preceded by a `_meta` line naming the schema version. NDJSON so
    /// the managed collector can stream-parse it line-by-line. Returns the
    /// number of flow records written (excludes the meta line).
    pub fn export_ndjson(&self, path: &Path) -> std::io::Result<usize> {
        use std::io::Write as _;
        let records = self.export_records();
        let file = std::fs::File::create(path)?;
        let mut w = std::io::BufWriter::new(file);
        let meta = serde_json::json!({
            "_meta": { "schema": EGRESS_EXPORT_SCHEMA, "records": records.len() },
            "metadata": crate::schemas::EGRESS.metadata(),
        });
        writeln!(w, "{meta}")?;
        for rec in &records {
            let line = serde_json::to_string(rec)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            writeln!(w, "{line}")?;
        }
        w.flush()?;
        Ok(records.len())
    }

    // ── Baseline persistence ────────────────────────────────────────────

    /// Write the learned baseline to the default path if one is due
    /// (rate-limited). Call from the observe tick; cheap when not due.
    pub fn maybe_persist(&mut self) {
        let due = self
            .last_persist
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(PERSIST_INTERVAL_SECS));
        if due {
            self.persist_now();
        }
    }

    /// Write the learned baseline to the default path immediately (quit path).
    pub fn persist_now(&mut self) {
        let Some(path) = default_profiles_path() else {
            return;
        };
        if let Err(e) = self.save_profiles(&path) {
            tracing::warn!(target: "netwatch::egress", path = %path.display(), error = %e, "egress baseline save failed");
        }
        self.last_persist = Some(Instant::now());
    }

    /// Serialize the learned baseline to `path` as versioned JSON.
    pub fn save_profiles(&self, path: &Path) -> std::io::Result<()> {
        let persisted = PersistedProfiles {
            version: 1,
            profiles: self
                .profiles
                .values()
                .map(|p| PersistedProfile {
                    process: p.process.clone(),
                    dests: p
                        .dests
                        .iter()
                        .map(|((label, port), d)| PersistedDest {
                            label: label.clone(),
                            port: *port,
                            sni: d.sni.clone(),
                            asn_org: d.asn_org.clone(),
                            ip: d.last_ip.clone(),
                            ech: d.ech,
                            http_host: d.http_host,
                            first_seen: unix_secs(d.first_seen),
                            last_seen: unix_secs(d.last_seen),
                            count: d.count,
                            bytes_out: d.bytes_out,
                            bytes_in: d.bytes_in,
                        })
                        .collect(),
                })
                .collect(),
        };
        let body = serde_json::to_string(&persisted)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Owner-only: this is a per-process history of every remote host and
        // SNI a local program has talked to, which is exactly the kind of
        // file the policy store next to it (`write_owner_only`) already
        // treats as sensitive. `std::fs::write` alone leaves it at umask.
        write_owner_only(path, body.as_bytes())
    }

    /// Merge a persisted baseline from `path` into the profiler, dropping
    /// destinations not seen within `STALE_DEST_SECS` (the baseline ages out
    /// instead of accreting forever). Best-effort: absent or unparseable
    /// files are ignored — the baseline re-learns.
    pub fn load_profiles(&mut self, path: &Path) {
        let Ok(contents) = crate::owner_only::read_saved(path, MAX_PROFILES_FILE) else {
            return;
        };
        let persisted: PersistedProfiles = match serde_json::from_str(&contents) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(target: "netwatch::egress", path = %path.display(), error = %e, "egress baseline parse failed; re-learning");
                return;
            }
        };
        let now = SystemTime::now();
        let mut dropped: HashMap<String, usize> = HashMap::new();
        for profile in persisted.profiles {
            for dest in profile.dests {
                let last_seen = from_unix_secs(dest.last_seen);
                let age_ok = now
                    .duration_since(last_seen)
                    .map(|d| d.as_secs() < STALE_DEST_SECS)
                    .unwrap_or(true); // future timestamp (clock skew) → keep
                if !age_ok {
                    continue;
                }
                let entry = self
                    .profiles
                    .entry(profile.process.clone())
                    .or_insert_with(|| EgressProfile {
                        process: profile.process.clone(),
                        dests: HashMap::new(),
                        last_seen,
                    });
                entry.last_seen = entry.last_seen.max(last_seen);
                if entry.dests.len() >= MAX_DESTS_PER_PROCESS {
                    // Silently dropping these is what makes a capped profile
                    // look like drift later: the destination is gone from the
                    // baseline but the traffic keeps happening. Count them and
                    // say so once per load rather than per row.
                    *dropped.entry(profile.process.clone()).or_insert(0usize) += 1;
                    continue;
                }
                // Repair a blank IP from the key label. `label` is
                // `sni.or(asn_org).unwrap_or(ip)`, so when neither name is
                // present the label *is* the address it was learned from.
                // This recovers two cases without a migration: baselines
                // written before the `ip` field existed (it defaults to ""),
                // and rows an unreadable address blanked. Guarded on both
                // names being absent so a hostname never lands in the IP.
                let last_ip = if dest.ip.is_empty() && dest.sni.is_none() && dest.asn_org.is_none()
                {
                    dest.label.clone()
                } else {
                    dest.ip
                };
                entry
                    .dests
                    .entry((dest.label, dest.port))
                    .or_insert(EgressDest {
                        sni: dest.sni,
                        asn_org: dest.asn_org,
                        port: dest.port,
                        last_ip,
                        ech: dest.ech,
                        http_host: dest.http_host,
                        first_seen: from_unix_secs(dest.first_seen),
                        last_seen,
                        count: dest.count,
                        bytes_out: dest.bytes_out,
                        bytes_in: dest.bytes_in,
                        // Activity is a live signal; a restored spark would
                        // claim traffic that isn't happening.
                        activity: VecDeque::new(),
                    });
            }
        }
        // A baseline saved before truncated names were folded holds both
        // spellings. Merge them once, on load, rather than waiting for new
        // traffic to arrive under the full name.
        let full_names: Vec<String> = self
            .profiles
            .keys()
            .filter(|k| k.len() > COMM_TRUNCATE_LEN)
            .cloned()
            .collect();
        for full in full_names {
            self.absorb_truncated(&full);
        }
        if !dropped.is_empty() {
            let total: usize = dropped.values().sum();
            let mut worst: Vec<_> = dropped.into_iter().collect();
            worst.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            worst.truncate(3);
            let detail = worst
                .iter()
                .map(|(p, n)| format!("{p} (+{n})"))
                .collect::<Vec<_>>()
                .join(", ");
            tracing::warn!(
                target: "netwatch::egress",
                dropped = total,
                cap = MAX_DESTS_PER_PROCESS,
                "egress baseline truncated at the per-process destination cap: {detail}"
            );
        }
        self.evict_processes_if_needed();
    }
}

/// Whether an ASN org string names an actual organisation.
///
/// The geo database uses `Unassigned` as its *failure* label, and a lookup
/// that finds nothing yields an empty string. Allowlisting either admits
/// every destination whose ASN lookup failed — the opposite of an allowlist.
/// Checked wherever a rule is generated; a hand-written policy is still
/// honoured verbatim, because the file should do what it says.
fn is_identifying_asn(org: &str) -> bool {
    let t = org.trim();
    !t.is_empty() && !t.eq_ignore_ascii_case("unassigned") && !t.eq_ignore_ascii_case("unknown")
}

/// Build the allowlist rule a profile's observations imply.
///
/// Promotion never widens a rule to an autonomous system. An ASN match
/// admits everything that AS operates — for a hyperscaler, effectively the
/// whole internet — so learning one nameless Google flow would have handed
/// the process every host Google runs, permanently and invisibly. Identity
/// is taken from the SNI where there is one and the address otherwise; an
/// ASN entry is only ever reached when a destination has *no* other
/// identity at all, and even then only if the org actually names someone.
/// Widening to an AS remains available, but as a deliberate hand edit.
fn rule_from_profile(profile: &EgressProfile) -> ProcessRule {
    let mut allow_sni = BTreeSet::new();
    let mut allow_asn = BTreeSet::new();
    let mut allow_ip = BTreeSet::new();
    let mut allow_ports = BTreeSet::new();
    for dest in profile.dests.values() {
        match &dest.sni {
            Some(s) => {
                allow_sni.insert(s.clone());
            }
            // No readable name: the address is the precise identity we have,
            // so admit that. This also keeps a promoted baseline admitting
            // its own members — without it a nameless dest would drift
            // against its own rule the moment a sibling contributed an SNI.
            None => {
                if !dest.last_ip.is_empty() {
                    allow_ip.insert(dest.last_ip.clone());
                } else if let Some(a) = dest.asn_org.as_deref().filter(|a| is_identifying_asn(a)) {
                    // Neither name nor address survived. The AS is the last
                    // identity left, and admitting it beats emitting a rule
                    // that flags its own baseline.
                    allow_asn.insert(a.to_string());
                }
            }
        }
        allow_ports.insert(dest.port);
    }
    ProcessRule {
        allow_sni: allow_sni.into_iter().collect(),
        allow_asn: allow_asn.into_iter().collect(),
        allow_ip: allow_ip.into_iter().collect(),
        allow_ports: allow_ports.into_iter().collect(),
        ..Default::default()
    }
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn from_unix_secs(s: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(s)
}

/// On-disk shape of the learned baseline (versioned so later phases can
/// migrate). Timestamps are unix seconds.
#[derive(Serialize, Deserialize)]
struct PersistedProfiles {
    version: u32,
    profiles: Vec<PersistedProfile>,
}

#[derive(Serialize, Deserialize)]
struct PersistedProfile {
    process: String,
    dests: Vec<PersistedDest>,
}

#[derive(Serialize, Deserialize)]
struct PersistedDest {
    label: String,
    port: u16,
    sni: Option<String>,
    asn_org: Option<String>,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    ech: bool,
    /// A baseline saved before this existed reads as a ClientHello until the
    /// flow is seen again.
    #[serde(default)]
    http_host: bool,
    first_seen: u64,
    last_seen: u64,
    count: u64,
    #[serde(default)]
    bytes_out: u64,
    #[serde(default)]
    bytes_in: u64,
}

/// Far past a learned baseline's size. It is a file netwatch writes, so anything
/// larger, or anything but a regular file, isn't what it wrote.
const MAX_PROFILES_FILE: u64 = 64 << 20;

/// Default learned-baseline location: `<state_dir>/netwatch/egress-profiles.json`
/// (`~/.local/state` on Linux; falls back to the local data dir on macOS).
pub fn default_profiles_path() -> Option<PathBuf> {
    dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .map(|d| d.join("netwatch").join("egress-profiles.json"))
}

pub(crate) fn dest_hostname(p: &Option<AppProtocol>) -> Option<String> {
    match p {
        Some(AppProtocol::Tls { sni: Some(s), .. }) => Some(s.clone()),
        Some(AppProtocol::Quic { sni: Some(s), .. }) => Some(s.clone()),
        Some(AppProtocol::Http { host: Some(h), .. }) => Some(h.clone()),
        _ => None,
    }
}

/// Whether the flow's ClientHello carried an `encrypted_client_hello`
/// extension — the outer SNI (if any) is a decoy and the real name is hidden.
pub(crate) fn flow_ech(p: &Option<AppProtocol>) -> bool {
    matches!(
        p,
        Some(AppProtocol::Tls { ech: true, .. }) | Some(AppProtocol::Quic { ech: true, .. })
    )
}

/// Whether the name [`dest_hostname`] reads came from a cleartext HTTP `Host`.
pub(crate) fn flow_http_host(p: &Option<AppProtocol>) -> bool {
    matches!(p, Some(AppProtocol::Http { host: Some(_), .. }))
}

#[cfg(test)]
mod tests {

    use super::*;

    fn sni(host: &str) -> Option<String> {
        Some(host.to_string())
    }

    #[test]
    fn record_builds_per_process_profile_keyed_by_sni() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record(
            "chrome",
            "142.250.1.1",
            443,
            sni("www.google.com"),
            Some("Google LLC".into()),
            now,
        );
        p.record(
            "chrome",
            "142.250.1.2",
            443,
            sni("mail.google.com"),
            Some("Google LLC".into()),
            now,
        );
        // Same SNI again → same destination, count increments (not a new dest).
        p.record(
            "chrome",
            "142.250.9.9",
            443,
            sni("www.google.com"),
            Some("Google LLC".into()),
            now,
        );

        assert_eq!(p.process_count(), 1);
        let snap = p.snapshot();
        let chrome = &snap[0];
        assert_eq!(chrome.process, "chrome");
        assert_eq!(
            chrome.dests.len(),
            2,
            "two distinct SNIs → two destinations"
        );
        let www = chrome
            .dests
            .get(&("www.google.com".to_string(), 443))
            .unwrap();
        assert_eq!(www.count, 2);
        assert_eq!(www.asn_org.as_deref(), Some("Google LLC"));
    }

    #[test]
    fn falls_back_to_asn_then_ip_when_no_sni() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record("curl", "9.9.9.9", 443, None, Some("Quad9".into()), now);
        p.record("nc", "203.0.113.7", 4444, None, None, now);

        let snap = p.snapshot();
        // Sorted by process name: curl, nc.
        assert!(snap
            .iter()
            .any(|pr| pr.dests.contains_key(&("Quad9".to_string(), 443))));
        assert!(snap
            .iter()
            .any(|pr| pr.dests.contains_key(&("203.0.113.7".to_string(), 4444))));
    }

    #[test]
    fn backfills_sni_and_asn_discovered_later() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        // First sight: no name resolved yet → keyed on IP.
        p.record("app", "198.51.100.5", 443, None, None, now);
        // The dest exists under the IP label; a later sighting that DOES
        // carry an SNI lands on a *new* key (the identity is now the SNI).
        p.record(
            "app",
            "198.51.100.5",
            443,
            sni("api.example.com"),
            Some("Example Org".into()),
            now,
        );

        let snap = p.snapshot();
        let app = &snap[0];
        // IP-keyed dest plus SNI-keyed dest.
        let by_ip = app.dests.get(&("198.51.100.5".to_string(), 443)).unwrap();
        assert!(by_ip.sni.is_none());
        let by_sni = app
            .dests
            .get(&("api.example.com".to_string(), 443))
            .unwrap();
        assert_eq!(by_sni.asn_org.as_deref(), Some("Example Org"));
    }

    #[test]
    fn observe_skips_private_and_processless_connections() {
        use crate::collectors::connections::Connection;
        let mk = |proc: Option<&str>, remote: &str| Connection {
            protocol: "TCP".into(),
            local_addr: "192.168.1.10:5000".into(),
            remote_addr: remote.into(),
            state: "ESTABLISHED".into(),
            pid: Some(1),
            process_name: proc.map(|s| s.to_string()),
            handshake_rtt_us: None,
            rx_rate: None,
            tx_rate: None,
            attribution: Default::default(),
            evidence: Default::default(),
            app_protocol: None,
            retransmits: 0,
            out_of_order: 0,
        };
        let mut p = EgressProfiler::new();
        let geo = crate::collectors::geo::GeoCache::new();
        let conns = vec![
            mk(Some("ssh"), "192.168.1.1:22"),  // private dst → skipped
            mk(None, "8.8.8.8:53"),             // no process → skipped
            mk(Some("ssh"), "203.0.113.50:22"), // recorded
        ];
        p.observe(&conns, &geo);
        assert_eq!(p.process_count(), 1);
        assert_eq!(p.dest_count(), 1);
    }

    #[test]
    fn per_process_destinations_are_capped() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        for i in 0..(MAX_DESTS_PER_PROCESS + 50) {
            p.record(
                "noisy",
                &format!("203.0.113.{}", i % 256),
                1000 + i as u16,
                None,
                None,
                now,
            );
        }
        let snap = p.snapshot();
        assert!(snap[0].dests.len() <= MAX_DESTS_PER_PROCESS);
    }

    // ── Policy ──

    #[test]
    fn sni_wildcard_and_exact_matching() {
        assert!(sni_matches("api.example.com", "api.example.com"));
        assert!(sni_matches("API.example.com", "api.example.com")); // case-insensitive
        assert!(!sni_matches("api.example.com", "other.example.com"));
        assert!(sni_matches("*.example.com", "a.example.com"));
        assert!(sni_matches("*.example.com", "deep.sub.example.com"));
        assert!(sni_matches("*.example.com", "example.com")); // apex
        assert!(!sni_matches("*.example.com", "example.org"));
        assert!(!sni_matches("*.example.com", "notexample.com"));
    }

    #[test]
    fn rule_violation_semantics() {
        let rule = ProcessRule {
            allow_sni: vec!["*.google.com".into()],
            allow_asn: vec!["Cloudflare, Inc.".into()],
            allow_ip: vec!["203.0.113.5".into()],
            allow_ports: vec![443],
            ..Default::default()
        };
        let ip = "198.51.100.1"; // an IP NOT in allow_ip, unless stated
                                 // Allowed: matching SNI on an allowed port.
        assert!(rule
            .violation(Some("www.google.com"), None, ip, 443)
            .is_none());
        // Allowed via ASN fallback when no SNI.
        assert!(rule
            .violation(None, Some("Cloudflare, Inc."), ip, 443)
            .is_none());
        // Allowed via IP when there's no name at all.
        assert!(rule.violation(None, None, "203.0.113.5", 443).is_none());
        // Wrong port.
        assert!(rule
            .violation(Some("www.google.com"), None, ip, 8080)
            .is_some());
        // Unlisted SNI (and IP not listed).
        assert!(rule
            .violation(Some("evil.example.com"), None, ip, 443)
            .is_some());
        // No name AND an unlisted IP on a name-restricted rule → violation.
        assert!(rule.violation(None, None, ip, 443).is_some());

        // A rule with no name restrictions only constrains ports.
        let port_only = ProcessRule {
            allow_ports: vec![443],
            ..Default::default()
        };
        assert!(port_only
            .violation(Some("anything.com"), None, ip, 443)
            .is_none());
        assert!(port_only
            .violation(Some("anything.com"), None, ip, 80)
            .is_some());
    }

    #[test]
    fn promote_then_policy_admits_the_observed_baseline() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record(
            "chrome",
            "142.250.1.1",
            443,
            sni("www.google.com"),
            Some("Google LLC".into()),
            now,
        );
        p.record("curl", "9.9.9.9", 443, None, Some("Quad9".into()), now);

        let policy = p.promote();
        let chrome = policy.process.get("chrome").unwrap();
        assert!(chrome.allow_sni.contains(&"www.google.com".to_string()));
        assert_eq!(chrome.allow_ports, vec![443]);
        // A nameless destination is promoted by *address*, never by its
        // autonomous system — admitting all of Quad9 is not what observing
        // one Quad9 address means.
        let curl = policy.process.get("curl").unwrap();
        assert!(curl.allow_ip.contains(&"9.9.9.9".to_string()));
        assert!(curl.allow_asn.is_empty());

        // The promoted policy must not flag the very baseline it came from.
        assert!(chrome
            .violation(
                Some("www.google.com"),
                Some("Google LLC"),
                "142.250.1.1",
                443
            )
            .is_none());
        assert!(curl
            .violation(None, Some("Quad9"), "9.9.9.9", 443)
            .is_none());
    }

    #[test]
    fn policy_toml_roundtrips() {
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "chrome".into(),
            ProcessRule {
                allow_sni: vec!["*.google.com".into()],
                allow_asn: vec![],
                allow_ip: vec![],
                allow_ports: vec![443],
                ..Default::default()
            },
        );
        let s = toml::to_string_pretty(&policy).unwrap();
        let parsed: EgressPolicy = toml::from_str(&s).unwrap();
        let rule = parsed.process.get("chrome").unwrap();
        assert_eq!(rule.allow_sni, vec!["*.google.com".to_string()]);
        assert_eq!(rule.allow_ports, vec![443]);
    }

    /// The policy file is reviewed by hand and often kept in version control,
    /// so a toml release that changed how a saved one is laid out would show
    /// as a diff of every rule. One process, so the map's order is fixed.
    #[test]
    fn saved_policy_layout_is_stable() {
        let mut policy = EgressPolicy {
            strict: true,
            alert: AlertMode::All,
            block: BlockList {
                sni: vec!["*.example.net".into()],
                ip: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
                ports: vec![23, 445],
                ..Default::default()
            },
            ..Default::default()
        };
        policy.process.insert(
            "Google Chrome Helper.app".into(),
            ProcessRule {
                allow_sni: vec!["a.example.com".into(), "*.example.org".into()],
                allow_asn: vec!["CLOUDFLARENET".into()],
                allow_ports: vec![443, 80],
                block: BlockList {
                    ip: vec!["198.51.100.7".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        assert_eq!(
            toml::to_string_pretty(&policy).unwrap(),
            r#"strict = true
alert = "all"

[block]
sni = ["*.example.net"]
ip = [
    "203.0.113.0/24",
    "2001:db8::/32",
]
ports = [
    23,
    445,
]

[process."Google Chrome Helper.app"]
allow_sni = [
    "a.example.com",
    "*.example.org",
]
allow_asn = ["CLOUDFLARENET"]
allow_ip = []
allow_ports = [
    443,
    80,
]

[process."Google Chrome Helper.app".block]
ip = ["198.51.100.7"]
"#
        );
    }

    /// The policy loads through toml 1.x, so it takes TOML 1.1 syntax too.
    /// 0.37 and earlier refuse such a file and enforce nothing, which the
    /// CHANGELOG warns about for policies shared across mixed versions.
    #[test]
    fn policy_file_accepts_toml_1_1_syntax() {
        let path = scratch("toml-1-1.toml");
        write_owner_only(
            &path,
            br#"[process.curl]
block = {
    ip = ["203.0.113.7"],
    sni = ["\x65vil.example"],
}
"#,
        )
        .unwrap();
        let policy = load_policy_file(&path).expect("a TOML 1.1 policy loads");
        let block = &policy.process["curl"].block;
        assert_eq!(block.ip, vec!["203.0.113.7".to_string()]);
        assert_eq!(block.sni, vec!["evil.example".to_string()]);
    }

    #[test]
    fn observe_warns_on_drift_with_cooldown() {
        let mut p = EgressProfiler::new();
        let mut policy = EgressPolicy {
            alert: AlertMode::All,
            ..Default::default()
        };
        policy.process.insert(
            "app".into(),
            ProcessRule {
                allow_sni: vec!["api.example.com".into()],
                allow_asn: vec![],
                allow_ip: vec![],
                allow_ports: vec![443],
                ..Default::default()
            },
        );
        p.set_policy(Some(policy));
        let now = Instant::now();

        // Drift: app talks to an undeclared host.
        p.check_policy(
            "app",
            "203.0.113.9",
            443,
            &sni("evil.example.com"),
            &None,
            false,
            now,
        );
        // An unlisted process is never flagged (no rule to violate).
        p.check_policy(
            "other",
            "203.0.113.9",
            443,
            &sni("whatever.com"),
            &None,
            false,
            now,
        );

        let v = p.take_violations();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].process, "app");
        assert!(v[0].reason.contains("not in allowlist"));

        // Same violation again immediately → suppressed by cooldown.
        p.check_policy(
            "app",
            "203.0.113.9",
            443,
            &sni("evil.example.com"),
            &None,
            false,
            now,
        );
        assert_eq!(p.take_violations().len(), 0);
    }

    // ── Phase 1: persistence, selective promote, merge, diff ──

    /// Unique scratch path in the OS temp dir (no tempfile dep).
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "netwatch-egress-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn baseline_persists_across_profilers() {
        let path = scratch("profiles.json");
        let mut p = EgressProfiler::new();
        p.record(
            "chrome",
            "142.250.1.1",
            443,
            sni("www.google.com"),
            Some("Google LLC".into()),
            SystemTime::now(),
        );
        p.save_profiles(&path).unwrap();

        let mut fresh = EgressProfiler::new();
        fresh.load_profiles(&path);
        assert_eq!(fresh.process_count(), 1);
        let snap = fresh.snapshot();
        let dest = snap[0]
            .dests
            .get(&("www.google.com".to_string(), 443))
            .unwrap();
        assert_eq!(dest.count, 1);
        assert_eq!(dest.asn_org.as_deref(), Some("Google LLC"));
    }

    #[cfg(unix)]
    #[test]
    fn saved_profiles_are_owner_only() {
        // A process-to-host history is as sensitive as the egress policy
        // next to it, which already enforces 0600 (see policy.rs).
        use std::os::unix::fs::PermissionsExt;
        let path = scratch("profiles-perms.json");
        let mut p = EgressProfiler::new();
        p.record(
            "chrome",
            "142.250.1.1",
            443,
            sni("www.google.com"),
            Some("Google LLC".into()),
            SystemTime::now(),
        );
        p.save_profiles(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "egress-profiles.json must not be group/world readable"
        );
    }

    #[test]
    fn stale_destinations_age_out_at_load() {
        let path = scratch("stale.json");
        let mut p = EgressProfiler::new();
        let stale = SystemTime::now() - Duration::from_secs(STALE_DEST_SECS + 3600);
        p.record(
            "old",
            "203.0.113.1",
            443,
            sni("gone.example.com"),
            None,
            stale,
        );
        p.record(
            "fresh",
            "203.0.113.2",
            443,
            sni("live.example.com"),
            None,
            SystemTime::now(),
        );
        p.save_profiles(&path).unwrap();

        let mut loaded = EgressProfiler::new();
        loaded.load_profiles(&path);
        let snap = loaded.snapshot();
        assert!(
            !snap.iter().any(|pr| pr.process == "old"),
            "stale-only profile must not survive the load"
        );
        assert!(snap.iter().any(|pr| pr.process == "fresh"));
    }

    #[test]
    fn load_merges_persisted_into_live_observations() {
        let path = scratch("merge.json");
        let mut p = EgressProfiler::new();
        p.record(
            "chrome",
            "1.2.3.4",
            443,
            sni("persisted.example.com"),
            None,
            SystemTime::now(),
        );
        p.save_profiles(&path).unwrap();

        let mut live = EgressProfiler::new();
        live.record(
            "chrome",
            "5.6.7.8",
            443,
            sni("live.example.com"),
            None,
            SystemTime::now(),
        );
        live.load_profiles(&path);
        let snap = live.snapshot();
        assert_eq!(
            snap[0].dests.len(),
            2,
            "persisted + live dests both present"
        );
    }

    #[test]
    fn promote_one_only_covers_that_process() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record("chrome", "1.1.1.1", 443, sni("a.example.com"), None, now);
        p.record("curl", "2.2.2.2", 443, sni("b.example.com"), None, now);

        let rule = p.promote_one("chrome").unwrap();
        assert!(rule.allow_sni.contains(&"a.example.com".to_string()));
        assert!(!rule.allow_sni.contains(&"b.example.com".to_string()));
        assert!(p.promote_one("nonexistent").is_none());
    }

    /// `allow_snis` is not `allow_sni`: this rule restricts no name at all, so
    /// the typo admits every host. Loading names it, with the file, and a reload
    /// replaces what the last one found rather than adding to it.
    #[test]
    fn a_policy_key_it_does_not_read_is_recorded_at_every_depth() {
        use crate::config::ConfigWarningKind::UnknownKey;
        let path = scratch("unknown-keys.toml");
        write_owner_only(
            &path,
            b"stirct = true\n[block]\nipp = ['192.0.2.1']\n\
              [process.curl]\nallow_snis = ['a.example']\n\
              [process.curl.block]\nport = [25]\n\
              [process.'any name']\nallow_ports = [443]\n",
        )
        .unwrap();
        let policy = load_policy_file(&path).unwrap();
        assert!(!policy.strict, "the typo is not the setting");
        assert!(policy.process["curl"].allow_sni.is_empty());
        let mut keys: Vec<_> = policy
            .load_warnings
            .iter()
            .map(|w| {
                assert_eq!(w.file, path);
                match &w.kind {
                    UnknownKey(key) => key.as_str(),
                    other => panic!("{other:?}"),
                }
            })
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "block.ipp",
                "process.curl.allow_snis",
                "process.curl.block.port",
                "stirct",
            ]
        );

        // Promoting reloads the file, and the log says each key once.
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tracing_subscriber::layer::{Context, SubscriberExt};
        struct Count(Arc<AtomicUsize>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Count {
            fn on_event(&self, _: &tracing::Event<'_>, _: Context<'_, S>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let logged = Arc::new(AtomicUsize::new(0));
        let mut profiler = EgressProfiler::new();
        let subscriber = tracing_subscriber::registry().with(Count(Arc::clone(&logged)));
        tracing::subscriber::with_default(subscriber, || {
            profiler.reload_policy(&path);
            profiler.reload_policy(&path);
        });
        assert_eq!(logged.load(Ordering::Relaxed), 4);
        assert_eq!(profiler.policy_warnings().len(), 4);
        write_owner_only(&path, b"strict = true\n").unwrap();
        profiler.reload_policy(&path);
        assert_eq!(profiler.policy_warnings(), []);
        profiler.reload_policy(&scratch("no-such-policy.toml"));
        assert_eq!(profiler.policy_warnings(), []);
    }

    /// A policy is a trust anchor, and losing it silences every rule. The write
    /// limit stands in for a full disk.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_policy_write_that_fails_keeps_the_old_policy() {
        const CHILD: &str = "NETWATCH_POLICY_WRITE_TEST_FILE";
        let rules = |host: &str| {
            let rule = ProcessRule {
                allow_sni: (0..200).map(|n| format!("{n}.{host}")).collect(),
                ..Default::default()
            };
            vec![("curl".to_string(), rule)]
        };
        if let Some(path) = std::env::var_os(CHILD) {
            let err =
                merge_rules_into_policy_file(&rules("b.example"), Path::new(&path)).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(nix::libc::EFBIG), "{err}");
            return;
        }
        let path = scratch("failed-write.toml");
        let old = "# mine\n[process.curl]\nallow_sni = ['a.example']\n";
        write_owner_only(&path, old.as_bytes()).unwrap();
        let this_test = "collectors::egress::tests::a_policy_write_that_fails_keeps_the_old_policy";
        let output = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 1; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", this_test])
            .env(CHILD, &path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), old);
    }

    /// Comments above a rule and in it stay through a promotion, as the docstring
    /// has always said, and the file's header above the first rule. Only the list
    /// that gains an entry changes, keeping its line's comment. A suggestion
    /// replaces the last one rather than piling up.
    #[test]
    fn promotion_keeps_comments_above_and_in_a_rule() {
        let path = scratch("promote-comments.toml");
        let original = "# my policy\n\n# why curl is here\n[process.curl]\n# hosts\n\
                        allow_sni = ['a.example'] # keep short\n\
                        allow_ports = [443] # tls only\n\n\
                        # why ssh is here\n[process.ssh]\nallow_ports = [22]\n";
        write_owner_only(&path, original.as_bytes()).unwrap();
        let rule = |hosts: &[&str]| ProcessRule {
            allow_sni: hosts.iter().map(|h| (*h).to_owned()).collect(),
            allow_ports: vec![443],
            ..Default::default()
        };
        merge_rules_into_policy_file(&[("curl".into(), rule(&["b.example"]))], &path).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        for kept in [
            "# my policy\n\n# why curl is here\n[process.curl]\n# hosts\n",
            "allow_sni = [\"a.example\", \"b.example\"] # keep short\n",
            "allow_ports = [443] # tls only\n",
            "# why ssh is here\n[process.ssh]\nallow_ports = [22]\n",
        ] {
            assert!(body.contains(kept), "{kept:?} not in\n{body}");
        }

        // A suggestion goes below the comment, and is replaced, not added to.
        let hosts = ["x.a.example", "y.a.example", "z.a.example"];
        merge_rules_into_policy_file(&[("curl".into(), rule(&hosts))], &path).unwrap();
        let more = ["w.a.example"];
        merge_rules_into_policy_file(&[("curl".into(), rule(&more))], &path).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("# why curl is here\n# suggestion:"), "{body}");
        assert_eq!(body.matches("# suggestion:").count(), 1, "{body}");
        assert!(body.contains("would cover 4 entries"), "{body}");
        assert!(body.starts_with("# my policy\n"), "{body}");

        // With nothing new the rule is as it was, down to how it spells a list.
        let path = scratch("promote-same.toml");
        let same = "# why\n[process.curl]\nallow_sni = ['a.example']\nallow_asn = []\n\
                    allow_ip = []\nallow_ports = [\n  443, # tls\n]\n";
        write_owner_only(&path, same.as_bytes()).unwrap();
        merge_rules_into_policy_file(&[("curl".into(), rule(&["a.example"]))], &path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), same);
    }

    /// Promotion rewrote the rule from the four lists and `block`, so a key it
    /// did not know was gone from the file, and the warning about it with it.
    #[test]
    fn promotion_keeps_the_keys_of_a_rule_it_does_not_read() {
        let path = scratch("promote-unknown.toml");
        write_owner_only(
            &path,
            b"stirct = true\n\
              [process.curl]\nallow_snis = ['a.example']\nallow_sni = ['b.example']\n\
              [process.curl.block]\nport = [25]\nports = [26]\n\
              [process.inline]\nallow_sni = []\nfuture = { a = 1 }\n",
        )
        .unwrap();
        let before = load_policy_file(&path).unwrap().load_warnings;
        let rule = ProcessRule {
            allow_sni: vec!["c.example".into()],
            ..Default::default()
        };
        merge_rules_into_policy_file(
            &[("curl".into(), rule.clone()), ("inline".into(), rule)],
            &path,
        )
        .unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        let policy = load_policy_file(&path).unwrap();
        assert_eq!(policy.load_warnings.len(), before.len(), "{body}");
        assert_eq!(body.matches("allow_snis").count(), 1, "{body}");
        assert_eq!(policy.process["curl"].allow_sni, ["b.example", "c.example"]);
        assert_eq!(policy.process["curl"].block.ports, [26]);
        assert!(body.contains("future = { a = 1 }"), "{body}");
        assert!(body.contains("port = [25]"), "{body}");
        assert!(body.contains("stirct = true"), "{body}");
    }

    #[test]
    fn merge_preserves_comments_and_other_rules() {
        let path = scratch("policy.toml");
        std::fs::write(
            &path,
            "# my hand-written note\n\n[process.ssh]\nallow_ports = [22] # keep tight\n",
        )
        .unwrap();

        let rules = vec![(
            "chrome".to_string(),
            ProcessRule {
                allow_sni: vec!["*.google.com".into()],
                allow_asn: vec![],
                allow_ip: vec![],
                allow_ports: vec![443],
                ..Default::default()
            },
        )];
        merge_rules_into_policy_file(&rules, &path).unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("# my hand-written note"), "comments survive");
        assert!(body.contains("# keep tight"), "inline comments survive");
        assert!(body.contains("[process.ssh]"), "unrelated rules survive");
        let parsed: EgressPolicy = toml::from_str(&body).unwrap();
        assert_eq!(
            parsed.process.get("chrome").unwrap().allow_sni,
            vec!["*.google.com".to_string()]
        );
        assert_eq!(parsed.process.get("ssh").unwrap().allow_ports, vec![22]);

        // Re-promoting chrome replaces only chrome's rule.
        let rules2 = vec![(
            "chrome".to_string(),
            ProcessRule {
                allow_sni: vec!["*.google.com".into(), "*.gstatic.com".into()],
                allow_asn: vec![],
                allow_ip: vec![],
                allow_ports: vec![443],
                ..Default::default()
            },
        )];
        merge_rules_into_policy_file(&rules2, &path).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("# my hand-written note"));
        assert!(body.contains("gstatic"));
        assert!(body.contains("[process.ssh]"));
    }

    /// Removal is surgical: the named rule goes, everything a human put in
    /// the file stays.
    #[test]
    fn remove_deletes_only_the_named_rule() {
        let path = scratch("remove.toml");
        std::fs::write(
            &path,
            "# my hand-written note\n\n\
             [process.ssh]\nallow_ports = [22] # keep tight\n\n\
             [process.chrome]\nallow_sni = [\"*.google.com\"]\nallow_ports = [443]\n",
        )
        .unwrap();

        let removed = remove_rules_from_policy_file(&["chrome".to_string()], &path).unwrap();
        assert_eq!(removed, vec!["chrome".to_string()]);

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(!body.contains("chrome"), "the rule is gone: {body}");
        assert!(body.contains("# my hand-written note"), "comments survive");
        assert!(body.contains("# keep tight"), "inline comments survive");
        let parsed: EgressPolicy = toml::from_str(&body).unwrap();
        assert!(!parsed.process.contains_key("chrome"));
        assert_eq!(parsed.process.get("ssh").unwrap().allow_ports, vec![22]);
    }

    /// Removing the last (or first) rule must not take the file's header with
    /// it. `toml_edit` stores the leading comment block as the first table's
    /// prefix, so a naive removal emptied the file completely — leaving the
    /// user with no record of what `strict` does or how to promote again.
    #[test]
    fn removing_the_only_rule_keeps_the_file_header() {
        let path = scratch("remove-header.toml");
        let rules = vec![("chrome".to_string(), ProcessRule::default())];
        merge_rules_into_policy_file(&rules, &path).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(before.contains("observe → promote → warn"));

        remove_rules_from_policy_file(&["chrome".to_string()], &path).unwrap();
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(
            after.contains("observe → promote → warn"),
            "the generated header must survive: {after:?}"
        );
        assert!(
            after.contains("strict = true"),
            "including the part documenting strict mode: {after:?}"
        );
        assert!(!after.contains("[process.chrome]"), "the rule is gone");
        // Still a valid, loadable policy — not a pile of comments plus junk.
        let parsed: EgressPolicy = toml::from_str(&after).unwrap();
        assert!(parsed.process.is_empty());
        // And promoting again reproduces a normal file, not a doubled header.
        merge_rules_into_policy_file(&rules, &path).unwrap();
        let again = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            again.matches("observe → promote → warn").count(),
            1,
            "header must not be duplicated: {again:?}"
        );
    }

    /// Removing something that was never declared is not an error — but the
    /// caller must be able to tell, so it doesn't report a removal that
    /// didn't happen. The file is left untouched.
    #[test]
    fn removing_an_undeclared_process_reports_nothing_removed() {
        let path = scratch("remove-absent.toml");
        let original = "[process.ssh]\nallow_ports = [22]\n";
        std::fs::write(&path, original).unwrap();

        let removed = remove_rules_from_policy_file(&["nothere".to_string()], &path).unwrap();
        assert!(removed.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        // No file at all is likewise vacuously done, and must not create one.
        let missing = path.parent().unwrap().join("does-not-exist.toml");
        assert!(remove_rules_from_policy_file(&["x".to_string()], &missing)
            .unwrap()
            .is_empty());
        assert!(!missing.exists(), "removal must not create a policy file");
    }

    /// Same guard as promotion: a file that no longer parses is refused, not
    /// rewritten. Losing a broken hand edit is worse than failing loudly.
    #[test]
    fn remove_refuses_to_clobber_unparseable_policy() {
        let path = scratch("remove-broken.toml");
        std::fs::write(&path, "[process.ssh\nallow_ports = [22]").unwrap();
        let err = remove_rules_from_policy_file(&["ssh".to_string()], &path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .starts_with("[process.ssh\n"));
    }

    /// Remove-then-re-add is the round trip a user will actually perform, and
    /// the rewritten file must still be loadable — including its permissions,
    /// since `load_policy_file` refuses a group/world-writable policy.
    #[test]
    fn removed_process_stops_being_checked_and_can_be_re_added() {
        let path = scratch("remove-roundtrip.toml");
        let rules = vec![(
            "chrome".to_string(),
            ProcessRule {
                allow_sni: vec!["api.example.com".into()],
                allow_asn: vec![],
                allow_ip: vec![],
                allow_ports: vec![443],
                ..Default::default()
            },
        )];
        merge_rules_into_policy_file(&rules, &path).unwrap();
        assert!(load_policy_file(&path)
            .unwrap()
            .process
            .contains_key("chrome"));

        remove_rules_from_policy_file(&["chrome".to_string()], &path).unwrap();
        let policy = load_policy_file(&path).expect("policy still loads after removal");
        assert!(policy.process.is_empty());

        // The destination that was declared now reads as unchecked rather
        // than allowed — coverage was withdrawn, not granted.
        let mut p = EgressProfiler::new();
        p.set_policy(Some(policy));
        let d = EgressDest {
            sni: Some("api.example.com".into()),
            asn_org: None,
            port: 443,
            last_ip: "1.2.3.4".into(),
            ech: false,
            http_host: false,
            first_seen: SystemTime::now(),
            last_seen: SystemTime::now(),
            count: 1,
            bytes_out: 0,
            bytes_in: 0,
            activity: VecDeque::new(),
        };
        assert_eq!(p.verdict("chrome", &d), Verdict::NoRule);

        // And it can be put back.
        merge_rules_into_policy_file(&rules, &path).unwrap();
        p.set_policy(load_policy_file(&path));
        assert_eq!(p.verdict("chrome", &d), Verdict::Sni);
    }

    /// Under a policy declaring itself complete, removing a rule does not make
    /// a process go quiet — it makes it a finding.
    #[test]
    fn removal_under_strict_surfaces_the_process_as_undeclared() {
        let path = scratch("remove-strict.toml");
        std::fs::write(
            &path,
            "strict = true\n\n[process.chrome]\nallow_sni = [\"api.example.com\"]\n",
        )
        .unwrap();
        write_owner_only(&path, std::fs::read(&path).unwrap().as_slice()).unwrap();

        remove_rules_from_policy_file(&["chrome".to_string()], &path).unwrap();
        let policy = load_policy_file(&path).expect("loads after removal");
        assert!(policy.strict, "the strict flag is not collateral damage");

        let mut p = EgressProfiler::new();
        p.set_policy(Some(policy));
        let d = EgressDest {
            sni: Some("api.example.com".into()),
            asn_org: None,
            port: 443,
            last_ip: "1.2.3.4".into(),
            ech: false,
            http_host: false,
            first_seen: SystemTime::now(),
            last_seen: SystemTime::now(),
            count: 1,
            bytes_out: 0,
            bytes_in: 0,
            activity: VecDeque::new(),
        };
        assert_eq!(p.verdict("chrome", &d), Verdict::Undeclared);
    }

    #[test]
    fn merge_refuses_to_clobber_unparseable_policy() {
        let path = scratch("broken.toml");
        std::fs::write(&path, "[process.ssh\nallow_ports = [22]").unwrap(); // broken
        let rules = vec![("x".to_string(), ProcessRule::default())];
        let err = merge_rules_into_policy_file(&rules, &path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.starts_with("[process.ssh\n"), "file untouched");
    }

    // ── Phase 2: wildcard suggestions, ECH, cooldown, totals, perms ──

    #[test]
    fn wildcard_suggested_at_three_subdomains_never_for_apex_or_existing() {
        let rule = ProcessRule {
            allow_sni: vec![
                "a.example.com".into(),
                "b.example.com".into(),
                "c.example.com".into(),
                "example.com".into(),   // apex — doesn't count toward the 3
                "one.other.org".into(), // below threshold
                "*.already.net".into(), // existing wildcard — ignored
            ],
            ..Default::default()
        };
        let s = wildcard_suggestions(&rule);
        assert_eq!(s.len(), 1);
        assert!(s[0].contains("*.example.com"), "{s:?}");
        assert!(s[0].contains("3 entries"), "{s:?}");
    }

    #[test]
    fn merge_writes_wildcard_suggestion_as_comment_only() {
        let path = scratch("suggest.toml");
        let rules = vec![(
            "chrome".to_string(),
            ProcessRule {
                allow_sni: vec![
                    "a.google.com".into(),
                    "b.google.com".into(),
                    "c.google.com".into(),
                ],
                allow_asn: vec![],
                allow_ip: vec![],
                allow_ports: vec![443],
                ..Default::default()
            },
        )];
        merge_rules_into_policy_file(&rules, &path).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            body.contains("# suggestion:") && body.contains("*.google.com"),
            "suggestion comment present: {body}"
        );
        // The rule itself still lists exact entries — no silent collapse.
        let parsed: EgressPolicy = toml::from_str(&body).unwrap();
        let sni = &parsed.process.get("chrome").unwrap().allow_sni;
        assert_eq!(sni.len(), 3);
        assert!(!sni.iter().any(|s| s.starts_with("*.")));
    }

    #[test]
    fn ech_is_sticky_and_survives_persistence() {
        let path = scratch("ech.json");
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record_flow(
            "chrome",
            "1.2.3.4",
            443,
            None,
            Some("Cloudflare".into()),
            true,
            now,
            0,
            0,
        );
        p.record_flow(
            "chrome",
            "1.2.3.4",
            443,
            None,
            Some("Cloudflare".into()),
            false,
            now,
            0,
            0,
        );
        let snap = p.snapshot();
        let dest = snap[0].dests.get(&("Cloudflare".to_string(), 443)).unwrap();
        assert!(dest.ech, "ech is sticky once observed");

        p.save_profiles(&path).unwrap();
        let mut fresh = EgressProfiler::new();
        fresh.load_profiles(&path);
        let snap = fresh.snapshot();
        assert!(
            snap[0]
                .dests
                .get(&("Cloudflare".to_string(), 443))
                .unwrap()
                .ech
        );
    }

    #[test]
    fn ech_violation_reason_names_the_encryption() {
        let mut p = EgressProfiler::new();
        let mut policy = EgressPolicy {
            alert: AlertMode::All,
            ..Default::default()
        };
        policy.process.insert(
            "app".into(),
            ProcessRule {
                allow_sni: vec!["api.example.com".into()],
                ..Default::default()
            },
        );
        p.set_policy(Some(policy));
        p.check_policy(
            "app",
            "203.0.113.9",
            443,
            &None,
            &None,
            true,
            Instant::now(),
        );
        let v = p.take_violations();
        assert_eq!(v.len(), 1);
        assert!(v[0].reason.contains("ECH"), "{}", v[0].reason);
    }

    #[test]
    fn zero_cooldown_rewarns_every_check_and_totals_accumulate() {
        let mut p = EgressProfiler::new();
        p.set_violation_cooldown(0);
        let mut policy = EgressPolicy {
            alert: AlertMode::All,
            ..Default::default()
        };
        policy.process.insert(
            "app".into(),
            ProcessRule {
                allow_sni: vec!["api.example.com".into()],
                ..Default::default()
            },
        );
        p.set_policy(Some(policy));
        let now = Instant::now();
        p.check_policy("app", "1.1.1.1", 443, &sni("evil.com"), &None, false, now);
        p.check_policy("app", "1.1.1.1", 443, &sni("evil.com"), &None, false, now);
        assert_eq!(
            p.take_violations().len(),
            2,
            "cooldown 0 ⇒ every check warns"
        );
        assert_eq!(p.violation_totals_sorted(), vec![("app".to_string(), 2)]);
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_policy_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch("loose.toml");
        std::fs::write(&path, "[process.ssh]\nallow_ports = [22]\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            load_policy_file(&path).is_none(),
            "world-writable policy must be refused"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_policy_file(&path).is_some(), "0644 loads fine");
    }

    // ── Phase 3: structured export ──

    #[test]
    fn export_records_carry_verdicts_and_sort_stably() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record("chrome", "1.1.1.1", 443, sni("a.google.com"), None, now);
        p.record("curl", "9.9.9.9", 443, None, Some("Quad9".into()), now);
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "chrome".into(),
            ProcessRule {
                allow_sni: vec!["a.google.com".into()],
                ..Default::default()
            },
        );
        p.set_policy(Some(policy));

        let recs = p.export_records();
        assert_eq!(recs.len(), 2);
        // Sorted by process: chrome, curl.
        assert_eq!(recs[0].process, "chrome");
        assert_eq!(recs[0].verdict, "ok"); // matches its rule
        assert_eq!(recs[0].proto, "tls");
        assert_eq!(recs[1].process, "curl");
        assert_eq!(recs[1].verdict, "unchecked"); // no rule for curl
        assert_eq!(recs[1].asn_org.as_deref(), Some("Quad9"));
        assert_eq!(recs[1].proto, "other");
    }

    /// `proto` said `tls` for anything with a name, and a cleartext HTTP
    /// `Host` fills the same field as an SNI, so plaintext exported as TLS.
    #[test]
    fn a_cleartext_http_host_exports_as_other_not_tls() {
        use crate::collectors::connections::Connection;
        let mk = |app_protocol| Connection {
            protocol: "TCP".into(),
            local_addr: "192.168.1.10:5000".into(),
            remote_addr: "203.0.113.50:80".into(),
            state: "ESTABLISHED".into(),
            pid: Some(1),
            process_name: Some("curl".into()),
            handshake_rtt_us: None,
            rx_rate: None,
            tx_rate: None,
            attribution: Default::default(),
            evidence: Default::default(),
            app_protocol: Some(app_protocol),
            retransmits: 0,
            out_of_order: 0,
        };
        let http = |host: &str| AppProtocol::Http {
            method: "GET".into(),
            host: Some(host.into()),
            path: None,
            status: None,
        };
        let tls = |name: &str| AppProtocol::Tls {
            sni: Some(name.into()),
            alpn: None,
            ech: false,
            ja4: None,
        };
        let geo = crate::collectors::geo::GeoCache::new();
        let mut p = EgressProfiler::new();
        p.observe(
            &[
                mk(tls("both.example.com")),
                mk(http("both.example.com")),
                mk(http("plain.example.com")),
                mk(tls("tls.example.com")),
            ],
            &geo,
        );
        // A later ClientHello does not undo the `Host` it has seen.
        p.observe(&[mk(tls("both.example.com"))], &geo);
        let protos = |p: &EgressProfiler| -> Vec<(Option<String>, String)> {
            p.export_records()
                .into_iter()
                .map(|r| (r.sni, r.proto))
                .collect()
        };
        let want = vec![
            (Some("both.example.com".to_string()), "other".to_string()),
            (Some("plain.example.com".to_string()), "other".to_string()),
            (Some("tls.example.com".to_string()), "tls".to_string()),
        ];
        assert_eq!(protos(&p), want);

        // Across a restart too, where the name alone would say tls again.
        let path = scratch("http-host.json");
        p.save_profiles(&path).unwrap();
        let mut fresh = EgressProfiler::new();
        fresh.load_profiles(&path);
        assert_eq!(protos(&fresh), want);
        let _ = std::fs::remove_file(&path);
    }

    /// The export's `count`, as schemas/egress.v1.1.schema.json describes it:
    /// one per connection per tick, so it is not a time.
    #[test]
    fn count_adds_one_per_connection_per_tick() {
        use crate::collectors::connections::Connection;
        let connection = Connection {
            protocol: "TCP".into(),
            local_addr: "192.168.1.10:5000".into(),
            remote_addr: "203.0.113.50:443".into(),
            state: "ESTABLISHED".into(),
            pid: Some(1),
            process_name: Some("curl".into()),
            handshake_rtt_us: None,
            rx_rate: None,
            tx_rate: None,
            attribution: Default::default(),
            evidence: Default::default(),
            app_protocol: None,
            retransmits: 0,
            out_of_order: 0,
        };
        let geo = crate::collectors::geo::GeoCache::new();
        let mut p = EgressProfiler::new();
        p.observe(&vec![connection.clone(); 6], &geo);
        assert_eq!(p.export_records()[0].count, 6, "six connections, one tick");
        p.observe(std::slice::from_ref(&connection), &geo);
        p.observe(std::slice::from_ref(&connection), &geo);
        assert_eq!(p.export_records()[0].count, 8, "and one more for two ticks");
    }

    #[test]
    fn ech_flow_exports_as_unreadable_not_drift() {
        let mut p = EgressProfiler::new();
        p.record_flow(
            "app",
            "1.2.3.4",
            443,
            None,
            Some("Cloudflare".into()),
            true,
            SystemTime::now(),
            0,
            0,
        );
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "app".into(),
            ProcessRule {
                allow_sni: vec!["api.example.com".into()],
                ..Default::default()
            },
        );
        p.set_policy(Some(policy));
        let recs = p.export_records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].verdict, "unreadable");
        assert!(recs[0].ech);
    }

    #[test]
    fn export_ndjson_has_meta_header_then_one_line_per_record() {
        let path = scratch("export.ndjson");
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record("chrome", "1.1.1.1", 443, sni("a.google.com"), None, now);
        p.record("chrome", "1.1.1.2", 443, sni("b.google.com"), None, now);

        let n = p.export_ndjson(&path).unwrap();
        assert_eq!(n, 2);
        let body = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 3, "meta line + 2 records");

        // Meta line names the schema and count.
        let meta: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(meta["_meta"]["schema"], EGRESS_EXPORT_SCHEMA);
        assert_eq!(meta["_meta"]["records"], 2);

        // Each subsequent line is a standalone EgressRecord.
        let rec: EgressRecord = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(rec.process, "chrome");
        // No payload field ever leaks into the export.
        assert!(!lines[1].contains("payload") && !lines[1].contains("raw"));
    }

    /// The real writer, with a record for every verdict and `matched_by` the
    /// export can give, against schemas/egress.v1.1.schema.json. It lives here
    /// because the only way in from outside is a keypress on the Egress tab,
    /// and an `asn` match needs a database a test does not have.
    #[test]
    fn the_export_matches_its_schema() {
        use crate::schemas::{test_support as schema, EGRESS};
        let export = |p: &EgressProfiler, name: &str| -> Vec<serde_json::Value> {
            let path = scratch(name);
            let written = p.export_ndjson(&path).unwrap();
            let body = std::fs::read_to_string(&path).unwrap();
            let _ = std::fs::remove_file(&path);
            let lines: Vec<serde_json::Value> = body
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            for line in &lines {
                schema::check(EGRESS.file, line);
            }
            assert_eq!(lines[0]["_meta"]["records"], written);
            assert_eq!(lines[0]["metadata"]["schema"], EGRESS.schema);
            assert_eq!(lines[0]["metadata"]["schema"], lines[0]["_meta"]["schema"]);
            assert_eq!(lines.len(), written + 1, "the header, then the records");
            lines
        };

        let now = SystemTime::now();
        let mut p = EgressProfiler::new();
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "by-name".into(),
            ProcessRule {
                allow_sni: vec!["a.example.com".into()],
                ..Default::default()
            },
        );
        policy.process.insert(
            "by-ip".into(),
            ProcessRule {
                allow_ip: vec!["203.0.113.2".into()],
                ..Default::default()
            },
        );
        policy.process.insert(
            "by-asn".into(),
            ProcessRule {
                allow_asn: vec!["Example Org".into()],
                ..Default::default()
            },
        );
        policy.process.insert(
            "blocked".into(),
            ProcessRule {
                allow_sni: vec!["a.example.com".into()],
                block: BlockList {
                    sni: vec!["b.example.com".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        p.record(
            "by-name",
            "203.0.113.1",
            443,
            sni("a.example.com"),
            None,
            now,
        );
        p.record(
            "by-name",
            "203.0.113.1",
            443,
            sni("c.example.com"),
            None,
            now,
        );
        p.record("by-ip", "203.0.113.2", 8443, None, None, now);
        p.record(
            "by-asn",
            "203.0.113.3",
            443,
            None,
            Some("Example Org".into()),
            now,
        );
        p.record(
            "blocked",
            "203.0.113.4",
            443,
            sni("b.example.com"),
            None,
            now,
        );
        p.record_flow("by-name", "203.0.113.5", 443, None, None, true, now, 7, 9);
        p.record("no-rule", "203.0.113.6", 53, None, None, now);
        p.set_policy(Some(policy));
        let lines = export(&p, "schema-all.ndjson");
        let seen = |key: &str| -> std::collections::BTreeSet<String> {
            lines[1..]
                .iter()
                .map(|l| l[key].as_str().unwrap_or("null").to_string())
                .collect()
        };
        assert_eq!(
            seen("verdict").into_iter().collect::<Vec<_>>(),
            ["blocked", "drift", "ok", "unchecked", "unreadable"]
        );
        assert_eq!(
            seen("matched_by").into_iter().collect::<Vec<_>>(),
            ["asn", "ip", "null", "sni"]
        );

        // A policy that claims to be complete, then no policy at all.
        let mut strict = EgressPolicy {
            strict: true,
            ..Default::default()
        };
        strict
            .process
            .insert("other".into(), ProcessRule::default());
        p.set_policy(Some(strict));
        let lines = export(&p, "schema-strict.ndjson");
        assert!(lines[1..].iter().all(|l| l["verdict"] == "undeclared"));
        p.set_policy(None);
        let lines = export(&p, "schema-none.ndjson");
        assert!(lines[1..].iter().all(|l| l["verdict"] == "unchecked"));

        // An empty profiler still writes its header.
        assert_eq!(
            export(&EgressProfiler::new(), "schema-empty.ndjson").len(),
            1
        );

        // `matched_by` is an open set, so the broader value a rule with no name
        // restriction may get in a minor has to pass the file as published.
        let mut broader = lines[1].clone();
        broader["verdict"] = serde_json::json!("ok");
        broader["matched_by"] = serde_json::json!("any_destination");
        let published = schema::compile(&schema::load(EGRESS.file));
        assert_eq!(schema::errors(&published, &broader), Vec::<String>::new());

        // And the file refuses what the writer must not write.
        let record = &lines[1];
        for (what, change) in [
            ("a record with no verdict", "verdict"),
            ("a record with matched_by left out, not null", "matched_by"),
        ] {
            let mut bad = record.clone();
            bad.as_object_mut().unwrap().remove(change);
            schema::assert_rejected(EGRESS.file, &bad, what);
        }
        let mut bad = record.clone();
        bad["sni"] = serde_json::Value::Null;
        schema::assert_rejected(EGRESS.file, &bad, "a null sni, which is left out instead");
        schema::assert_rejected(
            EGRESS.file,
            &serde_json::json!({ "note": "neither a header nor a record" }),
            "a line that is neither",
        );
    }

    // ── Field-report fixes ──

    #[cfg(unix)]
    #[test]
    fn promote_writes_owner_only_so_reload_is_not_refused() {
        // Regression: the world-writable refusal (Phase 2) rejected our OWN
        // freshly-promoted file under a loose umask, so promote silently
        // didn't take. Our writes must be 0o600 and reload cleanly.
        use std::os::unix::fs::PermissionsExt;
        let path = scratch("promote-perms.toml");
        let rules = vec![(
            "chrome".to_string(),
            ProcessRule {
                allow_sni: vec!["*.google.com".into()],
                allow_ports: vec![443],
                ..Default::default()
            },
        )];
        merge_rules_into_policy_file(&rules, &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "promoted policy must be owner-only");
        assert!(
            load_policy_file(&path).is_some(),
            "our own promoted file must reload, not be refused"
        );
    }

    #[cfg(unix)]
    #[test]
    fn promote_tightens_a_preexisting_loose_policy_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch("preexisting-loose.toml");
        std::fs::write(&path, "[process.ssh]\nallow_ports=[22]\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let rules = vec![("chrome".to_string(), ProcessRule::default())];
        merge_rules_into_policy_file(&rules, &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "a loose pre-existing file is tightened on write"
        );
        assert!(load_policy_file(&path).is_some());
    }

    #[test]
    fn promoted_rule_marks_all_its_own_destinations_ok() {
        // The field-report symptom: after promote, mixed named + nameless
        // destinations of one process must ALL read "ok" — a raw-IP dest
        // must not drift against the rule it was promoted into just because
        // a sibling dest contributed an SNI (which makes the rule
        // name-restricted).
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        // Named dest (has SNI) — makes the rule name-restricted.
        p.record(
            "app",
            "142.250.1.1",
            443,
            sni("api.example.com"),
            Some("Example".into()),
            now,
        );
        // Nameless raw-IP dest for the same process.
        p.record("app", "203.0.113.9", 4444, None, None, now);

        // Promote and load the rule back (as the UI does).
        let policy = p.promote();
        p.set_policy(Some(policy));

        // Every observed destination must now be allowed (verdict = ok).
        for profile in p.snapshot() {
            for dest in profile.dests.values() {
                assert_eq!(
                    p.dest_allowed(&profile.process, dest),
                    Some(true),
                    "dest sni={:?} ip={} must be ok after promote",
                    dest.sni,
                    dest.last_ip
                );
            }
        }
    }

    #[test]
    fn promote_is_additive_and_never_shrinks_the_allowlist() {
        let path = scratch("additive.toml");

        // First promote: chrome observed talking to google.
        merge_rules_into_policy_file(
            &[(
                "chrome".to_string(),
                ProcessRule {
                    allow_sni: vec!["mail.google.com".into()],
                    allow_ports: vec![443],
                    ..Default::default()
                },
            )],
            &path,
        )
        .unwrap();

        // Second promote: a *different* observed set (e.g. a new session where
        // the old destination wasn't seen). Must UNION, not replace.
        merge_rules_into_policy_file(
            &[(
                "chrome".to_string(),
                ProcessRule {
                    allow_sni: vec!["drive.google.com".into()],
                    allow_ports: vec![443],
                    ..Default::default()
                },
            )],
            &path,
        )
        .unwrap();

        let policy = load_policy_file(&path).unwrap();
        let sni = &policy.process.get("chrome").unwrap().allow_sni;
        assert!(
            sni.contains(&"mail.google.com".to_string())
                && sni.contains(&"drive.google.com".to_string()),
            "promote must accumulate both destinations, got {sni:?}"
        );
    }

    #[test]
    fn promote_preserves_hand_added_entries() {
        let path = scratch("handadd.toml");
        // User hand-curated an entry the baseline never observed.
        std::fs::write(
            &path,
            "[process.node]\nallow_sni = [\"internal.corp\"]\nallow_ports = [443]\n",
        )
        .unwrap();
        merge_rules_into_policy_file(
            &[(
                "node".to_string(),
                ProcessRule {
                    allow_sni: vec!["api.stripe.com".into()],
                    allow_ports: vec![443],
                    ..Default::default()
                },
            )],
            &path,
        )
        .unwrap();
        let policy = load_policy_file(&path).unwrap();
        let sni = &policy.process.get("node").unwrap().allow_sni;
        assert!(
            sni.contains(&"internal.corp".to_string()),
            "hand-added entry must survive promote, got {sni:?}"
        );
        assert!(sni.contains(&"api.stripe.com".to_string()));
    }

    #[test]
    fn nameless_destination_keeps_its_real_ip() {
        let mut p = EgressProfiler::new();
        p.record("nc", "203.0.113.7", 4444, None, None, SystemTime::now());
        let snap = p.snapshot();
        let dest = snap[0]
            .dests
            .get(&("203.0.113.7".to_string(), 4444))
            .unwrap();
        assert_eq!(dest.last_ip, "203.0.113.7");
        // And it reaches the export as a concrete endpoint.
        let rec = &p.export_records()[0];
        assert_eq!(rec.ip, "203.0.113.7");
    }

    #[test]
    fn named_destination_still_records_the_backing_ip() {
        let mut p = EgressProfiler::new();
        p.record(
            "chrome",
            "142.250.1.1",
            443,
            sni("www.google.com"),
            Some("Google LLC".into()),
            SystemTime::now(),
        );
        let snap = p.snapshot();
        let dest = snap[0]
            .dests
            .get(&("www.google.com".to_string(), 443))
            .unwrap();
        assert_eq!(
            dest.last_ip, "142.250.1.1",
            "named row still carries the IP"
        );
    }

    #[test]
    fn violations_are_retained_for_the_on_screen_panel() {
        let mut p = EgressProfiler::new();
        let mut policy = EgressPolicy {
            alert: AlertMode::All,
            ..Default::default()
        };
        policy.process.insert(
            "app".into(),
            ProcessRule {
                allow_sni: vec!["api.example.com".into()],
                ..Default::default()
            },
        );
        p.set_policy(Some(policy));
        assert_eq!(p.recent_violation_count(), 0);

        p.check_policy(
            "app",
            "203.0.113.9",
            443,
            &sni("evil.example.com"),
            &None,
            false,
            Instant::now(),
        );
        // Draining the alert feed does NOT clear the on-screen history.
        let _ = p.take_violations();
        assert_eq!(p.recent_violation_count(), 1);
        let v = p.recent_violations().next().unwrap();
        assert_eq!(v.process, "app");
        assert_eq!(v.dest, "evil.example.com");
        assert!(v.reason.contains("not in allowlist"));
    }

    #[test]
    fn allowing_one_destination_never_narrows_the_rule() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record(
            "curl",
            "192.0.2.1",
            443,
            Some("a.example".into()),
            None,
            now,
        );
        p.record(
            "curl",
            "192.0.2.2",
            8443,
            Some("b.example".into()),
            None,
            now,
        );
        let dest = |p: &EgressProfiler, port| {
            p.profiles["curl"]
                .dests
                .values()
                .find(|d| d.port == port)
                .unwrap()
                .clone()
        };
        let b = dest(&p, 8443);

        // No rule: this name and port, not the other destination.
        let rule = p.promote_dest("curl", &b);
        assert_eq!(rule.allow_sni, ["b.example"]);
        assert_eq!(rule.allow_ports, [8443]);

        let mut declare = |rule: ProcessRule| {
            let mut policy = EgressPolicy::default();
            policy.process.insert("curl".into(), rule);
            p.set_policy(Some(policy));
            p.promote_dest("curl", &b)
        };
        // Any port is allowed already, and naming one would forbid the rest.
        let rule = declare(ProcessRule {
            allow_sni: vec!["a.example".into()],
            ..Default::default()
        });
        assert_eq!(rule.allow_sni, ["b.example"]);
        assert!(rule.allow_ports.is_empty());
        // Any name is allowed already: only the port was in the way.
        let rule = declare(ProcessRule {
            allow_ports: vec![443],
            ..Default::default()
        });
        assert!(rule.allow_sni.is_empty() && rule.allow_ip.is_empty());
        assert_eq!(rule.allow_ports, [8443]);
    }

    #[test]
    fn rule_diff_reports_additions() {
        let new = ProcessRule {
            allow_sni: vec!["a.com".into(), "b.com".into()],
            allow_asn: vec![],
            allow_ip: vec![],
            allow_ports: vec![443],
            ..Default::default()
        };
        assert_eq!(
            rule_diff(None, &new),
            "new rule: 2 SNI, 0 ASN, 0 IP, 1 ports"
        );

        let old = ProcessRule {
            allow_sni: vec!["a.com".into()],
            allow_asn: vec![],
            allow_ip: vec![],
            allow_ports: vec![443],
            ..Default::default()
        };
        assert_eq!(
            rule_diff(Some(&old), &new),
            "+1 SNI, +0 ASN, +0 IP, +0 ports"
        );
        assert_eq!(rule_diff(Some(&new), &new), "no additions");
    }
}

/// Regressions for the blank-destination / split-profile defects found in the
/// 2026-07-26 review. Each test names the failure it locks out.
#[cfg(test)]
mod blank_and_split_regressions {
    use super::*;

    fn sni(host: &str) -> Option<String> {
        Some(host.to_string())
    }

    fn dest(sni: Option<&str>, asn: Option<&str>, ip: &str) -> EgressDest {
        EgressDest {
            sni: sni.map(str::to_string),
            asn_org: asn.map(str::to_string),
            port: 443,
            last_ip: ip.to_string(),
            ech: false,
            http_host: false,
            first_seen: SystemTime::now(),
            last_seen: SystemTime::now(),
            count: 1,
            bytes_out: 0,
            bytes_in: 0,
            activity: VecDeque::new(),
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nw-egress-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    // ── blank destinations (Finding 2) ──────────────────────────────────

    /// An address with an empty host is not an address. Returning `Some("")`
    /// here is what let blank destinations into the baseline at all.
    #[test]
    fn empty_host_parses_as_no_host() {
        assert_eq!(crate::app::parse_addr_parts(":443").0, None);
        assert_eq!(
            crate::app::parse_addr_parts(":443").1.as_deref(),
            Some("443")
        );
        // The wildcard and well-formed cases are unchanged.
        assert_eq!(crate::app::parse_addr_parts("*:443").0, None);
        assert_eq!(
            crate::app::parse_addr_parts("1.2.3.4:443").0.as_deref(),
            Some("1.2.3.4")
        );
        assert_eq!(
            crate::app::parse_addr_parts("[2001:db8::1]:443")
                .0
                .as_deref(),
            Some("2001:db8::1")
        );
    }

    /// `is_private_ip("")` is false, so an empty IP clears every guard in
    /// `observe` unless it is rejected explicitly.
    #[test]
    fn empty_ip_is_not_mistaken_for_public() {
        assert!(!is_private_ip(""), "empty IP is not private…");
        // …which is exactly why observe() needs its own emptiness check.
        let mut p = EgressProfiler::new();
        p.record("curl", "", 443, None, None, SystemTime::now());
        // record() bypasses observe()'s guard, so this asserts the *storage*
        // shape the guard is protecting: nothing else should ever see it.
        assert_eq!(p.dest_count(), 1);
    }

    /// A flow whose address couldn't be read must not erase an endpoint we
    /// already resolved — this is what blanked named rows on disk.
    #[test]
    fn unreadable_address_does_not_erase_a_known_ip() {
        let mut p = EgressProfiler::new();
        let t = SystemTime::now();
        p.record("curl", "203.0.113.7", 443, sni("api.example.com"), None, t);
        p.record("curl", "", 443, sni("api.example.com"), None, t);
        let snap = p.snapshot();
        let d = snap[0].dests.values().next().unwrap();
        assert_eq!(d.last_ip, "203.0.113.7", "known IP was downgraded");
        assert_eq!(d.count, 2, "both flows counted");
    }

    /// A destination with nothing readable must not warn with an empty
    /// subject — " not in allowlist" reads as a bug, not a finding.
    #[test]
    fn violation_never_names_an_empty_destination() {
        let rule = ProcessRule {
            allow_sni: vec!["api.example.com".into()],
            allow_asn: vec![],
            allow_ip: vec![],
            allow_ports: vec![],
            ..Default::default()
        };
        let msg = rule.violation(None, None, "", 443).unwrap();
        assert_eq!(msg, "unknown destination not in allowlist");
        assert!(!msg.starts_with(' '), "no empty subject");
    }

    // ── baseline repair (Findings 2c + 3) ───────────────────────────────

    /// A baseline written before the `ip` field existed has the address only
    /// in the key label. Loading must recover it rather than surfacing a
    /// blank row that warns as drift.
    #[test]
    fn legacy_baseline_recovers_the_ip_from_the_label() {
        let dir = tmpdir("legacy");
        let path = dir.join("legacy.json");
        let now = unix_secs(SystemTime::now());
        let legacy = format!(
            r#"{{"version":1,"profiles":[{{"process":"curl","dests":[
               {{"label":"203.0.113.7","port":443,"sni":null,"asn_org":null,
                 "first_seen":{now},"last_seen":{now},"count":5}}]}}]}}"#
        );
        std::fs::write(&path, legacy).unwrap();

        let mut p = EgressProfiler::new();
        p.load_profiles(&path);
        let snap = p.snapshot();
        let d = snap[0].dests.values().next().unwrap();
        assert_eq!(d.last_ip, "203.0.113.7", "IP recovered from label");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The label repair must never put a *hostname* in the IP column — it
    /// only applies when neither name was recorded.
    #[test]
    fn label_repair_does_not_put_a_hostname_in_the_ip_field() {
        let dir = tmpdir("named");
        let path = dir.join("named.json");
        let now = unix_secs(SystemTime::now());
        let body = format!(
            r#"{{"version":1,"profiles":[{{"process":"curl","dests":[
               {{"label":"api.example.com","port":443,"sni":"api.example.com",
                 "asn_org":null,"ip":"","first_seen":{now},"last_seen":{now},"count":1}}]}}]}}"#
        );
        std::fs::write(&path, body).unwrap();

        let mut p = EgressProfiler::new();
        p.load_profiles(&path);
        let snap = p.snapshot();
        let d = snap[0].dests.values().next().unwrap();
        assert_eq!(d.last_ip, "", "hostname must not masquerade as an IP");
        std::fs::remove_dir_all(&dir).ok();
    }

    // ── truncated process names (Finding 1a) ────────────────────────────

    /// The core split: PKTAP's 16-byte `comm` and lsof's full name are the
    /// same program and must share one profile, in either arrival order.
    #[test]
    fn truncated_and_full_names_merge_in_both_directions() {
        let full = "Google Chrome Helper";
        let trunc = &full[..COMM_TRUNCATE_LEN];
        let t = SystemTime::now();

        // truncated first, then full
        let mut a = EgressProfiler::new();
        a.record(trunc, "203.0.113.1", 443, sni("a.example.com"), None, t);
        a.record(full, "203.0.113.2", 443, sni("b.example.com"), None, t);
        assert_eq!(a.process_count(), 1, "did not merge (truncated first)");
        assert_eq!(a.snapshot()[0].process, full);
        assert_eq!(a.dest_count(), 2, "both destinations kept");

        // full first, then truncated
        let mut b = EgressProfiler::new();
        b.record(full, "203.0.113.2", 443, sni("b.example.com"), None, t);
        b.record(trunc, "203.0.113.1", 443, sni("a.example.com"), None, t);
        assert_eq!(b.process_count(), 1, "did not merge (full first)");
        assert_eq!(b.snapshot()[0].process, full);
    }

    /// The guard that keeps the merge honest: a name shorter than the
    /// truncation length is complete, so VS Code's real `Code Helper` must
    /// stay separate from the truncated `Code Helper (Plugin)`.
    #[test]
    fn a_complete_short_name_is_never_merged() {
        let t = SystemTime::now();
        let mut p = EgressProfiler::new();
        p.record("Code Helper", "203.0.113.1", 443, None, None, t);
        p.record("Code Helper (Plugin)", "203.0.113.2", 443, None, None, t);
        assert_eq!(
            p.process_count(),
            2,
            "'Code Helper' is 11 bytes — complete, not truncated"
        );
    }

    /// Merging must carry the hit counts, not silently reset them.
    #[test]
    fn merge_sums_counts_for_a_shared_destination() {
        let full = "Google Chrome Helper";
        let trunc = &full[..COMM_TRUNCATE_LEN];
        let t = SystemTime::now();
        let mut p = EgressProfiler::new();
        p.record(trunc, "203.0.113.1", 443, sni("a.example.com"), None, t);
        p.record(trunc, "203.0.113.1", 443, sni("a.example.com"), None, t);
        p.record(full, "203.0.113.1", 443, sni("a.example.com"), None, t);
        assert_eq!(p.process_count(), 1);
        let snap = p.snapshot();
        assert_eq!(snap[0].dests.values().next().unwrap().count, 3);
    }

    /// A policy promoted under the full name must cover a flow attributed
    /// under the truncated one — otherwise promote doesn't cover its own
    /// baseline, which is the whole promise of warn-on-drift.
    #[test]
    fn policy_under_the_full_name_covers_the_truncated_spelling() {
        let full = "Google Chrome Helper";
        let trunc = &full[..COMM_TRUNCATE_LEN];
        let mut p = EgressProfiler::new();
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            full.into(),
            ProcessRule {
                allow_sni: vec!["a.example.com".into()],
                allow_asn: vec![],
                allow_ip: vec![],
                allow_ports: vec![],
                ..Default::default()
            },
        );
        p.set_policy(Some(policy));
        // Seed the full-name profile so the truncated form resolves to it.
        p.record(
            full,
            "203.0.113.1",
            443,
            sni("a.example.com"),
            None,
            SystemTime::now(),
        );

        let allowed = dest(Some("a.example.com"), None, "203.0.113.1");
        assert_eq!(
            p.dest_allowed(trunc, &allowed),
            Some(true),
            "declared destination warned as drift under the truncated name"
        );
    }
}

/// The verdict vocabulary: `✓ sni` and `~ asn` are both "admitted", but only
/// one of them is a statement about a single endpoint. Collapsing them is
/// what let a promoted rule quietly allow an entire hyperscaler.
#[cfg(test)]
mod verdict_tests {
    use super::*;

    fn blocking_policy() -> EgressPolicy {
        let mut policy = EgressPolicy {
            block: BlockList {
                sni: vec!["*.tracker.example".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        policy.process.insert(
            "app".into(),
            ProcessRule {
                allow_sni: vec!["api.example.com".into()],
                block: BlockList {
                    ip: vec!["203.0.113.0/24".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        policy
    }

    #[test]
    fn default_policy_alerts_only_on_blocked_destinations() {
        let mut p = EgressProfiler::new();
        p.set_policy(Some(blocking_policy()));
        let now = Instant::now();
        let sni = |s: &str| Some(s.to_string());
        // Allowlist miss: visible as drift, but no alert.
        p.check_policy(
            "app",
            "1.1.1.1",
            443,
            &sni("elsewhere.com"),
            &None,
            false,
            now,
        );
        // No rule at all: silent.
        p.check_policy(
            "other",
            "1.1.1.1",
            443,
            &sni("elsewhere.com"),
            &None,
            false,
            now,
        );
        assert!(p.take_violations().is_empty());
        assert_eq!(p.recent_violation_count(), 0);
        // Global block applies to a process with no rule.
        p.check_policy(
            "other",
            "1.1.1.1",
            443,
            &sni("x.tracker.example"),
            &None,
            false,
            now,
        );
        // Per-process block, by CIDR, even on an allowed hostname.
        p.check_policy(
            "app",
            "203.0.113.9",
            443,
            &sni("api.example.com"),
            &None,
            false,
            now,
        );
        let v = p.take_violations();
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(v[0].reason.contains("blocked"));
    }

    #[test]
    fn blocked_outranks_allowed_in_the_verdict() {
        let mut p = EgressProfiler::new();
        p.set_policy(Some(blocking_policy()));
        let mut d = dest(Some("api.example.com"), None, "203.0.113.9", false);
        assert!(matches!(p.verdict("app", &d), Verdict::Blocked(_)));
        d.last_ip = "198.51.100.1".into();
        assert_eq!(p.verdict("app", &d), Verdict::Sni);
        d.sni = Some("tracker.example".into());
        assert!(matches!(p.verdict("unlisted", &d), Verdict::Blocked(_)));
    }

    #[test]
    fn alert_mode_and_global_block_change_the_revision() {
        let mut p = EgressProfiler::new();
        p.set_policy(Some(EgressPolicy::default()));
        let plain = p.policy_revision.clone();
        p.set_policy(Some(EgressPolicy {
            alert: AlertMode::All,
            ..Default::default()
        }));
        assert_ne!(p.policy_revision, plain);
        p.set_policy(Some(blocking_policy()));
        let blocked = p.policy_revision.clone();
        let mut widened = blocking_policy();
        widened.block.ports = vec![23];
        p.set_policy(Some(widened));
        assert_ne!(p.policy_revision, blocked);
    }

    #[test]
    fn block_tables_parse_and_survive_promotion() {
        let policy: EgressPolicy = toml::from_str(
            r#"
[block]
sni = ["*.tracker.example"]
ports = [23]

[process.app]
allow_sni = ["api.example.com"]

[process.app.block]
ip = ["203.0.113.0/24"]
"#,
        )
        .unwrap();
        assert_eq!(policy.alert, AlertMode::Blocked);
        assert_eq!(policy.block.ports, vec![23]);
        assert_eq!(policy.process["app"].block.ip, vec!["203.0.113.0/24"]);

        let dir = std::env::temp_dir().join(format!("netwatch-block-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("egress-policy.toml");
        std::fs::write(
            &path,
            "[process.app]\nallow_sni = [\"a.example.com\"]\n\n[process.app.block]\nip = [\"203.0.113.0/24\"]\n",
        )
        .unwrap();
        let rules = [(
            "app".to_string(),
            ProcessRule {
                allow_sni: vec!["b.example.com".into()],
                ..Default::default()
            },
        )];
        merge_rules_into_policy_file(&rules, &path).unwrap();
        let reread = load_policy_file(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(reread.process["app"].block.ip, vec!["203.0.113.0/24"]);
        assert_eq!(reread.process["app"].allow_sni.len(), 2);
    }

    fn rule(sni: &[&str], asn: &[&str], ip: &[&str], ports: &[u16]) -> ProcessRule {
        ProcessRule {
            allow_sni: sni.iter().map(|s| s.to_string()).collect(),
            allow_asn: asn.iter().map(|s| s.to_string()).collect(),
            allow_ip: ip.iter().map(|s| s.to_string()).collect(),
            allow_ports: ports.to_vec(),
            ..Default::default()
        }
    }

    fn profiler(r: ProcessRule) -> EgressProfiler {
        let mut p = EgressProfiler::new();
        let mut policy = EgressPolicy::default();
        policy.process.insert("app".into(), r);
        p.set_policy(Some(policy));
        p
    }

    fn dest(sni: Option<&str>, asn: Option<&str>, ip: &str, ech: bool) -> EgressDest {
        EgressDest {
            sni: sni.map(str::to_string),
            asn_org: asn.map(str::to_string),
            port: 443,
            last_ip: ip.to_string(),
            ech,
            http_host: false,
            first_seen: SystemTime::now(),
            last_seen: SystemTime::now(),
            count: 1,
            bytes_out: 0,
            bytes_in: 0,
            activity: VecDeque::new(),
        }
    }

    #[test]
    fn exact_hostname_is_reported_as_precise() {
        let p = profiler(rule(&["api.example.com"], &[], &[], &[]));
        assert_eq!(
            p.verdict(
                "app",
                &dest(Some("api.example.com"), None, "1.2.3.4", false)
            ),
            Verdict::Sni
        );
    }

    /// The finding this whole vocabulary exists for: admitted, but by an
    /// autonomous system rather than a name. Must not read as `Sni`.
    #[test]
    fn asn_match_is_distinguished_from_a_name_match() {
        let p = profiler(rule(&["api.example.com"], &["Google LLC"], &[], &[]));
        let v = p.verdict("app", &dest(None, Some("Google LLC"), "1.2.3.4", false));
        assert_eq!(v, Verdict::Asn("Google LLC".into()));
        assert!(v.is_notable(), "an ASN-wide match must be flagged");
        assert_ne!(v, Verdict::Sni);
    }

    /// A destination with a readable name that isn't declared, admitted only
    /// because its ASN is — the silent over-admission. It must surface as
    /// `Asn`, not a clean tick.
    #[test]
    fn undeclared_hostname_admitted_by_asn_is_flagged_not_clean() {
        let p = profiler(rule(&["api.example.com"], &["Google LLC"], &[], &[]));
        let v = p.verdict(
            "app",
            &dest(
                Some("evil.appspot.com"),
                Some("Google LLC"),
                "1.2.3.4",
                false,
            ),
        );
        assert_eq!(v, Verdict::Asn("Google LLC".into()));
        assert!(v.is_notable());
    }

    #[test]
    fn declared_ip_is_precise() {
        let p = profiler(rule(&[], &[], &["1.2.3.4"], &[]));
        assert_eq!(
            p.verdict("app", &dest(None, None, "1.2.3.4", false)),
            Verdict::Ip
        );
    }

    #[test]
    fn outside_the_allowlist_is_drift() {
        let p = profiler(rule(&["api.example.com"], &[], &[], &[]));
        assert_eq!(
            p.verdict(
                "app",
                &dest(Some("evil.example.net"), None, "9.9.9.9", false)
            ),
            Verdict::Drift
        );
    }

    /// ECH hides the real name, so a miss is "cannot judge" — never drift.
    #[test]
    fn ech_miss_is_unreadable_not_drift() {
        let p = profiler(rule(&["api.example.com"], &[], &[], &[]));
        assert_eq!(
            p.verdict("app", &dest(None, None, "9.9.9.9", true)),
            Verdict::Ech
        );
    }

    /// The critical coverage gap, made explicit: a process with no rule is
    /// never checked, and that must be a distinct visible state rather than
    /// looking like approval.
    #[test]
    fn undeclared_process_is_unchecked_not_approved() {
        let p = profiler(rule(&["api.example.com"], &[], &[], &[]));
        let v = p.verdict("other", &dest(Some("anything.com"), None, "9.9.9.9", false));
        assert_eq!(v, Verdict::NoRule);
        assert!(v.is_notable(), "unchecked must be visible");
        assert_ne!(v, Verdict::Sni);
    }

    #[test]
    fn no_policy_is_its_own_state() {
        let p = EgressProfiler::new();
        assert_eq!(
            p.verdict("app", &dest(Some("x.com"), None, "1.2.3.4", false)),
            Verdict::NoPolicy
        );
    }

    /// A port outside the allowlist is drift regardless of the name.
    #[test]
    fn port_outside_the_allowlist_is_drift() {
        let p = profiler(rule(&["api.example.com"], &[], &[], &[8443]));
        assert_eq!(
            p.verdict(
                "app",
                &dest(Some("api.example.com"), None, "1.2.3.4", false)
            ),
            Verdict::Drift
        );
    }

    /// Under a policy that declares itself complete, the same absence is a
    /// finding rather than a blind spot — and must not be confused with
    /// drift, which is a *declared* process going somewhere new.
    #[test]
    fn strict_mode_reports_an_undeclared_process_as_a_finding() {
        let mut p = profiler(rule(&["api.example.com"], &[], &[], &[]));
        let mut policy = p.policy.clone().unwrap();
        policy.strict = true;
        p.set_policy(Some(policy));

        let v = p.verdict("other", &dest(Some("anything.com"), None, "9.9.9.9", false));
        assert_eq!(v, Verdict::Undeclared);
        assert!(v.is_notable());
        assert_ne!(v, Verdict::Drift, "nothing was compared — don't say drift");
        assert_eq!(
            p.dest_allowed("other", &dest(Some("anything.com"), None, "9.9.9.9", false)),
            Some(false),
            "strict turns 'unchecked' into 'not allowed'"
        );
        // A process that IS declared is unaffected.
        assert_eq!(
            p.verdict(
                "app",
                &dest(Some("api.example.com"), None, "1.2.3.4", false)
            ),
            Verdict::Sni
        );
    }

    /// Strict mode is opt-in: the same profiler without the flag stays silent
    /// about processes it was never told about.
    #[test]
    fn strict_is_off_by_default_and_observe_mode_stays_silent() {
        let mut p = profiler(rule(&["api.example.com"], &[], &[], &[]));
        assert!(!p.policy.as_ref().unwrap().strict);
        let now = Instant::now();
        for _ in 0..10 {
            p.record_flow(
                "unknown",
                "203.0.113.9",
                443,
                sni("evil.example.com"),
                None,
                false,
                SystemTime::now(),
                0,
                0,
            );
            p.check_policy(
                "unknown",
                "203.0.113.9",
                443,
                &sni("evil.example.com"),
                &None,
                false,
                now,
            );
        }
        assert!(
            p.take_violations().is_empty(),
            "observe mode must not warn about an undeclared process"
        );
    }

    /// The warning strict mode exists to produce, plus the settle threshold
    /// that keeps a fork storm of one-tick build tooling from storming.
    #[test]
    fn strict_warns_on_an_undeclared_process_once_it_has_settled() {
        let mut p = profiler(rule(&["api.example.com"], &[], &[], &[]));
        let mut policy = p.policy.clone().unwrap();
        policy.strict = true;
        policy.alert = AlertMode::All;
        p.set_policy(Some(policy));
        p.set_violation_cooldown(0);
        let now = Instant::now();

        let step = |p: &mut EgressProfiler| {
            p.record_flow(
                "backdoor",
                "203.0.113.9",
                443,
                sni("evil.example.com"),
                None,
                false,
                SystemTime::now(),
                0,
                0,
            );
            p.check_policy(
                "backdoor",
                "203.0.113.9",
                443,
                &sni("evil.example.com"),
                &None,
                false,
                now,
            );
        };

        // A single-tick appearance is below the settle threshold.
        step(&mut p);
        assert!(
            p.take_violations().is_empty(),
            "a one-tick process must not warn"
        );

        // Sustained presence crosses it.
        for _ in 0..UNDECLARED_SETTLE_TICKS {
            step(&mut p);
        }
        let v = p.take_violations();
        assert!(!v.is_empty(), "a settled undeclared process must warn");
        assert_eq!(v[0].process, "backdoor");
        assert!(
            v[0].reason.contains("no rule"),
            "the reason must name the actual finding, got {:?}",
            v[0].reason
        );
        assert_eq!(
            p.violation_totals_sorted()
                .iter()
                .find(|(n, _)| n == "backdoor")
                .map(|(_, c)| *c),
            Some(v.len() as u64),
            "strict findings feed the same violation counter as drift"
        );
    }

    /// Strict findings export under their own verdict rather than being
    /// folded into `drift` — the consumer should be able to tell "went
    /// somewhere new" from "was never accounted for".
    #[test]
    fn strict_finding_exports_as_undeclared() {
        let mut p = profiler(rule(&["api.example.com"], &[], &[], &[]));
        let mut policy = p.policy.clone().unwrap();
        policy.strict = true;
        p.set_policy(Some(policy));
        p.record_flow(
            "backdoor",
            "203.0.113.9",
            443,
            sni("evil.example.com"),
            None,
            false,
            SystemTime::now(),
            0,
            0,
        );
        let recs = p.export_records();
        let rec = recs.iter().find(|r| r.process == "backdoor").unwrap();
        assert_eq!(rec.verdict, "undeclared");
        assert_eq!(rec.matched_by, None);
    }

    /// Promotion must not widen a rule to an entire autonomous system: one
    /// nameless flow to a hyperscaler would otherwise admit every host that
    /// hyperscaler operates, for that process, permanently and invisibly.
    #[test]
    fn promotion_never_widens_to_an_autonomous_system() {
        let mut p = EgressProfiler::new();
        let now = SystemTime::now();
        p.record(
            "app",
            "35.190.46.17",
            443,
            None,
            Some("Google LLC".into()),
            now,
        );

        let rule = p.promote_one("app").unwrap();
        assert!(
            rule.allow_asn.is_empty(),
            "promoted an ASN: {:?}",
            rule.allow_asn
        );
        assert_eq!(rule.allow_ip, vec!["35.190.46.17".to_string()]);

        // The narrower rule still admits the baseline it came from...
        assert!(rule
            .violation(None, Some("Google LLC"), "35.190.46.17", 443)
            .is_none());
        // ...but a different Google-hosted endpoint is now drift, where the
        // ASN-wide rule would have rendered it a clean tick.
        assert!(rule
            .violation(
                Some("evil.appspot.com"),
                Some("Google LLC"),
                "35.190.46.99",
                443
            )
            .is_some());
    }

    /// `Unassigned` is the geo database's *failure* label, not an
    /// organisation. Allowlisting it would admit every destination whose ASN
    /// lookup failed — an allowlist that grows by not working.
    #[test]
    fn a_failed_asn_lookup_is_never_promoted_as_an_identity() {
        for label in ["Unassigned", "unassigned", "  ", "Unknown"] {
            assert!(!is_identifying_asn(label), "{label:?} is not an identity");
        }
        assert!(is_identifying_asn("Google LLC"));

        // Even on the last-resort path — no name and no address — a failure
        // label must not become a rule.
        let mut p = EgressProfiler::new();
        p.record_flow(
            "app",
            "",
            443,
            None,
            Some("Unassigned".into()),
            false,
            SystemTime::now(),
            0,
            0,
        );
        let rule = p.promote_one("app").unwrap_or_default();
        assert!(rule.allow_asn.is_empty());
    }

    #[test]
    fn bytes_accumulate_and_never_downgrade() {
        let mut p = EgressProfiler::new();
        let t = SystemTime::now();
        p.record_flow("app", "1.2.3.4", 443, sni("a.com"), None, false, t, 100, 10);
        p.record_flow("app", "1.2.3.4", 443, sni("a.com"), None, false, t, 50, 5);
        let snap = p.snapshot();
        let d = snap[0].dests.values().next().unwrap();
        assert_eq!(d.bytes_out, 150);
        assert_eq!(d.bytes_in, 15);
        assert_eq!(d.activity, [150], "two flows of one refresh share a sample");
    }

    /// Only refreshes with an open connection left a sample, so bursts with
    /// quiet between them were drawn as one block.
    #[test]
    fn activity_has_a_sample_for_every_refresh() {
        use crate::collectors::connections::Connection;
        let open = |port: u16| Connection {
            protocol: "TCP".into(),
            local_addr: format!("192.168.1.10:{port}"),
            remote_addr: "203.0.113.50:443".into(),
            state: "ESTABLISHED".into(),
            pid: Some(1),
            process_name: Some("curl".into()),
            handshake_rtt_us: None,
            rx_rate: None,
            tx_rate: Some(1e12),
            attribution: Default::default(),
            evidence: Default::default(),
            app_protocol: None,
            retransmits: 0,
            out_of_order: 0,
        };
        let geo = crate::collectors::geo::GeoCache::new();
        let mut p = EgressProfiler::new();
        let busy = [open(5000), open(5001)];
        for conns in [&busy[..], &busy[..], &[], &[], &busy[..1], &[]] {
            p.observe(conns, &geo);
        }
        let activity = |p: &EgressProfiler| {
            let snap = p.snapshot();
            snap[0].dests.values().next().unwrap().activity.clone()
        };
        let sent: Vec<bool> = activity(&p).iter().map(|b| *b > 0).collect();
        // The first look has no time behind it to turn a rate into bytes.
        assert_eq!(sent, [false, true, false, false, true, false]);
        for _ in 0..100 {
            p.observe(&[], &geo);
        }
        assert_eq!(
            activity(&p).len(),
            ACTIVITY_SAMPLES + crate::app::SPARE_SAMPLES
        );
    }

    fn sni(h: &str) -> Option<String> {
        Some(h.to_string())
    }
}

#[cfg(test)]
mod diagnose_bridge_tests {
    use super::*;
    use crate::diagnose::egress::{PolicyState, Tracker};

    #[test]
    fn fresh_install_learns_then_freezes_and_ignores_duplicate_samples() {
        let mut profiler = EgressProfiler::new();
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "tool".into(),
            ProcessRule {
                allow_sni: vec!["known.example".into()],
                ..Default::default()
            },
        );
        profiler.set_policy(Some(policy));
        let mut tracker = Tracker::default();
        let origin = Instant::now();
        let wall = SystemTime::now();
        for seconds in 0..=600 {
            let stamp = wall + Duration::from_secs(seconds);
            profiler.record_flow(
                "tool",
                "8.8.8.8",
                443,
                Some("known.example".into()),
                None,
                false,
                stamp,
                0,
                0,
            );
            profiler.last_wall = Some(stamp);
            let obs = tracker.sample(&profiler, origin + Duration::from_secs(seconds), true);
            assert!(!obs.flows[0].novel);
            assert_eq!(
                obs.flows[0].verdict,
                crate::diagnose::egress::PolicyVerdict::Allowed
            );
            if seconds < 600 {
                assert!(!obs.flows[0].baseline_ready);
            } else {
                assert!(obs.flows[0].baseline_ready);
            }
        }
        let stamp = wall + Duration::from_secs(601);
        profiler.record_flow(
            "tool",
            "9.9.9.9",
            443,
            Some("new.example".into()),
            None,
            false,
            stamp,
            0,
            0,
        );
        profiler.last_wall = Some(stamp);
        let cached = tracker.sample(&profiler, origin + Duration::from_secs(600), true);
        assert_eq!(cached.flows[0].destination, "known.example");
        let changed = tracker.sample(&profiler, origin + Duration::from_secs(601), true);
        assert_eq!(changed.flows.len(), 1);
        assert!(changed.flows[0].novel);
        assert_eq!(
            changed.flows[0].verdict,
            crate::diagnose::egress::PolicyVerdict::Denied
        );
    }

    #[test]
    fn persisted_mature_baseline_flags_a_new_destination_without_relearning() {
        let mut profiler = EgressProfiler::new();
        let wall = SystemTime::now();
        profiler.record_flow(
            "tool",
            "8.8.8.8",
            443,
            Some("known.example".into()),
            None,
            false,
            wall,
            0,
            0,
        );
        let known = profiler
            .profiles
            .get_mut("tool")
            .unwrap()
            .dests
            .values_mut()
            .next()
            .unwrap();
        known.first_seen = wall - Duration::from_secs(700);
        known.count = 700;
        let stamp = wall + Duration::from_secs(1);
        profiler.record_flow(
            "tool",
            "9.9.9.9",
            443,
            Some("new.example".into()),
            None,
            false,
            stamp,
            0,
            0,
        );
        profiler.last_wall = Some(stamp);
        let obs = Tracker::default().sample(&profiler, Instant::now(), true);
        assert_eq!(obs.flows.len(), 1);
        assert!(obs.flows[0].baseline_ready && obs.flows[0].novel);
    }

    #[test]
    fn unchanged_policy_digest_is_order_independent_and_preserves_cooldown() {
        let mut profiler = EgressProfiler::new();
        let rule = ProcessRule {
            allow_ip: vec!["8.8.8.8".into()],
            ..Default::default()
        };
        let mut first = EgressPolicy::default();
        first.process.insert("a".into(), rule.clone());
        first.process.insert("b".into(), rule.clone());
        let mut reversed = EgressPolicy::default();
        reversed.process.insert("b".into(), rule.clone());
        reversed.process.insert("a".into(), rule);
        profiler.set_policy(Some(first));
        let revision = profiler.policy_revision.clone();
        profiler
            .violation_cooldown
            .insert(("a".into(), "9.9.9.9".into(), 443), Instant::now());
        profiler.set_policy(Some(reversed));
        assert_eq!(profiler.policy_revision, revision);
        assert_eq!(profiler.violation_cooldown.len(), 1);
    }

    #[test]
    fn strict_policy_only_reports_settled_observed_processes() {
        let mut profiler = EgressProfiler::new();
        profiler.set_policy(Some(EgressPolicy {
            strict: true,
            ..Default::default()
        }));
        let origin = Instant::now();
        let wall = SystemTime::now();
        let mut tracker = Tracker::default();
        for n in 0..3 {
            let stamp = wall + Duration::from_secs(n);
            profiler.record_flow("new-tool", "8.8.8.8", 443, None, None, false, stamp, 0, 0);
            profiler.last_wall = Some(stamp);
            let obs = tracker.sample(&profiler, origin + Duration::from_secs(n), true);
            assert_eq!(obs.flows[0].alerts(true), n == 2);
        }
    }

    #[test]
    fn invalid_missing_and_reloaded_policies_have_distinct_revisions() {
        let dir =
            std::env::temp_dir().join(format!("netwatch-egress-diagnose-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.toml");
        let mut profiler = EgressProfiler::new();
        profiler.reload_policy(&path);
        assert!(!profiler.has_policy());
        assert!(profiler.policy_error().is_none());
        std::fs::write(&path, "not a toml policy {{{").unwrap();
        profiler.reload_policy(&path);
        assert!(profiler.policy_error().is_some());
        let mut tracker = Tracker::default();
        assert_eq!(
            tracker.sample(&profiler, Instant::now(), true).policy,
            PolicyState::Invalid
        );
        let mut policy = EgressPolicy::default();
        policy.process.insert(
            "tool".into(),
            ProcessRule {
                allow_ip: vec!["8.8.8.8".into()],
                ..Default::default()
            },
        );
        save_policy_file(&policy, &path).unwrap();
        profiler.reload_policy(&path);
        assert!(profiler.policy_error().is_none());
        let first = profiler.policy_revision().unwrap().to_string();
        profiler.reload_policy(&path);
        assert_eq!(profiler.policy_revision(), Some(first.as_str()));
        policy.strict = true;
        save_policy_file(&policy, &path).unwrap();
        profiler.reload_policy(&path);
        assert_ne!(profiler.policy_revision(), Some(first.as_str()));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
